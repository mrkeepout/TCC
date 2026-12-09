#!/usr/bin/env python3
# Copyright (C) 2022 Alexandre Mitsuru Kaihara
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.

# Brief: Minimal round-robin TCP (L4) load balancer used as the single entry
# point (VIP) of the emulated cloud service. It plays the role of an AWS Network
# Load Balancer with a TCP listener. The backend pool is read from a plain text
# file on EVERY new connection, so the autoscaler only has to replace that file
# to add/remove replicas -- no restart, no signals.
#
# Pool changes follow the NLB target deregistration semantics
# (https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html):
# a backend removed from the file stops receiving NEW connections, but the
# connections already relayed to it keep flowing (each relay thread holds its
# own upstream socket and never looks at the pool again) until the client or
# the backend closes them, or until the autoscaler deletes the replica at the
# end of the deregistration delay.
#
# Usage: python3 lb.py <listen_ip> <listen_port> <backends_file>
# backends_file: one "ip:port" per line (blank lines / '#' comments ignored).
# The autoscaler replaces it atomically (write to a temp file + rename), and
# this LB keeps the last good list if a read ever fails or comes back empty.

import errno
import os
import resource
import socket
import sys
import threading
import time
import itertools

BUFFER = 65536

# Ground-truth count of client connections currently held open by the LB. The
# autoscaler reads this (via the file below) instead of inferring load with `ss`,
# which only sees a fragile kernel snapshot. Written by a background thread.
CONN_COUNT = 0
CONN_COUNT_FILE = '/home/lb_conns'

# Cumulative counters for the autoscaler's cost model: total connections ever
# accepted (-> new connections/s, an NLCU dimension) and bytes relayed. Bytes
# are split by direction because the cloud bills them differently: the NLCU
# "processed bytes" dimension counts both directions, while data transfer is
# charged only on the bytes going OUT to the client (inbound is free).
#   lb_bytes      total bytes relayed, both directions (kept for compatibility)
#   lb_bytes_in   bytes received from clients (client -> LB -> backend)
#   lb_bytes_out  bytes sent to clients       (backend -> LB -> client)
TOTAL_ACCEPTED = 0
TOTAL_BYTES_IN = 0
TOTAL_BYTES_OUT = 0
TOTAL_CONN_FILE = '/home/lb_total_conns'
BYTES_FILE = '/home/lb_bytes'
BYTES_IN_FILE = '/home/lb_bytes_in'
BYTES_OUT_FILE = '/home/lb_bytes_out'

# Live connections per backend ("ip:port count" per line), so the autoscaler
# knows how many connections a draining replica still holds (and how many are
# cut when it is deleted at the end of the deregistration delay).
BACKEND_CONNS = {}
BACKEND_CONNS_FILE = '/home/lb_backend_conns'

# One lock for every counter: they are tiny critical sections.
_stats_lock = threading.Lock()


def _conn_opened():
    global CONN_COUNT
    with _stats_lock:
        CONN_COUNT += 1


def _conn_closed():
    global CONN_COUNT
    with _stats_lock:
        CONN_COUNT -= 1


def _add_accepted():
    global TOTAL_ACCEPTED
    with _stats_lock:
        TOTAL_ACCEPTED += 1


def _backend_delta(backend, delta):
    key = f"{backend[0]}:{backend[1]}"
    with _stats_lock:
        value = BACKEND_CONNS.get(key, 0) + delta
        if value > 0:
            BACKEND_CONNS[key] = value
        else:
            BACKEND_CONNS.pop(key, None)


def _add_bytes(direction, n):
    global TOTAL_BYTES_IN, TOTAL_BYTES_OUT
    with _stats_lock:
        if direction == 'in':
            TOTAL_BYTES_IN += n
        else:
            TOTAL_BYTES_OUT += n


def _write_atomic(path, text):
    # Readers (`docker exec lb cat ...`) must never see a half-written file.
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        f.write(text)
    os.replace(tmp, path)


def _publish_count_loop():
    # Persist the live count and the cumulative counters roughly once a second
    # so the autoscaler can read them.
    while True:
        try:
            with _stats_lock:
                value = CONN_COUNT
                accepted = TOTAL_ACCEPTED
                b_in = TOTAL_BYTES_IN
                b_out = TOTAL_BYTES_OUT
                per_backend = dict(BACKEND_CONNS)
            for p, v in ((CONN_COUNT_FILE, value), (TOTAL_CONN_FILE, accepted),
                         (BYTES_FILE, b_in + b_out), (BYTES_IN_FILE, b_in),
                         (BYTES_OUT_FILE, b_out)):
                _write_atomic(p, f"{v}\n")
            _write_atomic(BACKEND_CONNS_FILE,
                          ''.join(f"{k} {v}\n" for k, v in sorted(per_backend.items())))
        except OSError:
            pass
        time.sleep(1)


def raise_fd_limit():
    # Every proxied connection holds TWO descriptors (client + upstream). Docker
    # >= 29 (containerd >= 2.1.5) starts containers with a soft RLIMIT_NOFILE of
    # 1024, which capped the LB at ~500 simultaneous connections: during a
    # slowloris pulse accept() failed with EMFILE and, once it got through, the
    # upstream connect failed too, so the LB closed the client with its request
    # still unread and the kernel answered with a RST (ECONNRESET at the client,
    # which is what killed pyDash). Lift the soft limit to the hard one.
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = hard if hard != resource.RLIM_INFINITY else 1048576
    if soft == resource.RLIM_INFINITY or soft >= target:
        return soft
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        return target
    except (ValueError, OSError):
        return soft


def log(msg):
    sys.stderr.write(f"[lb] {time.strftime('%H:%M:%S')} {msg}\n")
    sys.stderr.flush()


def parse_backends(text):
    backends = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        host, _, port = line.partition(':')
        backends.append((host, int(port) if port else 80))
    return backends


# Last pool read successfully. The autoscaler replaces the file atomically, so a
# partial file should never be seen; still, if a read fails (missing file, I/O
# error, unparsable line) or returns an empty pool, keep routing to the last
# good pool instead of resetting the client. The pool is never legitimately
# empty: the autoscaler keeps at least MIN_REPLICAS (>= 1) in service.
_last_good = []
_last_good_lock = threading.Lock()


def read_backends(path):
    global _last_good
    try:
        with open(path) as f:
            backends = parse_backends(f.read())
    except (OSError, ValueError) as err:
        backends = []
        log(f"could not read the pool ({err}); keeping the last good one")
    with _last_good_lock:
        if backends:
            _last_good = backends
            return backends
        return list(_last_good)


# Round-robin cursor shared across connections (only the index is shared; the
# backend list itself is re-read per connection so scaling changes take effect).
_counter = itertools.count()
_lock = threading.Lock()


def pick_backend(backends):
    with _lock:
        idx = next(_counter)
    return backends[idx % len(backends)]


def pipe(src, dst, direction):
    # direction: 'in' = client -> backend, 'out' = backend -> client.
    try:
        while True:
            data = src.recv(BUFFER)
            if not data:
                break
            dst.sendall(data)
            _add_bytes(direction, len(data))
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client, backends_path):
    # Count this connection for its whole lifetime: this runs in its own thread
    # (spawned per accept), so joining the relay below does not block accepts.
    _conn_opened()
    _add_accepted()  # cumulative: feeds the new-connections/s NLCU dimension
    try:
        backends = read_backends(backends_path)
        if not backends:
            log("no backend in the pool; closing client")
            client.close()
            return
        host, port = pick_backend(backends)
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as err:
            # The client's request is usually still unread here, so close()
            # makes the kernel send a RST (ECONNRESET at the client). Log it.
            log(f"upstream {host}:{port} failed ({err}); resetting client")
            client.close()
            return
        # The 10 s above is for the connect only. Left on the socket it also
        # bounded every recv() in the relay, so the LB itself cut any connection
        # whose backend stayed silent for 10 s: every slowloris connection (the
        # backend never answers an unfinished request) and any benign request
        # queued behind a saturated Apache. A real LB keeps these open.
        upstream.settimeout(None)
        _backend_delta((host, port), +1)
        try:
            # Bidirectional relay. One thread each way; connections are held
            # open for as long as the client keeps them (this is what a
            # Slowloris exploits). The relay keeps going even if this backend is
            # removed from the pool meanwhile (NLB deregistration semantics).
            t1 = threading.Thread(target=pipe, args=(client, upstream, 'in'), daemon=True)
            t2 = threading.Thread(target=pipe, args=(upstream, client, 'out'), daemon=True)
            t1.start()
            t2.start()
            # Block until the relay is done so the count reflects the live connection.
            t1.join()
            t2.join()
        finally:
            _backend_delta((host, port), -1)
    finally:
        _conn_closed()


def main():
    listen_ip = sys.argv[1]
    listen_port = int(sys.argv[2])
    backends_path = sys.argv[3]

    fd_limit = raise_fd_limit()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((listen_ip, listen_port))
    server.listen(1024)
    log(f"listening on {listen_ip}:{listen_port} (open files limit {fd_limit})")

    # Publish the live open-connection count for the autoscaler to read.
    threading.Thread(target=_publish_count_loop, daemon=True).start()

    while True:
        try:
            client, _ = server.accept()
        except OSError as err:
            # EMFILE/ENFILE: out of descriptors. Without a pause this loop spins
            # at 100% CPU, starving the relay threads while clients wait.
            log(f"accept failed ({err})")
            if err.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                time.sleep(0.05)
            continue
        threading.Thread(target=handle, args=(client, backends_path), daemon=True).start()


if __name__ == '__main__':
    main()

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

# Brief: Flow de-duplication and labelling for the EDoS dataset (audit #1, #2).
# Pure functions over CICFlowMeter CSV rows so they can be unit-tested offline,
# away from the Docker topology. edos.py's convertPcap() calls process_rows().
#
# #1 De-dup: the load balancer proxies on the SAME /24, so every request crosses
#    br0 twice -- client<->LB (the edge) and LB<->backend (the internal hop). The
#    dataset is the EDGE viewpoint (resolved decision #1), where a real detector
#    would sit. We keep client/attacker<->LB flows and DROP any flow that touches
#    a backend replica. Keying on the backend endpoint (not "Src IP == LB") makes
#    this robust to the direction flips below.
#
# #2 Labelling: CICFlowMeter leaves Label empty/placeholder. We fill it by IP
#    range (resolved decision #2: only external attackers on .103-.254). Because
#    tshark rotates the pcap mid-capture, a long slow connection can be cut and,
#    missing its SYN, CICFlowMeter infers the WRONG direction (Src/Dst flipped).
#    So the label checks BOTH endpoints against the attacker range, never Src
#    alone -- a flipped attack flow is still labelled attack.

from typing import List, Tuple

# Host-role ranges on the EDoS /23 (mirror the allocation in edos_config:
# web_ip = 20+i, client_ip = 50+i then 192.168.101.(i-49), attacker_ip = 102+i,
# lb_vip = .10). Kept as a superset of the configured fleet sizes so it stays
# valid as they grow: each range spans its whole collision-free block.
# Roles are decided on the FULL address, not the last octet alone: on the /23,
# 192.168.101.10 is a client, not the LB.
NET_MAIN = '192.168.100.'          # LB, replicas, clients l1-l49, attackers
NET_CLIENTS2 = '192.168.101.'      # extra benign clients l50+ (.1-.254)
LB_OCTET = 10
BACKEND_OCTETS = range(21, 51)    # web replica IP slots (.21-.50)
CLIENT_OCTETS = range(51, 100)    # benign clients l1..l49 (.51-.99)
CLIENT2_OCTETS = range(1, 255)    # benign clients l50..l303 (192.168.101.1-.254)
ATTACKER_OCTETS = range(103, 255)  # external attackers a1..a152 (.103-.254)

# CICFlowMeter column headers we touch.
COL_SRC = 'Src IP'
COL_DST = 'Dst IP'
COL_LABEL = 'Label'

LABEL_ATTACK = 'attack'
LABEL_BENIGN = 'benign'
LABEL_UNKNOWN = 'unknown'


def _last_octet(ip: str):
    try:
        return int(ip.strip().split('.')[-1])
    except (ValueError, AttributeError, IndexError):
        return None


def _split(ip: str):
    """(network prefix 'a.b.c.', last octet) or (None, None)."""
    try:
        ip = ip.strip()
        net, last = ip.rsplit('.', 1)
        return net + '.', int(last)
    except (ValueError, AttributeError):
        return None, None


def is_lb(ip: str) -> bool:
    net, octet = _split(ip)
    return net == NET_MAIN and octet == LB_OCTET


def classify(ip: str) -> str:
    """Map an IP to a host role on the testbed /23."""
    net, octet = _split(ip)
    if octet is None:
        return 'other'
    if net == NET_CLIENTS2:
        return 'client' if octet in CLIENT2_OCTETS else 'other'
    if net != NET_MAIN:
        return 'other'
    if octet == LB_OCTET:
        return 'lb'
    if octet in BACKEND_OCTETS:
        return 'backend'
    if octet in CLIENT_OCTETS:
        return 'client'
    if octet in ATTACKER_OCTETS:
        return 'attacker'
    return 'other'


def label_for(src_ip: str, dst_ip: str) -> str:
    """Ground-truth label from BOTH endpoints (flip-robust)."""
    roles = {classify(src_ip), classify(dst_ip)}
    if 'attacker' in roles:
        return LABEL_ATTACK
    if 'client' in roles:
        return LABEL_BENIGN
    return LABEL_UNKNOWN


def is_internal_hop(src_ip: str, dst_ip: str) -> bool:
    """True if the flow touches a backend replica -- the LB<->backend internal
    hop we drop to keep only the edge viewpoint."""
    roles = {classify(src_ip), classify(dst_ip)}
    return 'backend' in roles


def process_rows(header: str, data_lines: List[str]) -> Tuple[str, List[str], dict]:
    """De-duplicate (drop the internal hop) and label a block of CICFlowMeter
    rows sharing `header`.

    Returns (out_header, kept_rows, stats). If the header has no Label column it
    is appended. Rows whose Src/Dst columns can't be located are kept unchanged
    and counted as 'malformed' so nothing is silently dropped.
    """
    fields = header.split(',')
    try:
        i_src = fields.index(COL_SRC)
        i_dst = fields.index(COL_DST)
    except ValueError:
        # Unexpected header: pass the block through untouched rather than
        # mangle it, and say so via stats.
        return header, [ln for ln in data_lines if ln.strip()], {
            'kept': 0, 'dropped_internal': 0, 'attack': 0, 'benign': 0,
            'unknown': 0, 'malformed': len([l for l in data_lines if l.strip()]),
            'no_src_dst_column': True}

    has_label = COL_LABEL in fields
    if has_label:
        i_label = fields.index(COL_LABEL)
        out_header = header
    else:
        i_label = len(fields)
        out_header = header + ',' + COL_LABEL

    stats = {'kept': 0, 'dropped_internal': 0, 'attack': 0, 'benign': 0,
             'unknown': 0, 'malformed': 0, 'no_src_dst_column': False}
    kept: List[str] = []
    width = len(fields)

    for line in data_lines:
        if not line.strip():
            continue
        if line.startswith('Flow ID') or line == header:
            # A repeated header line from a concatenated file: skip it.
            continue
        cols = line.split(',')
        if len(cols) < max(i_src, i_dst) + 1:
            kept.append(line)
            stats['malformed'] += 1
            continue
        src, dst = cols[i_src], cols[i_dst]
        if is_internal_hop(src, dst):
            stats['dropped_internal'] += 1
            continue
        label = label_for(src, dst)
        stats[label] += 1
        if has_label:
            if len(cols) <= i_label:
                cols += [''] * (i_label - len(cols) + 1)
            cols[i_label] = label
            kept.append(','.join(cols))
        else:
            # Pad short rows to the header width before appending the label, so
            # the Label value stays aligned with its column.
            if len(cols) < width:
                cols += [''] * (width - len(cols))
            kept.append(','.join(cols) + ',' + label)
        stats['kept'] += 1

    return out_header, kept, stats


# --- Connection consolidation (audit D1) -----------------------------------
# CICFlowMeter splits one TCP connection into several rows: the main flow, an
# "inverted" fragment (Src/Dst swapped, often with a NEGATIVE Flow Duration)
# and 1-packet FIN/ACK fragments emitted after it closed the flow. In the 21h39
# run that made 35,931 rows for ~10k connections. final_report.csv is kept as is
# (it is the flow-level dataset); consolidate_rows() builds a connection-level
# view next to it (final_report_conn.csv).
#
# Grouping key: the normalized 5-tuple (sorted endpoints + protocol). The same
# tuple can be a NEW connection when a client port is reused, so inside a group,
# ordered by start time, a fragment opens a new connection when
#   * it carries a SYN and starts more than CONN_SYN_GAP_S after the current
#     connection ended (a SYN that close is a duplicate/retransmission), or
#   * it starts more than CONN_MAX_GAP_S after the current connection ended.
# On the 21h39 run, continuation fragments without SYN never start more than
# 60 s after the previous one, and new SYNs on a reused tuple start >= 30 s after.
#
# Time: CICFlowMeter's Timestamp column is the flow start in the converter
# container's clock, which is UTC (the 21h39 run: local 21:41 -03:00 is written
# "07/12/2026 12:41:00 AM"), with 1 s resolution. The output carries the epoch
# explicitly ("Start Epoch (s)", timezone-free) next to "Start Time (UTC)".
# Because of the 1 s resolution, a merged duration is accurate to ~1 s; it is
# never shorter than the longest positive fragment duration.

import csv as _csv
from datetime import datetime as _dt, timezone as _tz
from statistics import median as _median

CIC_TS_FORMAT = '%d/%m/%Y %I:%M:%S %p'
CONN_SYN_GAP_S = 2.0
CONN_MAX_GAP_S = 120.0

CONN_HEADER = [
    'Conn ID', 'Client IP', 'Client Port', 'Server IP', 'Server Port',
    'Protocol', 'Start Time (UTC)', 'Start Epoch (s)', 'End Epoch (s)',
    'Duration (us)', 'Fwd Packets (client->server)',
    'Bwd Packets (server->client)', 'Fwd Bytes (client->server)',
    'Bwd Bytes (server->client)', 'SYN Flag Count', 'FIN Flag Count',
    'RST Flag Count', 'Fragments', 'Negative Duration Fragments', 'Label']

_LABEL_RANK = {LABEL_ATTACK: 3, LABEL_BENIGN: 2, LABEL_UNKNOWN: 1}


def cic_timestamp_to_epoch(text: str, utc_offset_s: float = 0.0):
    """CICFlowMeter 'Timestamp' (dd/mm/yyyy hh:mm:ss AM/PM, converter clock =
    UTC) -> epoch seconds. utc_offset_s is the converter clock's offset from UTC
    (0 for the testbed). Returns None if it does not parse."""
    text = (text or '').strip()
    for fmt in (CIC_TS_FORMAT, '%d/%m/%Y %H:%M:%S', '%Y-%m-%d %H:%M:%S'):
        try:
            t = _dt.strptime(text, fmt).replace(tzinfo=_tz.utc).timestamp()
            return t - utc_offset_s
        except ValueError:
            continue
    return None


def _norm(name: str) -> str:
    return ''.join(c for c in name.lower() if c.isalnum())


def _find_col(header, *candidates):
    """Index of the first header matching one of the candidate names, compared
    without case/spaces/punctuation (CICFlowMeter versions differ slightly, e.g.
    'Total Fwd Packet' vs 'Total Fwd Packets'). None if absent."""
    normed = [_norm(h) for h in header]
    for cand in candidates:
        c = _norm(cand)
        for i, h in enumerate(normed):
            if h == c or h == c + 's' or h + 's' == c:
                return i
    return None


def _num(cols, i, default=0.0):
    if i is None or i >= len(cols):
        return default
    try:
        return float(cols[i])
    except ValueError:
        return default


def _server_side(a, b):
    """Which endpoint ((ip, port), ...) is the server: the LB VIP if present,
    else the lower port."""
    if is_lb(a[0]):
        return a, b
    if is_lb(b[0]):
        return b, a
    try:
        return (a, b) if int(a[1]) <= int(b[1]) else (b, a)
    except ValueError:
        return b, a


def consolidate_rows(header: List[str], rows: List[List[str]],
                     utc_offset_s: float = 0.0,
                     syn_gap_s: float = CONN_SYN_GAP_S,
                     max_gap_s: float = CONN_MAX_GAP_S):
    """Merge CICFlowMeter fragments into connections.

    header: list of column names; rows: lists of values (as read by csv).
    Returns (CONN_HEADER, out_rows, stats). Packets/bytes/flags are summed (and
    oriented client->server), start = min start, end = max end, duration
    recomputed, label = strongest of the fragments (attack > benign > unknown).
    """
    ix = {
        'src': _find_col(header, 'Src IP', 'Source IP'),
        'sport': _find_col(header, 'Src Port', 'Source Port'),
        'dst': _find_col(header, 'Dst IP', 'Destination IP'),
        'dport': _find_col(header, 'Dst Port', 'Destination Port'),
        'proto': _find_col(header, 'Protocol'),
        'ts': _find_col(header, 'Timestamp'),
        'dur': _find_col(header, 'Flow Duration'),
        'fpk': _find_col(header, 'Total Fwd Packet', 'Tot Fwd Pkts'),
        'bpk': _find_col(header, 'Total Bwd packets', 'Tot Bwd Pkts'),
        'fby': _find_col(header, 'Total Length of Fwd Packet', 'TotLen Fwd Pkts'),
        'bby': _find_col(header, 'Total Length of Bwd Packet', 'TotLen Bwd Pkts'),
        'syn': _find_col(header, 'SYN Flag Count', 'SYN Flag Cnt'),
        'fin': _find_col(header, 'FIN Flag Count', 'FIN Flag Cnt'),
        'rst': _find_col(header, 'RST Flag Count', 'RST Flag Cnt'),
        'label': _find_col(header, COL_LABEL),
    }
    required = ('src', 'sport', 'dst', 'dport', 'proto', 'ts')
    missing = [k for k in required if ix[k] is None]
    if missing:
        raise ValueError(f"final_report header lacks columns: {missing}")
    need = max(ix[k] for k in required)

    stats = {'rows_in': 0, 'rows_unparsed': 0, 'negative_duration_rows_in': 0,
             'dropped_internal': 0,
             'tuples': 0, 'connections': 0, 'port_reuse_splits': 0,
             'negative_duration_conns_out': 0, 'labels_in': {}, 'labels_out': {}}
    groups = {}
    for cols in rows:
        if not cols or all(not c.strip() for c in cols):
            continue
        stats['rows_in'] += 1
        label = (cols[ix['label']].strip() if ix['label'] is not None
                 and ix['label'] < len(cols) else '') or LABEL_UNKNOWN
        stats['labels_in'][label] = stats['labels_in'].get(label, 0) + 1
        start = cic_timestamp_to_epoch(cols[ix['ts']], utc_offset_s) \
            if len(cols) > need else None
        if start is None:
            stats['rows_unparsed'] += 1
            continue
        dur = _num(cols, ix['dur'])
        if dur < 0:
            stats['negative_duration_rows_in'] += 1
        a = (cols[ix['src']].strip(), cols[ix['sport']].strip())
        b = (cols[ix['dst']].strip(), cols[ix['dport']].strip())
        if is_internal_hop(a[0], b[0]):
            # Runs labelled before the backend range was widened to .21-.50
            # (commit 5be0bdd) still hold LB<->replica hops: drop them here too.
            stats['dropped_internal'] += 1
            continue
        proto = cols[ix['proto']].strip()
        key = (min(a, b), max(a, b), proto)
        groups.setdefault(key, []).append({
            'start': start, 'end': start + max(dur, 0.0) / 1e6,
            'dur': dur, 'src': a,
            'fpk': _num(cols, ix['fpk']), 'bpk': _num(cols, ix['bpk']),
            'fby': _num(cols, ix['fby']), 'bby': _num(cols, ix['bby']),
            'syn': _num(cols, ix['syn']), 'fin': _num(cols, ix['fin']),
            'rst': _num(cols, ix['rst']), 'label': label})
    stats['tuples'] = len(groups)

    conns = []
    for (e1, e2, proto), frags in groups.items():
        server, client = _server_side(e1, e2)
        frags.sort(key=lambda f: (f['start'], f['end']))
        cur = None
        n_in_tuple = 0
        for f in frags:
            if cur is not None:
                gap = f['start'] - cur['end']
                new = (f['syn'] > 0 and gap > syn_gap_s) or gap > max_gap_s
                if new:
                    stats['port_reuse_splits'] += 1
            if cur is None or new:
                n_in_tuple += 1
                cur = {'client': client, 'server': server, 'proto': proto,
                       'n': n_in_tuple, 'start': f['start'], 'end': f['end'],
                       'maxdur': 0.0, 'fpk': 0.0, 'bpk': 0.0, 'fby': 0.0,
                       'bby': 0.0, 'syn': 0.0, 'fin': 0.0, 'rst': 0.0,
                       'frags': 0, 'neg': 0, 'label': f['label']}
                conns.append(cur)
            # Orient the fragment client->server before summing.
            fwd_is_client = f['src'] == client
            cur['fpk'] += f['fpk'] if fwd_is_client else f['bpk']
            cur['bpk'] += f['bpk'] if fwd_is_client else f['fpk']
            cur['fby'] += f['fby'] if fwd_is_client else f['bby']
            cur['bby'] += f['bby'] if fwd_is_client else f['fby']
            for k in ('syn', 'fin', 'rst'):
                cur[k] += f[k]
            cur['start'] = min(cur['start'], f['start'])
            cur['end'] = max(cur['end'], f['end'])
            cur['maxdur'] = max(cur['maxdur'], f['dur'])
            cur['frags'] += 1
            cur['neg'] += 1 if f['dur'] < 0 else 0
            if _LABEL_RANK.get(f['label'], 0) > _LABEL_RANK.get(cur['label'], 0):
                cur['label'] = f['label']

    conns.sort(key=lambda c: (c['start'], c['client'], c['server']))
    out = []
    syn_tcp = []
    for c in conns:
        dur_us = max(int(round((c['end'] - c['start']) * 1e6)),
                     int(c['maxdur']))
        if dur_us < 0:
            stats['negative_duration_conns_out'] += 1
        stats['labels_out'][c['label']] = stats['labels_out'].get(c['label'], 0) + 1
        if c['proto'] == '6':
            syn_tcp.append(c['syn'])
        cid = (f"{c['client'][0]}-{c['client'][1]}-{c['server'][0]}-"
               f"{c['server'][1]}-{c['proto']}-{c['n']}")
        out.append([
            cid, c['client'][0], c['client'][1], c['server'][0], c['server'][1],
            c['proto'],
            _dt.fromtimestamp(c['start'], _tz.utc).strftime('%Y-%m-%d %H:%M:%S'),
            f"{c['start']:.0f}", f"{c['end']:.6f}", str(dur_us),
            f"{c['fpk']:.0f}", f"{c['bpk']:.0f}", f"{c['fby']:.0f}",
            f"{c['bby']:.0f}", f"{c['syn']:.0f}", f"{c['fin']:.0f}",
            f"{c['rst']:.0f}", str(c['frags']), str(c['neg']), c['label']])
    stats['connections'] = len(out)
    # Diagnostic: an intact TCP handshake has 2 SYN-flagged packets (SYN,
    # SYN-ACK). A median of 4 means every packet was captured twice (e.g. on
    # the client's and on the LB's switch port), so packet/byte totals of the
    # dataset are doubled.
    stats['median_syn_per_tcp_conn'] = _median(syn_tcp) if syn_tcp else None
    return list(CONN_HEADER), out, stats


def consolidate_file(in_path: str, out_path: str = None,
                     utc_offset_s: float = 0.0) -> dict:
    """Read final_report.csv, write the connection-level CSV (default:
    final_report_conn.csv next to it; the input is not modified)."""
    import os
    if out_path is None:
        out_path = os.path.join(os.path.dirname(os.path.abspath(in_path)),
                                'final_report_conn.csv')
    with open(in_path, newline='') as f:
        reader = _csv.reader(f)
        header = next(reader)
        rows = [r for r in reader if r and not r[0].startswith('Flow ID')]
    out_header, out_rows, stats = consolidate_rows(header, rows, utc_offset_s)
    with open(out_path, 'w', newline='') as f:
        w = _csv.writer(f, lineterminator='\n')
        w.writerow(out_header)
        w.writerows(out_rows)
    stats['out_path'] = out_path
    return stats


def _main(argv=None):
    import argparse
    import json
    ap = argparse.ArgumentParser(
        description='Consolidate CICFlowMeter fragments of final_report.csv '
                    'into one row per connection (final_report_conn.csv).')
    ap.add_argument('final_report')
    ap.add_argument('--out', default=None)
    ap.add_argument('--utc-offset-s', type=float, default=0.0,
                    help="offset of the CICFlowMeter clock from UTC (default 0)")
    a = ap.parse_args(argv)
    stats = consolidate_file(a.final_report, a.out, a.utc_offset_s)
    print(json.dumps(stats, indent=2))


if __name__ == '__main__':
    _main()

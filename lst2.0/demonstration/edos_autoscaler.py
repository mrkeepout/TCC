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

# Brief: Elastic autoscaler for the EDoS testbed. Runs on the host in a daemon
# thread. It samples the load signal (active connections on the LB VIP),
# provisions/decommissions web replicas through the LST Node API, keeps the LB
# backend pool in sync, and meters the cost the attack inflates.
#
# Reference model: Amazon EC2 Auto Scaling group behind a Network Load Balancer
# (TCP listener). Every behaviour below follows the documented default of those
# services; the source of each default is cited in edos_config.py.
#   * ALARMS    -- the load signal is aggregated into 60 s datapoints (CloudWatch
#                  period) and a scaling action needs N consecutive breaching
#                  datapoints (3 to scale out, 15 to scale in), evaluated once
#                  per datapoint, followed by the 300 s default cooldown.
#   * BOOT + HEALTH CHECKS -- a new replica is billed from launch but only
#                  enters the pool after it is registered and passes
#                  HealthyThresholdCount (5) consecutive TCP health checks spaced
#                  HealthCheckIntervalSeconds (30 s) apart, run from the LB.
#   * DEREGISTRATION DELAY -- on scale-in the replica leaves the pool (no new
#                  connections), its open connections keep flowing for the
#                  delay (300 s), then the replica is deleted; the connections
#                  still open at that moment are cut and counted.
#   * BILLING   -- per second with a 60 s minimum, from launch until deletion,
#                  including boot, health checks and draining.
#   * NLCU cost -- compute + NLB capacity units (max of active connections, new
#                  connections/s and processed GB/h) + data transfer OUT only.

import os
import random
import shlex
import subprocess
import threading
import time
from collections import deque
from pathlib import Path

import edos_config as cfg


LB_BACKENDS_LOCAL = 'loadbalancer/backends.txt'
LB_BACKENDS_REMOTE = '/home/backends.txt'

# Replica lifecycle states.
WARMING = 'warming'    # billed, NOT in the pool yet (booting / initial health checks)
ACTIVE = 'active'      # in the pool, serving
DRAINING = 'draining'  # billed, out of the pool, deregistration delay running

COST_CSV_HEADER = (
    "timestamp,active_replicas,active_conns,cumulative_cost,"
    "warming,active,draining,new_conns_per_s,bytes_per_s,"
    "vm_cost,lcu_cost,bw_cost,"
    "bytes_in_per_s,bytes_out_per_s,nlcu,billed,host_cpu_pct,host_mem_pct,cut_conns\n")


def _c(name, default):
    return getattr(cfg, name, default)


# --- Pure helpers (unit-tested in test_edos_autoscaler.py) ----------------
def lb_capacity_units(price, active_conns, new_conns_per_s, processed_bytes_per_s):
    # Load balancer capacity units consumed in one interval: the cloud charges
    # the HIGHEST of the dimensions. For an AWS NLB with a TCP listener (NLCU):
    # 100,000 active connections, 800 new connections/s, 1 GB processed per
    # hour (both directions). A dimension whose size is 0/None is not billed.
    dims = []
    for value, key, default in (
            (active_conns, 'lcu_active_conn_dim', 100000.0),
            (new_conns_per_s, 'lcu_new_conn_dim', 800.0)):
        size = price.get(key, default)
        if size:
            dims.append(value / size)
    gb_dim = price.get('lcu_processed_gb_per_h_dim', 0.0)
    if gb_dim:
        dims.append((processed_bytes_per_s * 3600.0 / 1e9) / gb_dim)
    return max(dims) if dims else 0.0


def interval_cost(price, dt, billed, active_conns, new_conns_per_s,
                  bytes_in, bytes_out):
    # Cost of one interval of dt seconds. bytes_in/bytes_out are the bytes the
    # LB relayed in that interval (client->LB and LB->client). Returns
    # (vm, lcu, bw, processed, nlcu).
    processed_per_s = (bytes_in + bytes_out) / dt if dt > 0 else 0.0
    nlcu = lb_capacity_units(price, active_conns, new_conns_per_s, processed_per_s)
    vm = billed * price.get('p_vm_per_sec', 0.0) * dt
    lcu = price.get('p_lcu_per_sec', 0.0) * nlcu * dt
    # Data transfer is charged only on the bytes going OUT to the client; AWS
    # (like Azure and GCP) does not charge inbound data transfer.
    bw = price.get('p_bw_per_gb', 0.0) * (bytes_out / 1e9)
    # Per-GB data-processing charge, for clouds that bill it outside a
    # capacity unit (GCP); 0 for AWS NLB, whose processed bytes are an NLCU dim.
    processed = price.get('p_processed_per_gb', 0.0) * ((bytes_in + bytes_out) / 1e9)
    return vm, lcu, bw, processed, nlcu


class PeriodAggregator:
    # Turns per-tick samples into CloudWatch-style datapoints: the Average of
    # the samples inside each period. Periods start when the aggregator starts
    # (CloudWatch uses a sliding window not aligned to the wall clock). A period
    # with no sample yields None (missing datapoint).
    def __init__(self, period_s, start):
        self.period = float(period_s)
        self.start = start
        self._idx = 0
        self._sums = {}
        self._n = 0

    def add(self, now, **values):
        closed = []
        idx = int((now - self.start) // self.period)
        while idx > self._idx:
            if self._n:
                closed.append({k: v / self._n for k, v in self._sums.items()})
            else:
                closed.append(None)
            self._sums, self._n = {}, 0
            self._idx += 1
        for k, v in values.items():
            self._sums[k] = self._sums.get(k, 0.0) + v
        self._n += 1
        return closed


class ThresholdAlarm:
    # CloudWatch metric alarm with EvaluationPeriods = DatapointsToAlarm = N:
    # ALARM when the last N datapoints all breach the threshold. A missing
    # datapoint never breaches (no scaling on insufficient data).
    def __init__(self, threshold, above, periods):
        self.threshold = threshold
        self.above = above
        self.history = deque(maxlen=max(1, int(periods)))

    def push(self, value):
        if value is None:
            self.history.append(False)
        elif self.above:
            self.history.append(value > self.threshold)
        else:
            self.history.append(value < self.threshold)

    @property
    def in_alarm(self):
        return len(self.history) == self.history.maxlen and all(self.history)


class HostSampler:
    # Host CPU and memory utilisation from /proc (the autoscaler runs on the
    # host). Returns None where /proc is unavailable (e.g. on Windows).
    def __init__(self, proc='/proc'):
        self._proc = proc
        self._prev = None

    def cpu_pct(self):
        try:
            with open(os.path.join(self._proc, 'stat')) as f:
                fields = [float(x) for x in f.readline().split()[1:9]]
        except (OSError, ValueError):
            return None
        idle = fields[3] + fields[4]          # idle + iowait
        total = sum(fields)
        prev, self._prev = self._prev, (idle, total)
        if prev is None or total <= prev[1]:
            return None
        return 100.0 * (1.0 - (idle - prev[0]) / (total - prev[1]))

    def mem_pct(self):
        info = {}
        try:
            with open(os.path.join(self._proc, 'meminfo')) as f:
                for line in f:
                    key, _, rest = line.partition(':')
                    info[key] = float(rest.split()[0])
        except (OSError, ValueError, IndexError):
            return None
        total, avail = info.get('MemTotal'), info.get('MemAvailable')
        if not total or avail is None:
            return None
        return 100.0 * (1.0 - avail / total)


class Replica:
    def __init__(self, index, node, now, ip=None):
        self.index = index
        self.node = node
        self.ip = ip
        self.state = WARMING
        self.start = now         # billing start (launch)
        self.state_since = now   # when it entered the current state
        self.end = None          # set when deleted (billing stops)
        # Registration with the target group happens after the boot delay;
        # health checks run from then on, every HC interval.
        self.registered_at = now + _c('WARMUP_SECONDS', 0)
        self.next_hc = self.registered_at
        self.hc_streak = 0
        self.hc_pending = False


class Autoscaler(threading.Thread):
    # Params:
    #   Switch bridge: the switch every replica connects to
    #   String lb_name: container name of the load balancer
    #   callable log: printing function (e.g. printTerm)
    #   callable clock: time source (tests inject a fake clock)
    def __init__(self, bridge, lb_name, log, clock=time.time):
        super().__init__(daemon=True)
        self._bridge = bridge
        self._lb_name = lb_name
        self._log = log
        self._clock = clock
        self._running = True
        self._replicas = []        # all live replicas (any state), provisioning order
        self._next_index = 0
        self._last_slot = 0        # last web IP slot handed out (cycles)
        self._last_action = None   # time of the last scaling action (cooldown)
        self._rng = random.Random(_c('SEED', 0))
        self._sync_health_checks = False   # tests run the probe inline
        # Scaling alarms (CloudWatch period + consecutive datapoints).
        self._period = _c('METRIC_PERIOD_S', 60)
        self._metric = None        # PeriodAggregator, created when the loop starts
        self._up_alarm = ThresholdAlarm(cfg.SCALE_UP_CONN, True,
                                        _c('SCALE_OUT_EVAL_PERIODS', 3))
        down_periods = max(1, round(_c('SCALE_DOWN_STABILIZATION_S', 900) / self._period))
        self._down_alarm = ThresholdAlarm(cfg.SCALE_DOWN_CONN, False, down_periods)
        # Rate baselines for the cost model.
        self._prev_time = 0.0
        self._prev_accepted = 0
        self._prev_bytes = 0
        self._prev_in = 0
        self._prev_out = 0
        self._split_bytes = True
        self._host = HostSampler()
        # Cost / accounting.
        self._price = getattr(cfg, 'PRICING', {})
        self.vm_cost = 0.0
        self.lcu_cost = 0.0
        self.bw_cost = 0.0
        self.cost = 0.0
        self.replica_seconds = 0.0
        self.quantum_penalty = 0.0   # extra charged by the billing quantum
        self.scale_up_events = 0
        self.scale_down_events = 0
        self.cut_conns_total = 0     # connections cut when draining replicas were deleted
        self._cut_tick = 0

    # --- Replica lifecycle ------------------------------------------------
    def _launch_node(self, name, ip):
        from host import Host
        node = Host(name)
        if getattr(cfg, 'PYDASH_ENABLED', False):
            media_dir = Path(cfg.PYDASH_MEDIA_DIR).expanduser().resolve()
            media_path = cfg.PYDASH_MEDIA_URL_PATH.strip('/')
            if not media_path or '..' in Path(media_path).parts:
                raise ValueError("PYDASH_MEDIA_URL_PATH must be a safe URL path")
            destination = f"/var/www/html/{media_path}"
            docker_command = shlex.join([
                "docker", "run", "-d", "--network=none", "--privileged",
                "--mount",
                f"type=bind,source={media_dir},target={destination},readonly",
                f"--name={name}", "--dns=8.8.8.8", cfg.webserver,
            ])
            node.instantiate(cfg.webserver, dockerCommand=docker_command)
        else:
            node.instantiate(cfg.webserver)
        workers = int(_c('REPLICA_MAX_WORKERS', 0) or 0)
        if workers > 0:
            # Smaller instance: cap Apache before the replica is attached.
            node.run(cfg.apache_capacity_cmd(workers))
        node.connect(self._bridge)
        node.setIp(ip, cfg.mask, self._bridge)
        node.setDefaultGateway(cfg.gateway, self._bridge)
        return node

    def _provision(self, immediate=False):
        self._next_index += 1
        i = self._next_index
        name = f"w{i}"
        ip = cfg.web_ip(self._take_slot())
        now = self._clock()
        node = self._launch_node(name, ip)
        r = Replica(i, node, now, ip)
        if immediate:
            # Baseline pool: the service was already in service before the run.
            r.state = ACTIVE
            self._log(f"[autoscaler] Réplica {name} ({ip}) iniciada e já atendendo "
                      f"(pool inicial)")
        else:
            hc = _c('HC_HEALTHY_THRESHOLD', 5) * _c('HC_INTERVAL_S', 30)
            self._log(f"[autoscaler] AUMENTANDO: criando a réplica {name} ({ip}); "
                      f"entra no pool após o boot ({_c('WARMUP_SECONDS', 0)}s) e "
                      f"{_c('HC_HEALTHY_THRESHOLD', 5)} health checks seguidos "
                      f"(~{hc}s)")
        self._replicas.append(r)
        self.scale_up_events += 1
        self._sync_backends()

    def _take_slot(self):
        # Replica names grow forever (w10, w11, ...) but IPs come from a fixed
        # block. Before, the IP followed the name, so from w10 on the replicas
        # left .21-.29: their LB<->replica hops escaped de-duplication (thousands
        # of unlabelled flows in final_report.csv) and w31 would have taken l1's
        # address. Cycle through the slots, skipping live ones, so a freed IP is
        # reused as late as possible (stale ARP entries long gone).
        used = {r.ip for r in self._replicas}
        slots = cfg.WEB_IP_SLOTS
        for step in range(1, slots + 1):
            slot = (self._last_slot + step - 1) % slots + 1
            if cfg.web_ip(slot) not in used:
                self._last_slot = slot
                return slot
        raise RuntimeError(f"all {slots} web IP slots are in use")

    def _pick_for_termination(self, now):
        # Candidates: every instance still counted in the desired capacity
        # (warming + active); draining ones are already leaving.
        cands = [r for r in self._replicas if r.state in (WARMING, ACTIVE)]
        if not cands:
            return None
        policy = _c('TERMINATION_POLICY', 'NewestInstance')
        if policy == 'OldestInstance':
            return min(cands, key=lambda r: r.start)
        if policy == 'Default':
            # Single AZ and a single launch template: the default policy falls
            # through to "closest to the next billing hour", ties at random.
            best = max((now - r.start) % 3600 for r in cands)
            ties = [r for r in cands if (now - r.start) % 3600 == best]
            return self._rng.choice(ties)
        # NewestInstance (AWS predefined termination policy).
        return max(cands, key=lambda r: (r.start, r.index))

    def _decommission(self):
        now = self._clock()
        r = self._pick_for_termination(now)
        if r is None:
            return
        self.scale_down_events += 1
        was = r.state
        if was == WARMING and now < r.registered_at:
            # Still booting, never registered with the target group: nothing to
            # deregister, the instance is terminated right away.
            self._log(f"[autoscaler] REDUZINDO: réplica w{r.index} cancelada "
                      f"durante o boot (ainda não registrada no balanceador)")
            self._terminate(r, now, cut=0)
            self._replicas = [x for x in self._replicas if x is not r]
            self._sync_backends()
            return
        r.state = DRAINING
        r.state_since = now
        self._log(f"[autoscaler] REDUZINDO: réplica w{r.index} saiu do pool; "
                  f"{self._drain_timeout()}s de deregistration delay para as "
                  f"conexões em andamento")
        # Remove it from the pool first so no new connection is routed to it.
        self._sync_backends()

    def _terminate(self, r, now, cut):
        r.end = now
        self._bill_quantum_shortfall(r)
        self._cut_tick += cut
        self.cut_conns_total += cut
        r.node.delete()

    def _health_checks(self, now):
        # NLB active health checks (TCP connect from the LB), one every
        # HC_INTERVAL_S per registered target still in its initial checks.
        for r in self._replicas:
            if r.state != WARMING or r.hc_pending or now < r.next_hc:
                continue
            r.next_hc = now + _c('HC_INTERVAL_S', 30)
            if self._sync_health_checks:
                self._hc_record(r, self._probe(r.ip))
            else:
                r.hc_pending = True
                threading.Thread(target=lambda rr=r: self._hc_record(rr, self._probe(rr.ip)),
                                 daemon=True).start()

    def _hc_record(self, r, ok):
        r.hc_streak = r.hc_streak + 1 if ok else 0
        r.hc_pending = False

    def _probe(self, ip):
        # One TCP health check, run from inside the LB container (like the NLB
        # nodes do), with the TCP health check timeout.
        timeout = _c('HC_TIMEOUT_S', 10)
        code = ("import socket,sys;"
                f"socket.create_connection(({ip!r},{int(cfg.TARGET_PORT)}),timeout={timeout}).close()")
        try:
            res = subprocess.run(["docker", "exec", self._lb_name, "python3", "-c", code],
                                 capture_output=True, timeout=timeout + 10)
            return res.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            return False

    def _advance_lifecycle(self, backend_conns=None):
        # Promote replicas that passed the health checks and delete the ones
        # whose deregistration delay is over. Re-syncs the pool if membership
        # changed. backend_conns: {"ip:port": open connections} from the LB.
        now = self._clock()
        self._health_checks(now)
        changed = False
        removed = []
        for r in self._replicas:
            if r.state == WARMING and r.hc_streak >= _c('HC_HEALTHY_THRESHOLD', 5):
                r.state = ACTIVE
                r.state_since = now
                self._log(f"[autoscaler] Réplica w{r.index} passou nos health checks "
                          f"e entrou no pool ({now - r.start:.0f}s após o lançamento)")
                changed = True
            elif r.state == DRAINING:
                held = None
                if backend_conns is not None:
                    held = backend_conns.get(f"{r.ip}:{cfg.TARGET_PORT}", 0)
                elapsed = now - r.state_since
                early = (_c('DRAIN_EARLY_ON_ZERO_CONNS', False) and held == 0)
                if elapsed >= self._drain_timeout() or early:
                    cut = held or 0
                    self._terminate(r, now, cut)
                    note = (f"{cut} conexões ainda abertas foram cortadas" if held is not None
                            else "conexões abertas desconhecidas (leitura do LB falhou)")
                    self._log(f"[autoscaler] Réplica w{r.index} removida após "
                              f"{elapsed:.0f}s de draining (viva {r.end - r.start:.0f}s); "
                              f"{note}")
                    removed.append(r)
        if removed:
            self._replicas = [r for r in self._replicas if r not in removed]
            changed = True
        if changed:
            self._sync_backends()

    def _sync_backends(self):
        # Only ACTIVE replicas carry traffic (warming/draining are out of pool).
        lines = [f"{r.ip}:{cfg.TARGET_PORT}"
                 for r in self._replicas if r.state == ACTIVE]
        self._push_backends(lines)

    def _push_backends(self, lines):
        # Atomic replace: copy to a temp file inside the LB container, then
        # rename it over the live file (same filesystem -> atomic), so lb.py
        # never opens an empty or half-copied pool.
        with open(LB_BACKENDS_LOCAL, 'w') as f:
            f.write('\n'.join(lines) + '\n')
        tmp = LB_BACKENDS_REMOTE + '.tmp'
        res = subprocess.run(["docker", "cp", LB_BACKENDS_LOCAL, f"{self._lb_name}:{tmp}"],
                             capture_output=True)
        if res.returncode == 0:
            res = subprocess.run(["docker", "exec", self._lb_name, "mv", "-f", tmp,
                                  LB_BACKENDS_REMOTE], capture_output=True)
        if res.returncode != 0:
            self._log("[autoscaler] AVISO: falha ao atualizar o pool do balanceador: "
                      + res.stderr.decode('utf8', 'replace').strip())

    def provision_initial(self):
        # The baseline pool is already in service (serving from the start).
        for _ in range(cfg.MIN_REPLICAS):
            self._provision(immediate=True)

    # --- Pricing helpers --------------------------------------------------
    def _drain_timeout(self):
        return _c('DRAIN_TIMEOUT_SECONDS', 300)

    def _p(self, key, default):
        return self._price.get(key, default)

    def _bill_quantum_shortfall(self, r):
        # A replica billed per tick for its real life; if that life is shorter
        # than the quantum, top it up to the full quantum here (the yo-yo tax).
        quantum = self._p('billing_quantum_sec', 60.0)
        life = (r.end or self._clock()) - r.start
        if life < quantum:
            shortfall = quantum - life
            self.replica_seconds += shortfall
            extra = shortfall * self._p('p_vm_per_sec', 0.0)
            self.vm_cost += extra
            self.quantum_penalty += extra
            self.cost = self.vm_cost + self.lcu_cost + self.bw_cost
            self._log(f"[autoscaler] Réplica w{r.index} viveu só {life:.0f}s, mas a "
                      f"cobrança mínima é {quantum:.0f}s: +{shortfall:.0f}s cobrados")

    # --- Load signal ------------------------------------------------------
    def _read_lb_text(self, remote_path):
        res = subprocess.run(["docker", "exec", self._lb_name, "cat", remote_path],
                             capture_output=True)
        if res.returncode != 0:
            return None
        return res.stdout.decode('utf8', 'ignore')

    def _read_lb_file(self, remote_path):
        out = (self._read_lb_text(remote_path) or '').strip()
        if out:
            try:
                return int(out.splitlines()[0])
            except ValueError:
                pass
        return None

    def _read_backend_conns(self):
        text = self._read_lb_text('/home/lb_backend_conns')
        if text is None:
            return None
        conns = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    conns[parts[0]] = int(parts[1])
                except ValueError:
                    pass
        return conns

    def _active_connections(self):
        # Preferred signal: the LB's own count of live client connections
        # (/home/lb_conns) -- ground truth, unlike `ss`, which collapses to ~0
        # right when the attack saturates the backend.
        value = self._read_lb_file('/home/lb_conns')
        if value is not None:
            return value
        # Fallback: count established inbound connections on the VIP via `ss`.
        out = subprocess.run(
            f"docker exec {self._lb_name} ss -Hnt state established "
            f"'( sport = :{cfg.TARGET_PORT} )'",
            shell=True, capture_output=True).stdout.decode('utf8', 'ignore')
        return len([ln for ln in out.splitlines() if ln.strip()])

    def _counts(self):
        warming = sum(1 for r in self._replicas if r.state == WARMING)
        active = sum(1 for r in self._replicas if r.state == ACTIVE)
        draining = sum(1 for r in self._replicas if r.state == DRAINING)
        return warming, active, draining

    # --- Decision loop ----------------------------------------------------
    def _observe(self, now, conns):
        # Feed one sample of the load metric; each completed 60 s datapoint is
        # pushed to both alarms and the scaling policy is evaluated (CloudWatch
        # evaluates the alarms once per period and keeps invoking the Auto
        # Scaling action while the alarm stays in ALARM).
        if self._metric is None:
            self._metric = PeriodAggregator(self._period, now)
        warming, active, _ = self._counts()
        provisionable = warming + active
        # Scale-out metric (fixed 2026-11-03): divide the load by the capacity
        # ALREADY REQUESTED (active + warming), so a replica still booting is
        # not ordered again (AWS counts pending/warming instances as part of the
        # desired capacity for the next scale-out). AUTOSCALER_COUNT_WARMING=
        # False restores the naive behaviour, kept only for comparison.
        if _c('AUTOSCALER_COUNT_WARMING', True):
            up_metric = conns / max(provisionable, 1)
        else:
            up_metric = conns / max(active, 1)
        down_metric = conns / max(active, 1)
        for dp in self._metric.add(now, up=up_metric, down=down_metric):
            self._up_alarm.push(dp['up'] if dp else None)
            self._down_alarm.push(dp['down'] if dp else None)
            self._evaluate(now)

    def _evaluate(self, now):
        # Simple scaling policies (+1 / -1 instance) behind the two alarms,
        # blocked by the default cooldown after any scaling activity.
        if self._last_action is not None and \
                now - self._last_action < _c('COOLDOWN_SECONDS', 300):
            return
        warming, active, draining = self._counts()
        desired = warming + active
        counted = desired + (draining if _c('MAX_COUNTS_DRAINING', False) else 0)
        if self._up_alarm.in_alarm:
            # Availability first: never scale in while the high alarm is on.
            if counted < cfg.MAX_REPLICAS:
                self._provision()
                self._last_action = now
            return
        if self._down_alarm.in_alarm and desired > cfg.MIN_REPLICAS:
            self._decommission()
            self._last_action = now

    def _rates(self, now):
        dt = now - self._prev_time
        if dt <= 0:
            dt = cfg.TICK_SECONDS
        accepted = self._read_lb_file('/home/lb_total_conns') or 0
        nbytes = self._read_lb_file('/home/lb_bytes') or 0
        b_in = self._read_lb_file('/home/lb_bytes_in')
        b_out = self._read_lb_file('/home/lb_bytes_out')
        if b_in is None or b_out is None:
            # LB without per-direction counters: bill all bytes as outbound
            # (the previous, conservative behaviour) and say so once.
            if self._split_bytes:
                self._log("[autoscaler] AVISO: LB sem contadores por direção; "
                          "toda a banda é cobrada como saída")
                self._split_bytes = False
            b_in, b_out = 0, nbytes
        d_acc = max(0, accepted - self._prev_accepted)
        d_bytes = max(0, nbytes - self._prev_bytes)
        d_in = max(0, b_in - self._prev_in)
        d_out = max(0, b_out - self._prev_out)
        self._prev_time, self._prev_accepted, self._prev_bytes = now, accepted, nbytes
        self._prev_in, self._prev_out = b_in, b_out
        return dt, d_acc, d_bytes, d_in, d_out

    def _prime_rates(self):
        # Prime the rate baselines with a REAL reading before the loop. Without
        # this, the first tick differenced from 0 over a ~millisecond dt made the
        # new-connections/s rate (and thus the LCU charge) explode by ~1e6x.
        self._prev_time = self._clock()
        self._prev_accepted = self._read_lb_file('/home/lb_total_conns') or 0
        self._prev_bytes = self._read_lb_file('/home/lb_bytes') or 0
        self._prev_in = self._read_lb_file('/home/lb_bytes_in') or 0
        self._prev_out = self._read_lb_file('/home/lb_bytes_out') or 0
        self._host.cpu_pct()

    def tick(self):
        # One sampling interval: lifecycle, metering, CSV row, decision.
        backend_conns = None
        if any(r.state == DRAINING for r in self._replicas):
            backend_conns = self._read_backend_conns()
        self._cut_tick = 0
        self._advance_lifecycle(backend_conns)
        now = self._clock()
        conns = self._active_connections()
        warming, active, draining = self._counts()
        billed = warming + active + draining  # every alive replica is billed

        dt, d_acc, d_bytes, d_in, d_out = self._rates(now)
        new_conns_per_s = d_acc / dt
        # Bill the interval that just elapsed, using the REAL dt (not a fixed
        # TICK). For the rate-based terms the dt cancels out, so a short or
        # jittery interval bills the actual connections/bytes, never a blow-up.
        vm, lcu, bw, processed, nlcu = interval_cost(
            self._price, dt, billed, conns, new_conns_per_s, d_in, d_out)
        self.replica_seconds += billed * dt
        self.vm_cost += vm
        self.lcu_cost += lcu + processed   # LB charges (capacity units + per-GB processing)
        self.bw_cost += bw
        self.cost = self.vm_cost + self.lcu_cost + self.bw_cost

        cpu = self._host.cpu_pct()
        mem = self._host.mem_pct()
        fmt = (lambda v: '' if v is None else f"{v:.1f}")
        with open(cfg.COST_CSV, 'a') as f:
            f.write(f"{now:.0f},{billed},{conns},{self.cost:.6f},"
                    f"{warming},{active},{draining},"
                    f"{new_conns_per_s:.2f},{d_bytes / dt:.0f},"
                    f"{self.vm_cost:.6f},{self.lcu_cost:.6f},{self.bw_cost:.6f},"
                    f"{d_in / dt:.0f},{d_out / dt:.0f},{nlcu:.6f},{billed},"
                    f"{fmt(cpu)},{fmt(mem)},{self._cut_tick}\n")
        # The GUI (templates/index.html, parseLogLine) reads this line to draw
        # the live charts: keep both in sync when changing the wording.
        self._log(f"[autoscaler] Réplicas pagas: {billed} "
                  f"({active} atendendo, {warming} aquecendo, {draining} saindo) | "
                  f"conexões abertas: {conns} | novas conexões/s: {new_conns_per_s:.1f} | "
                  f"custo até agora: {self.cost:.4f}")
        self._observe(now, conns)

    def run(self):
        with open(cfg.COST_CSV, 'w') as f:
            f.write(COST_CSV_HEADER)
        self._prime_rates()
        while self._running:
            self.tick()
            time.sleep(cfg.TICK_SECONDS)

    # --- Teardown ---------------------------------------------------------
    def stop(self):
        self._running = False

    def delete_replicas(self):
        now = self._clock()
        for r in self._replicas:
            if r.end is None:
                r.end = now
                self._bill_quantum_shortfall(r)
            r.node.delete()
        self._replicas = []

    def summary(self):
        p = self._price
        return (
            "\n[EDoS] ===== Relatório de custo =====\n"
            f"  Tabela de preços       : {p.get('cloud', 'n/a')}\n"
            f"  Réplicas adicionadas   : {self.scale_up_events}\n"
            f"  Réplicas retiradas     : {self.scale_down_events}\n"
            f"  Conexões cortadas      : {self.cut_conns_total} "
            f"(abertas ao fim do deregistration delay)\n"
            f"  Segundos de réplica    : {self.replica_seconds:.0f} "
            f"(dos quais {self.quantum_penalty / max(self._p('p_vm_per_sec', 1e-9), 1e-9):.0f}s "
            f"pela cobrança mínima)\n"
            f"  Custo de computação    : {self.vm_cost:.4f}\n"
            f"  Custo do balanceador   : {self.lcu_cost:.4f}\n"
            f"  Custo de banda (saída) : {self.bw_cost:.4f}\n"
            f"  CUSTO TOTAL            : {self.cost:.4f}\n"
            f"  Limiares de escala     : {cfg.SCALE_UP_CONN}/{cfg.SCALE_DOWN_CONN} "
            f"({getattr(cfg, 'SCALE_THRESHOLDS_SOURCE', 'n/a')})\n"
            f"  Linha do tempo (CSV)   : {cfg.COST_CSV}\n"
        )

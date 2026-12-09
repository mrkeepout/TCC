#!/usr/bin/env python3
# Testes offline do checar_coerencia.py: monta um par S1/S2 sintético (sem
# Docker), roda o edos_metrics de verdade e confere que o checador aprova o par
# coerente e reprova os defeitos que as auditorias acharam (captura duplicada,
# lb.log ausente).
#
# Rodar: python3 -m pytest lst2.0/demonstration/coerencia/test_checar_coerencia.py
import csv
import io
import json
import os
import shutil
import sys
import tempfile
from contextlib import redirect_stdout
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import checar_coerencia as cc   # noqa: E402
import edos_labeling as lab     # noqa: E402
import edos_metrics as em       # noqa: E402

T0 = 1_800_000_000.0
TICK = 5
DUR = 900
P_VM = 0.0416 / 3600
FLEET = ['mixed', 'mixed', 'browsing', 'mailing', 'pydash']
FR_COLS = ['Flow ID', 'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol',
           'Timestamp', 'Flow Duration', 'Total Fwd Packet', 'Total Bwd packets',
           'Total Length of Fwd Packet', 'Total Length of Bwd Packet',
           'Fwd Bytes/Bulk Avg', 'SYN Flag Count', 'FIN Flag Count',
           'RST Flag Count', 'Flow Bytes/s', 'Label']


def _cfg(attack):
    c = {'TICK_SECONDS': TICK, 'MIN_REPLICAS': 1, 'MAX_REPLICAS': 3,
         'ATTACK_MODE': 'yoyo', 'PULSE_ON': 720, 'PULSE_OFF': 1620,
         'NUM_ATTACKERS': 2 if attack else 0, 'METRICS_TRIM_START_S': 15,
         'METRICS_TRIM_END_S': 60, 'lb_vip': cc.VIP,
         'PRICING': {'p_vm_per_sec': P_VM}, 'PRICING_CLOUD': 'aws', 'SEED': 1337,
         'FLEET': [{'profile': 'mixed', 'count': 2}], 'EXPERIMENT_DURATION': DUR,
         'CLIENT_BW_MBIT': 120, 'PYDASH_MAX_BUFFER_S': 20,
         'SCALE_THRESHOLDS_SOURCE': 'measured: flows/benchmark.json',
         'SCALE_UP_CONN': 40, 'SCALE_DOWN_CONN': 10, 'METRIC_PERIOD_S': 60,
         'SCALE_OUT_EVAL_PERIODS': 3, 'HC_HEALTHY_THRESHOLD': 5, 'HC_INTERVAL_S': 30,
         'OVERRIDES_APPLIED': ['EXPERIMENT_NAME', 'SEED']}
    return c


def _ts(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime(cc.CIC_TS)


def _flow(src, sport, t, label, fwd=500, bwd=1500, syn=2):
    return [f"{src}-{cc.VIP}-{sport}-80-6", src, sport, cc.VIP, 80, 6, _ts(t),
            2_000_000, 5, 5, fwd, bwd, 0, syn, 1, 0, 1000.0, label]


def _make(root, name, attack, dup=False, lb_log=True):
    d = os.path.join(root, name)
    os.makedirs(os.path.join(d, 'logs'))
    os.makedirs(os.path.join(d, 'pcap'))
    open(os.path.join(d, 'pcap', 'dump_00001.pcap'), 'wb').write(b'x')
    json.dump({'git_sha': 'abc123', 'git_dirty': False, 'seed': 1337, 'duration': DUR,
               'fleet_expanded': FLEET, 'config': _cfg(attack)},
              open(os.path.join(d, 'run_manifest.json'), 'w'))
    # custo: benigna 1 réplica; ataque escala a 2 em T0+240 (warming 150 s)
    with open(os.path.join(d, 'edos_cost.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(cc_cols := ['timestamp', 'active_replicas', 'active_conns',
                               'cumulative_cost', 'warming', 'active', 'draining',
                               'new_conns_per_s', 'bytes_per_s', 'vm_cost', 'lcu_cost',
                               'bw_cost', 'bytes_in_per_s', 'bytes_out_per_s', 'nlcu',
                               'billed', 'host_cpu_pct', 'host_mem_pct', 'cut_conns'])
        vm = 0.0
        for i in range(DUR // TICK):
            t = T0 + i * TICK
            warm = 1 if attack and T0 + 240 <= t < T0 + 390 else 0
            act = 2 if attack and t >= T0 + 390 else 1
            billed = act + warm
            vm += billed * P_VM * TICK
            w.writerow([f"{t:.0f}", act, 10, f"{vm:.8f}", warm, act, 0, 1, 1000,
                        f"{vm:.8f}", 0, 0, 400, 600, 0.01, billed, 10, 10, 0])
        assert len(cc_cols) == 19
    rows = []
    for k, t in enumerate(range(int(T0), int(T0) + DUR, 10)):
        rows.append(_flow(f"192.168.100.{51 + k % 4}", 40000 + k, t, 'benign',
                          syn=4 if dup else 2))
        if attack and t < T0 + 720:
            rows.append(_flow('192.168.100.103', 50000 + k, t, 'attack', fwd=300, bwd=0,
                              syn=4 if dup else 2))
    with open(os.path.join(d, 'final_report.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(FR_COLS)
        w.writerows(rows)
    lab.consolidate_file(os.path.join(d, 'final_report.csv'))
    for i in range(1, 5):
        with open(os.path.join(d, f'qos_l{i}.csv'), 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(['timestamp', 'profile', 'client_id', 'method', 'path',
                        'body_size', 'latency_ms', 'status', 'ok', 'retry'])
            for t in range(int(T0), int(T0) + DUR, 7):
                w.writerow([t, 'MixedUser', i, 'GET', '/', 0, 20, 200, 1, 0])
    os.makedirs(os.path.join(d, 'pydash_l5'))
    with open(os.path.join(d, 'pydash_l5', 'pydash_segments.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['epoch', 'loop', 'segment', 'quality_bps', 'bytes', 'download_s',
                    'throughput_bps', 'buffer_s', 'attempts', 'status'])
        for k, t in enumerate(range(int(T0), int(T0) + DUR, 1)):
            w.writerow([t, 0, k, 4_000_000, 500_000, 0.05, 80_000_000,
                        min(20, k), 1, 'ok'])
    log = ''.join(f"00:00:00 [EDoS]   banda de l{i} limitada a 120 Mbit/s\n"
                  for i in range(1, 6))
    open(os.path.join(d, 'logs', 'edos.log'), 'w').write(log)
    if lb_log:
        open(os.path.join(d, 'logs', 'lb_lb.log'), 'w').write(
            "[lb] listening on 192.168.100.10:80 (open files limit 1048576)\n")
    if attack:
        for a in ('a1', 'a2'):
            with open(os.path.join(d, f'attack_events_{a}.csv'), 'w', newline='') as f:
                w = csv.writer(f)
                w.writerow(['epoch', 'iso', 'attacker', 'event', 'detail'])
                w.writerow([T0, '', a, 'start', ''])
                w.writerow([T0, '', a, 'pulse_on', ''])
                w.writerow([T0 + 1, '', a, 'launch', ''])
                w.writerow([T0 + 720, '', a, 'pulse_off', ''])
                w.writerow([T0 + DUR, '', a, 'stop', ''])
    with redirect_stdout(io.StringIO()):
        em.main(['--run-dir', d])
    return d


def _run(*args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cc.main(list(args))
    return rc, buf.getvalue()


def test_par_coerente_passa():
    root = tempfile.mkdtemp()
    try:
        s1 = _make(root, 's1', attack=False)
        s2 = _make(root, 's2', attack=True)
        with redirect_stdout(io.StringIO()):
            em.main(['--run-dir', s2, '--baseline', s1,
                     '--out', os.path.join(s2, 'edos_metrics_pareado.json')])
        rc, out = _run('--benigna', s1, '--ataque', s2,
                       '--saida', os.path.join(root, 'r.md'))
        assert rc == 0, out
        assert 'EAF recalculado' in out and '(bate)' in out, out
        assert os.path.isfile(os.path.join(root, 'r.md'))
    finally:
        shutil.rmtree(root)


def test_captura_duplicada_e_lb_log_ausente_reprovam():
    root = tempfile.mkdtemp()
    try:
        s1 = _make(root, 's1', attack=False, dup=True, lb_log=False)
        rc, out = _run('--benigna', s1)
        assert rc == 1
        assert 'pacote gravado 2x' in out, out
        assert 'lb_lb.log ausente' in out, out
    finally:
        shutil.rmtree(root)


if __name__ == '__main__':
    test_par_coerente_passa()
    test_captura_duplicada_e_lb_log_ausente_reprovam()
    print('ok')

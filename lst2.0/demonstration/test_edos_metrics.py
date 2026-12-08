#!/usr/bin/env python3
# Offline tests for edos_metrics (and the attacker's event log) -- synthetic run
# folders in a temp dir, no Docker/network.
#
# Run: python3 -m pytest test_edos_metrics.py   (or: python3 test_edos_metrics.py)

import csv
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
from contextlib import redirect_stdout

import edos_metrics as m

HERE = os.path.dirname(os.path.abspath(__file__))
T0 = 1_800_000_000.0     # first cost sample
TICK = 5
N_ROWS = 60              # 300 s of cost timeline
P_VM = 0.001             # $/replica-s, easy numbers

OLD_COLS = ['timestamp', 'active_replicas', 'active_conns', 'cumulative_cost',
            'warming', 'active', 'draining', 'new_conns_per_s', 'bytes_per_s',
            'vm_cost', 'lcu_cost', 'bw_cost']
NEW_COLS = OLD_COLS + ['bytes_in_per_s', 'bytes_out_per_s', 'nlcu', 'billed',
                       'host_cpu_pct', 'host_mem_pct', 'cut_conns']


def _manifest(num_attackers, mode='yoyo', fleet=None, duration=300, extra=None):
    cfg = {'TICK_SECONDS': TICK, 'MIN_REPLICAS': 1, 'ATTACK_MODE': mode,
           'PULSE_ON': 60, 'PULSE_OFF': 40, 'NUM_ATTACKERS': num_attackers,
           'METRICS_TRIM_START_S': 15, 'METRICS_TRIM_END_S': 60,
           'lb_vip': '192.168.100.10', 'PRICING': {'p_vm_per_sec': P_VM},
           'SEED': 1}
    cfg.update(extra or {})
    return {'git_sha': 'abc', 'seed': 1, 'duration': duration,
            'fleet_expanded': fleet or ['mixed', 'mixed'], 'config': cfg}


def _write_cost(d, replicas_fn, new_schema=True, bw_per_tick=0.0):
    cols = NEW_COLS if new_schema else OLD_COLS
    vm = lcu = bw = 0.0
    with open(os.path.join(d, 'edos_cost.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(cols)
        for i in range(N_ROWS):
            t = T0 + i * TICK
            r = replicas_fn(t)
            vm += r * P_VM * TICK
            lcu += 0.0001
            bw += bw_per_tick
            row = [f"{t:.0f}", r, 10, f"{vm + lcu + bw:.6f}", 0, r, 0, '1.0',
                   1000, f"{vm:.6f}", f"{lcu:.6f}", f"{bw:.6f}"]
            if new_schema:
                row += [400, 600, '0.5', r, '50.0', '40.0', 0]
            w.writerow(row)


def _write_qos(d, rows):
    with open(os.path.join(d, 'qos_l1.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['timestamp', 'profile', 'client_id', 'method', 'path',
                    'body_size', 'latency_ms', 'status', 'ok', 'retry'])
        for ts, lat, ok, retry in rows:
            w.writerow([f"{ts:.3f}", 'MixedUser', 1, 'GET', '/', 0, lat,
                        200 if ok else '', 1 if ok else 0, retry])


def _make_run(root, name, manifest, replicas_fn, events=None, qos=None,
              segments=None, new_schema=True, bw_per_tick=0.0):
    d = os.path.join(root, name)
    os.makedirs(d)
    with open(os.path.join(d, 'run_manifest.json'), 'w') as f:
        json.dump(manifest, f)
    _write_cost(d, replicas_fn, new_schema, bw_per_tick)
    if events is not None:
        with open(os.path.join(d, 'attack_events_a1.csv'), 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(['epoch', 'iso', 'attacker', 'event', 'detail'])
            for ep, ev in events:
                w.writerow([f"{ep:.3f}", '', 'a1', ev, ''])
    if qos is not None:
        _write_qos(d, qos)
    if segments is not None:
        with open(os.path.join(d, 'pydash_segments_l2.csv'), 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(['epoch', 'loop', 'segment', 'quality_bps', 'bytes',
                        'download_s', 'throughput_bps', 'buffer_s', 'attempts',
                        'status'])
            for ep, dl, buf, att, st in segments:
                w.writerow([f"{ep:.3f}", 0, 1, 1000, 100, dl, 1, buf, att, st])
    return d


def _quiet(fn, *a, **k):
    with redirect_stdout(io.StringIO()):
        return fn(*a, **k)


# ON from T0+50 to T0+110 (real events); replicas 3 while ON, else 1.
EVENTS = [(T0 - 10, 'start'), (T0 + 50, 'pulse_on'), (T0 + 60, 'launch'),
          (T0 + 110, 'pulse_off'), (T0 + 150, 'pulse_on')]   # last pulse never closed


def _replicas(t):
    return 3 if (T0 + 50 < t <= T0 + 110) else 1


def test_window_is_trimmed_and_snapped():
    root = tempfile.mkdtemp()
    try:
        d = _make_run(root, 'r', _manifest(1), _replicas, events=EVENTS)
        cost = m.load_cost(d, TICK)
        win = m.analysis_window(cost, 15, 60)
        # run = (T0-5, T0+295]; want (T0+10, T0+235] -> snapped to ticks.
        assert win['start_epoch'] == T0 + 10, win
        assert win['end_epoch'] == T0 + 235, win
        assert cost['schema'] == 'new' and cost['billed_column'] == 'billed'
    finally:
        shutil.rmtree(root)


def test_phases_from_events_and_w_yoyo():
    root = tempfile.mkdtemp()
    try:
        d = _make_run(root, 'r', _manifest(1), _replicas, events=EVENTS)
        r = m.analyze(d)
        assert r['run']['mode'] == 'attack'
        assert r['phases']['source'] == 'attack_events'
        # [T0+50, T0+110] and the open pulse [T0+150, run_end=T0+295].
        assert r['phases']['on_intervals_epoch'] == [[T0 + 50, T0 + 110],
                                                     [T0 + 150, T0 + 295]]
        # Window (T0+10, T0+235]: ON = 60 + 85 = 145 s.
        assert abs(r['phases']['on_s_in_window'] - 145) < 1e-6
        # OFF replica-s: (T0+10..50]=40*1 + (110..150]=40*1 -> 80; total
        # = ON part 60*3 + 85*1 = 265 -> 345.
        assert abs(r['W_yoyo'] - 80 / 345) < 1e-9, r['W_yoyo']
    finally:
        shutil.rmtree(root)


def test_legacy_phases_for_old_runs():
    root = tempfile.mkdtemp()
    try:
        d = _make_run(root, 'r', _manifest(1), _replicas, new_schema=False)
        r = m.analyze(d)
        assert r['phases']['source'] == 'legacy_estimate'
        assert 'ESTIMATED' in r['phases']['note']
        assert r['run']['cost_csv_schema'] == 'old'
        # PULSE_ON 60 / OFF 40 aligned to T0.
        assert r['phases']['on_intervals_epoch'][:2] == [[T0, T0 + 60],
                                                         [T0 + 100, T0 + 160]]
        assert r['cost']['bytes_out'] is None
    finally:
        shutil.rmtree(root)


def test_benign_mode_has_no_on_off_numbers():
    root = tempfile.mkdtemp()
    try:
        d = _make_run(root, 'b', _manifest(0), lambda t: 1,
                      qos=[(T0 + 100, 5.0, True, 0)])
        r = m.analyze(d)
        assert r['run']['mode'] == 'benign'
        assert r['W_yoyo'] is None
        assert r['qos']['success_rate_attack_on'] is None
        assert r['qos']['attack_on'] is None
        assert r['EAF'] is None
        out = io.StringIO()
        with redirect_stdout(out):
            m._print_report(r)
        assert 'mode=benign' in out.getvalue()
        assert 'W_yoyo         :' not in out.getvalue()
    finally:
        shutil.rmtree(root)


def test_paired_cost_and_warnings():
    root = tempfile.mkdtemp()
    try:
        a = _make_run(root, 'a', _manifest(1), _replicas, events=EVENTS,
                      bw_per_tick=0.002)
        b = _make_run(root, 'b', _manifest(0, fleet=['mixed']), lambda t: 1,
                      bw_per_tick=0.001)
        r = m.analyze(a, baseline_dir=b)
        p = r['paired']
        # Same window (45 ticks): vm extra = 2 extra replicas * 12 ON ticks.
        assert abs(p['extra']['vm_cost'] - 2 * 12 * TICK * P_VM) < 1e-5, p['extra']
        assert abs(p['extra']['bw_cost'] - 45 * 0.001) < 1e-5, p['extra']
        assert abs(p['extra']['lcu_cost']) < 1e-6
        assert abs(p['NCO'] - p['extra']['total'] / p['benign']['total']) < 1e-12
        assert r['NCO'] == p['NCO'] and r['nco_eaf_method'] == 'paired_baseline'
        assert any('fleet differs' in w for w in p['warnings']), p['warnings']
        assert p['paired'] is False
        # Reference kept, labelled.
        assert 'REFERENCE' in r['reference_min_pool']['note']
    finally:
        shutil.rmtree(root)


def test_identical_manifests_are_paired():
    a = _manifest(1)
    b = _manifest(0, extra={'SEED': 1})
    assert m.compare_manifests(a, b) == []
    b2 = _manifest(0, extra={'PYDASH_TRAFFIC_SHAPING': True})
    assert any('[shaping]' in w for w in m.compare_manifests(a, b2))


def test_qos_trim_phase_retry_latency():
    root = tempfile.mkdtemp()
    qos = [
        (T0 + 5, 1.0, True, 0),        # before window -> dropped
        (T0 + 60, 10.0, True, 1),      # ON, retried
        (T0 + 70, 2000.0, False, 0),   # ON, failed
        (T0 + 130, 20.0, True, 0),     # OFF
        (T0 + 280, 1.0, True, 0),      # after window -> dropped
    ]
    try:
        d = _make_run(root, 'r', _manifest(1), _replicas, events=EVENTS, qos=qos)
        r = m.analyze(d)
        q = r['qos']
        assert q['requests'] == 3 and q['requests_untrimmed'] == 5
        assert abs(q['success_rate'] - 2 / 3) < 1e-9
        assert abs(q['retry_rate'] - 1 / 3) < 1e-9
        assert q['attack_on']['requests'] == 2
        assert q['attack_on']['success_rate'] == 0.5
        assert q['attack_off']['success_rate'] == 1.0
        assert q['success_rate_attack_on'] == 0.5
        assert q['latency_ms']['p50'] == 15.0
    finally:
        shutil.rmtree(root)


def test_qoe_segments():
    root = tempfile.mkdtemp()
    segs = [
        (T0 + 40, 0.5, 10.0, 1, 'ok'),     # OFF; buffer 10 until T0+60
        (T0 + 60, 2.0, 2.0, 3, 'ok'),      # ON; buffer 2 (low) until T0+100
        (T0 + 100, 4.0, 1.0, 4, 'failed'),  # ON; buffer 1 (low) until T0+130
        (T0 + 130, 0.5, 12.0, 1, 'ok'),    # OFF (last row: no buffer span)
    ]
    try:
        d = _make_run(root, 'r', _manifest(1), _replicas, events=EVENTS,
                      segments=segs)
        r = m.analyze(d, buffer_low_s=5)
        q = r['qoe']
        assert q['files'] == 1 and q['clients'] == ['l2']
        a = q['all']
        assert a['segments'] == 4 and a['failed_segments'] == 1
        assert a['failed_attempts'] == 2 + 4
        # Buffer spans (window starts T0+10): 40..60 high, 60..100 low,
        # 100..130 low -> 70 of 90 s low.
        assert abs(a['buffer_below_fraction'] - 70 / 90) < 1e-9
        on = q['attack_on']
        # ON [50,110]: 50..60 high, 60..110 low -> 50 of 60.
        assert abs(on['buffer_below_fraction'] - 50 / 60) < 1e-9
        assert on['segments'] == 2 and on['failed_segments'] == 1
        assert q['attack_off']['download_s_p50'] == 0.5
    finally:
        shutil.rmtree(root)


def test_attacker_bytes_uses_total_length_in_window():
    root = tempfile.mkdtemp()
    try:
        d = _make_run(root, 'r', _manifest(1), _replicas, events=EVENTS)
        hdr = ['Flow ID', 'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol',
               'Timestamp', 'Total Length of Fwd Packet',
               'Total Length of Bwd Packet', 'Fwd Bytes/Bulk Avg',
               'Bwd Bytes/Bulk Avg', 'Label']
        from datetime import datetime, timezone

        def ts(off):
            return datetime.fromtimestamp(T0 + off, timezone.utc).strftime(
                '%d/%m/%Y %I:%M:%S %p')
        rows = [
            ['f', '192.168.100.103', 1, '192.168.100.10', 80, 6, ts(60), 100, 50, 0, 0, 'attack'],
            ['f', '192.168.100.10', 80, '192.168.100.103', 2, 6, ts(100), 10, 5, 0, 0, 'attack'],
            ['f', '192.168.100.103', 3, '192.168.100.10', 80, 6, ts(2), 7, 7, 0, 0, 'attack'],
            ['f', '192.168.100.103', 4, '91.189.91.81', 80, 6, ts(60), 1000, 9000, 0, 9000, 'attack'],
            ['f', '192.168.100.51', 5, '192.168.100.10', 80, 6, ts(60), 1, 1, 0, 0, 'benign'],
        ]
        with open(os.path.join(d, 'final_report.csv'), 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(hdr)
            w.writerows(rows)
        r = m.analyze(d)
        assert r['attacker_bytes'] == 165, r['attacker_bytes']       # in window, via VIP
        assert r['attacker_bytes_lb_full_run'] == 179
        assert r['attacker_bytes_non_lb'] == 10000
        assert r['attacker_bytes_all_flows'] == 10179
        assert r['capture']['flow_clock_offset_s'] == 0
    finally:
        shutil.rmtree(root)


def test_merge_and_overlap():
    iv = m.merge_intervals([(5, 10), (0, 3), (2, 4), (9, 12)])
    assert iv == [[0, 4], [5, 12]]
    assert m.overlap(3, 6, iv) == 2
    assert m.in_intervals(5, iv) and not m.in_intervals(4.5, iv)


def test_attacker_event_log():
    spec = importlib.util.spec_from_file_location(
        'edos_attacker', os.path.join(HERE, 'edos_attack', 'edos_attacker.py'))
    att = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(att)
    root = tempfile.mkdtemp()
    try:
        att.EVENTS_CSV = os.path.join(root, 'attack_events.csv')
        att.SLOWHTTPTEST_LOG = os.path.join(root, 'slowhttptest.log')
        att.ATTACKER_NAME = 'a9'
        from contextlib import redirect_stderr
        with redirect_stderr(io.StringIO()) as err:
            att.log_event('pulse_on', 'cycle=1', say='pulse ON')
            cmd = (f'"{sys.executable}" -c "print(\'connected: 3\'); '
                   f'print(\'connected: 7\'); print(\'closed: 2\')"')
            early = att.run_once(cmd, duration=20, conns=7)
            att.log_event('pulse_off', 'cycle=1', say='pulse OFF')
        assert early is True
        assert 'pulse ON' in err.getvalue()
        with open(att.EVENTS_CSV, newline='') as f:
            rows = list(csv.DictReader(f))
        assert [r['event'] for r in rows] == ['pulse_on', 'launch', 'exit', 'pulse_off']
        assert all(r['attacker'] == 'a9' for r in rows)
        ex = rows[2]['detail']
        assert 'rc=0' in ex and 'reason=early' in ex and 'max_connected=7' in ex, ex
        assert float(rows[0]['epoch']) <= float(rows[3]['epoch'])
    finally:
        shutil.rmtree(root)


if __name__ == '__main__':
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith('test_') and callable(fn):
            try:
                _quiet(fn)
                print(f"ok   {name}")
            except Exception as ex:
                failed += 1
                import traceback
                traceback.print_exc()
                print(f"FAIL {name}: {ex!r}")
    sys.exit(1 if failed else 0)

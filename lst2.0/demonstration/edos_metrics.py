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

# Brief: Post-processing of an EDoS run into the derived metrics that sustain the
# "low-and-slow costs more per byte" argument. Reads only the CSVs/JSON a run
# already produces in its run folder (edos_cost.csv, run_manifest.json,
# qos_l*.csv, pydash_segments_*.csv, attack_events_*.csv, final_report.csv)
# -- pure analysis, no infrastructure -- and emits a report + edos_metrics.json.
#
# Analysis window (E4): the first METRICS_TRIM_START_S and the last
# METRICS_TRIM_END_S seconds of the run (manifest config, default 15/60) are
# left out of cost, QoS and QoE, so start-up and tear-down do not count.
#
# Attack cost (M1/M2). With --baseline <benign run>, the cost the attack caused
# is the difference to a paired benign run over the same trimmed window:
#   extra_c = cost_c(attacked) - cost_c(benign)   for c in vm, lb (lcu_cost), bw
#   NCO     = extra_total / cost_total(benign)
#   EAF     = extra_total / attacker_bytes          (reported per byte and per MB)
# Without --baseline, NCO/EAF fall back to the old REFERENCE (labelled as such):
#   baseline = MIN_REPLICAS * p_vm_per_sec * window   (compute floor, no LB/bw)
#
# Attack phases (M5). ON intervals come from attack_events_*.csv (real
# pulse_on -> pulse_off timestamps, union over attackers). Old runs without it
# fall back to PULSE_ON/PULSE_OFF aligned to the first cost sample, and the
# report says so. W_yoyo = billed replica-seconds in OFF time / total.
#
# Benign runs (M6): NUM_ATTACKERS == 0 -> mode=benign, no ON/OFF numbers.
#
# Time: every timestamp used here is epoch seconds (timezone-free). The only
# wall-clock input is CICFlowMeter's Timestamp in final_report.csv, which is UTC
# (converter container clock) and is converted explicitly (see edos_labeling).
#
# Usage: python3 edos_metrics.py [--run-dir rodadas/<rodada>] [--baseline rodadas/<benigna>]
#                                [--out <rodada>/edos_metrics.json]
#   Sem --run-dir, usa a rodada mais recente em rodadas/. Lê SÓ a pasta da rodada,
#   para que arquivos de outras rodadas (ex.: qos_l*.csv) não entrem na conta.

import argparse
import csv
import glob
import json
import os
import re
import sys
from statistics import median

DEFAULT_TRIM_START_S = 15
DEFAULT_TRIM_END_S = 60
DEFAULT_BUFFER_LOW_S = 5.0

# Config keys that are expected to differ between an attacked run and its
# benign pair (attack knobs, seed, paths); everything else should match.
PAIRING_IGNORED_KEYS = {
    'SEED', 'RUN_DIR', 'RUN_MANIFEST', 'COST_CSV', 'RESULTS_DIR',
    'EXPERIMENT_NAME', 'ATTACK_MODE', 'NUM_ATTACKERS', 'PULSE_ON', 'PULSE_OFF',
    # Lists which keys came from the override file: an attacked run always
    # overrides more keys than its benign pair; the values are compared above.
    'OVERRIDES_APPLIED',
}
PAIRING_IGNORED_PREFIXES = ('SLOW_',)


# --- small helpers --------------------------------------------------------
def _percentile(sorted_vals, q):
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = q / 100.0 * (len(sorted_vals) - 1)
    lo = int(pos)
    frac = pos - lo
    if lo + 1 >= len(sorted_vals):
        return sorted_vals[-1]
    return sorted_vals[lo] + (sorted_vals[lo + 1] - sorted_vals[lo]) * frac


def _norm(name):
    return ''.join(c for c in name.lower() if c.isalnum())


def _float(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def rate(ok, req):
    return (ok / req) if req else None


def load_manifest(flows_dir):
    path = os.path.join(flows_dir, 'run_manifest.json')
    if os.path.isfile(path):
        try:
            with open(path, encoding='utf-8') as f:
                return json.load(f)
        except (OSError, ValueError):
            pass
    return {}


def resolve_config(manifest):
    """Pull the knobs the metrics need from the manifest, falling back to
    edos_config, then to hard defaults -- so the script runs even on a bare
    CSV from another machine."""
    cfgm = manifest.get('config', {})
    defaults = {'TICK_SECONDS': 5, 'MIN_REPLICAS': 1, 'ATTACK_MODE': 'sustained',
                'PULSE_ON': 20, 'PULSE_OFF': 20, 'NUM_ATTACKERS': None,
                'METRICS_TRIM_START_S': DEFAULT_TRIM_START_S,
                'METRICS_TRIM_END_S': DEFAULT_TRIM_END_S,
                'lb_vip': '192.168.100.10'}
    pricing_default = {'p_vm_per_sec': 0.0416 / 3600}
    if not cfgm:
        try:
            import edos_config as c
            cfgm = {k: getattr(c, k) for k in defaults if hasattr(c, k)}
            cfgm['PRICING'] = getattr(c, 'PRICING', pricing_default)
        except Exception:
            cfgm = {}
    out = dict(defaults)
    out.update({k: cfgm[k] for k in defaults if k in cfgm})
    out['PRICING'] = cfgm.get('PRICING', pricing_default)
    return out


# --- intervals --------------------------------------------------------------
def merge_intervals(intervals):
    """Union of [a, b] intervals, sorted, overlaps merged."""
    out = []
    for a, b in sorted((a, b) for a, b in intervals if b > a):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def overlap(a, b, intervals):
    """Seconds of [a, b] covered by the (merged) intervals."""
    if b <= a:
        return 0.0
    total = 0.0
    for x, y in intervals:
        lo, hi = max(a, x), min(b, y)
        if hi > lo:
            total += hi - lo
    return total


def in_intervals(t, intervals):
    return any(x <= t < y for x, y in intervals)


# --- cost timeline --------------------------------------------------------
COST_COMPONENTS = ('vm_cost', 'lcu_cost', 'bw_cost')


def load_cost(flows_dir, tick):
    """edos_cost.csv -> per-row series. Works with the old schema (up to
    bw_cost) and the new one (bytes_in_per_s, bytes_out_per_s, nlcu, billed,
    host_cpu_pct, host_mem_pct, cut_conns appended). Each row covers the tick
    (t - tick, t]; cost columns are cumulative."""
    path = os.path.join(flows_dir, 'edos_cost.csv')
    rows = []
    with open(path, newline='') as f:
        for row in csv.DictReader(f):
            if row.get('timestamp') not in (None, ''):
                rows.append(row)
    if not rows:
        raise SystemExit(f"[metrics] {path} has no data rows.")
    cols = set(rows[0].keys())
    t = [float(r['timestamp']) for r in rows]
    billed_col = 'billed' if 'billed' in cols else 'active_replicas'
    billed = [int(float(r.get(billed_col) or 0)) for r in rows]

    def series(col):
        if col not in cols:
            return None
        return [_float(r.get(col), 0.0) for r in rows]

    return {
        'path': path, 't': t, 'billed': billed, 'billed_column': billed_col,
        'schema': 'new' if 'bytes_out_per_s' in cols else 'old',
        'cum': {'total': series('cumulative_cost'),
                **{c: series(c) for c in COST_COMPONENTS}},
        'per_s': {c: series(c) for c in ('bytes_per_s', 'bytes_in_per_s',
                                          'bytes_out_per_s', 'nlcu')},
        'host_cpu_pct': series('host_cpu_pct'),
        'host_mem_pct': series('host_mem_pct'),
        'cut_conns': series('cut_conns'),
        'run_start': t[0] - tick, 'run_end': t[-1],
        'duration': (t[-1] - t[0]) + tick,  # +1 tick so a single row isn't zero-length
        't0': t[0], 'tick': tick,
    }


def analysis_window(cost, trim_start, trim_end):
    """Trimmed window, snapped to the cost ticks so cumulative differences are
    exact: (start, end] = (last tick <= run_start+trim_start, last tick <=
    run_end-trim_end]."""
    t = cost['t']
    want_a = cost['run_start'] + trim_start
    want_b = cost['run_end'] - trim_end
    note = None
    if want_b - want_a < cost['tick']:
        note = (f"run too short for trim {trim_start}+{trim_end}s: "
                f"using the whole run")
        want_a, want_b = cost['run_start'], cost['run_end']
    a = max([x for x in t if x <= want_a], default=cost['run_start'])
    b = max([x for x in t if x <= want_b], default=t[0])
    return {'trim_start_s': trim_start, 'trim_end_s': trim_end,
            'start_epoch': a, 'end_epoch': b, 'length_s': b - a, 'note': note}


def _cum_at(cost, series, when):
    """Cumulative value at the last tick <= when (0 before the first tick)."""
    if series is None:
        return None
    val = 0.0
    for x, v in zip(cost['t'], series):
        if x <= when:
            val = v
        else:
            break
    return val


def shorten_window(cost, win, length):
    """Same start, end moved back so the window lasts at most `length` s
    (snapped to the last tick <= start + length)."""
    if win['length_s'] <= length:
        return win
    want = win['start_epoch'] + length
    b = max([x for x in cost['t'] if x <= want], default=win['end_epoch'])
    return dict(win, end_epoch=b, length_s=b - win['start_epoch'])


def cost_in_window(cost, win):
    a, b = win['start_epoch'], win['end_epoch']
    out = {}
    for key, series in cost['cum'].items():
        if series is None:
            out[key] = None
        else:
            out[key] = _cum_at(cost, series, b) - _cum_at(cost, series, a)
    return out


def rows_in_window(cost, win):
    a, b = win['start_epoch'], win['end_epoch']
    return [i for i, x in enumerate(cost['t']) if a < x <= b]


def cost_details(cost, win, on_intervals):
    """Window totals: components, replica-seconds, bytes, NLCU, host load, and
    the split of cost/replica-seconds between attack ON and OFF time."""
    tick = cost['tick']
    idx = rows_in_window(cost, win)
    comp = cost_in_window(cost, win)
    rs = sum(cost['billed'][i] * tick for i in idx)
    cum_total = cost['cum']['total']
    on_cost = off_cost = 0.0
    rs_on = rs_off = 0.0
    for i in idx:
        lo, hi = cost['t'][i] - tick, cost['t'][i]
        on_s = overlap(lo, hi, on_intervals) if on_intervals else 0.0
        frac_on = on_s / tick if tick else 0.0
        prev = cum_total[i - 1] if i > 0 else 0.0
        delta = cum_total[i] - prev
        on_cost += delta * frac_on
        off_cost += delta * (1 - frac_on)
        rs_on += cost['billed'][i] * on_s
        rs_off += cost['billed'][i] * (tick - on_s)

    def total_of(key):
        s = cost['per_s'][key]
        return None if s is None else sum(s[i] * tick for i in idx)

    def stats_of(s):
        if s is None or not idx:
            return None
        vals = [s[i] for i in idx]
        return {'mean': sum(vals) / len(vals), 'max': max(vals)}

    nlcu = cost['per_s']['nlcu']
    return {
        'components': comp, 'replica_seconds': rs,
        'replica_seconds_on': rs_on, 'replica_seconds_off': rs_off,
        'cost_attack_on': on_cost, 'cost_attack_off': off_cost,
        'bytes_total': total_of('bytes_per_s'),
        'bytes_in': total_of('bytes_in_per_s'),
        'bytes_out': total_of('bytes_out_per_s'),
        'nlcu_mean': (sum(nlcu[i] for i in idx) / len(idx)) if (nlcu and idx) else None,
        'host_cpu_pct': stats_of(cost['host_cpu_pct']),
        'host_mem_pct': stats_of(cost['host_mem_pct']),
        'cut_conns': (sum(cost['cut_conns'][i] for i in idx)
                      if cost['cut_conns'] is not None else None),
    }


# --- attack phases ----------------------------------------------------------
def find_attack_event_files(flows_dir):
    pats = ['attack_events_*.csv', 'attack_events.csv',
            os.path.join('logs', '*attack_events*.csv')]
    files = []
    for p in pats:
        files.extend(glob.glob(os.path.join(flows_dir, p)))
    return sorted(set(files))


def load_attack_events(files):
    """Rows of attack_events CSVs -> list of dicts (epoch float, attacker,
    event, detail). The attacker name falls back to the file name."""
    events = []
    for path in files:
        fallback = re.sub(r'^attack_events_?|\.csv$', '',
                          os.path.basename(path)) or os.path.basename(path)
        try:
            with open(path, newline='') as f:
                for r in csv.DictReader(f):
                    ep = _float(r.get('epoch'))
                    if ep is None:
                        continue
                    events.append({'epoch': ep,
                                   'attacker': (r.get('attacker') or fallback).strip(),
                                   'file': fallback,
                                   'event': (r.get('event') or '').strip(),
                                   'detail': r.get('detail') or ''})
        except OSError:
            continue
    events.sort(key=lambda e: e['epoch'])
    return events


def on_intervals_from_events(events, run_end):
    """Union over attackers of [pulse_on, pulse_off]. 'stop' also closes an
    open pulse; a pulse still open at the end is closed at run_end."""
    per = {}
    for e in events:
        per.setdefault((e['file'], e['attacker']), []).append(e)
    intervals, notes = [], []
    for (_, name), evs in per.items():
        opened = None
        for e in evs:
            if e['event'] == 'pulse_on' and opened is None:
                opened = e['epoch']
            elif e['event'] in ('pulse_off', 'stop') and opened is not None:
                intervals.append((opened, e['epoch']))
                opened = None
        if opened is not None:
            intervals.append((opened, max(run_end, opened)))
            notes.append(f"{name}: last pulse still ON at the end of the "
                         f"events, closed at the end of the cost timeline")
    return merge_intervals(intervals), notes


def legacy_on_intervals(cost, cfg):
    """Old runs (no attack_events): PULSE_ON/PULSE_OFF aligned to the first
    cost sample, exactly as earlier versions assumed; sustained = whole run."""
    if cfg['ATTACK_MODE'] != 'yoyo':
        return [[cost['run_start'], cost['run_end']]]
    on, off = cfg['PULSE_ON'], cfg['PULSE_OFF']
    period = on + off
    if period <= 0:
        return [[cost['run_start'], cost['run_end']]]
    out, t = [], cost['t0']
    while t < cost['run_end']:
        out.append([t, min(t + on, cost['run_end'])])
        t += period
    return merge_intervals(out)


def resolve_phases(flows_dir, cost, cfg):
    """Decide the run mode and the ON intervals. Returns a dict with mode
    ('attack'|'benign'), source and intervals."""
    files = find_attack_event_files(flows_dir)
    events = load_attack_events(files)
    n_att = cfg.get('NUM_ATTACKERS')
    has_pulses = any(e['event'] == 'pulse_on' for e in events)
    if n_att == 0 or (files and not has_pulses):
        why = ('NUM_ATTACKERS == 0' if n_att == 0
               else 'attack_events present but no pulse_on recorded')
        return {'mode': 'benign', 'source': 'none', 'intervals': [],
                'note': f'benign run ({why}): no ON/OFF phases',
                'files': [os.path.basename(p) for p in files],
                'attackers': sorted({e['attacker'] for e in events})}
    if has_pulses:
        ivs, notes = on_intervals_from_events(events, cost['run_end'])
        return {'mode': 'attack', 'source': 'attack_events', 'intervals': ivs,
                'note': '; '.join(notes) or 'real pulse_on/pulse_off timestamps',
                'files': [os.path.basename(p) for p in files],
                'attackers': sorted({e['attacker'] for e in events}),
                'launches': sum(1 for e in events if e['event'] == 'launch'),
                'early_exits': sum(1 for e in events if e['event'] == 'exit'
                                   and 'reason=early' in e['detail'])}
    return {'mode': 'attack', 'source': 'legacy_estimate',
            'intervals': legacy_on_intervals(cost, cfg),
            'note': ('OLD RUN without attack_events_*.csv: phases ESTIMATED from '
                     'PULSE_ON/PULSE_OFF aligned to the first cost sample'),
            'files': [], 'attackers': []}


# --- attacker bytes (for EAF) --------------------------------------------
def attacker_bytes(flows_dir, win=None, lb_vip=None, run_span=None):
    """Bytes of attack-labelled flows at the edge (fwd+bwd).

    Returns a dict: 'bytes' (flows to/from the LB VIP that start inside the
    window -- what EAF uses), 'bytes_all_flows' (old definition: every
    attack-labelled flow, whole run), 'bytes_non_lb' (attack-labelled flows
    NOT involving the VIP, e.g. the attacker's apt-get of slowhttptest),
    'note', 'flow_clock_offset_s' and the capture diagnostics."""
    res = {'bytes': None, 'bytes_all_flows': None, 'bytes_lb_full_run': None,
           'bytes_non_lb': None, 'flows': 0, 'note': None,
           'flow_clock_offset_s': None, 'median_syn_per_tcp_conn': None,
           'duplicated_capture_suspected': None}
    path = os.path.join(flows_dir, 'final_report.csv')
    if not os.path.isfile(path):
        res['note'] = 'final_report.csv not found'
        return res
    import edos_labeling as lab
    with open(path, newline='') as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            res['note'] = 'final_report.csv empty'
            return res
        rows = [r for r in reader if r and not r[0].startswith('Flow ID')]
    hn = [_norm(h) for h in header]

    def find(pred):
        for i, h in enumerate(hn):
            if pred(h):
                return i
        return None
    i_label = find(lambda h: h == 'label')
    # Total bytes per direction. The CICFlowMeter used here names them 'Total
    # Length of Fwd/Bwd Packet'; match those BEFORE any '*byte*' name, which
    # would hit 'Fwd Bytes/Bulk Avg' (earlier versions summed that column).
    def byte_col(d):
        for pred in (lambda h: 'totlen' in h and d in h,
                     lambda h: 'totallength' in h and d in h,
                     lambda h: d in h and 'byte' in h and 'bulk' not in h):
            i = find(pred)
            if i is not None:
                return i
        return None
    i_fwd = byte_col('fwd')
    i_bwd = byte_col('bwd')
    i_src = find(lambda h: h == 'srcip')
    i_dst = find(lambda h: h == 'dstip')
    i_ts = find(lambda h: h == 'timestamp')
    if i_label is None or i_fwd is None:
        res['note'] = 'label/byte columns not found in final_report.csv'
        return res

    # Flow timestamps are UTC wall clock; check they fall in the run, else
    # look for a whole-hour offset (a converter running in local time).
    offset = 0.0
    if i_ts is not None and run_span is not None:
        sample = [lab.cic_timestamp_to_epoch(r[i_ts]) for r in rows[:: max(1, len(rows) // 200)]
                  if len(r) > i_ts]
        sample = [s for s in sample if s is not None]
        if sample:
            med = median(sample)
            lo, hi = run_span[0] - 300, run_span[1] + 300
            if not lo <= med <= hi:
                for h in sorted(range(-14, 15), key=abs):
                    if lo <= med - h * 3600 <= hi:
                        offset = h * 3600.0
                        break
    res['flow_clock_offset_s'] = offset

    tot_all = tot_lb = tot_lb_full = tot_non_lb = 0.0
    n = 0
    for cols in rows:
        if len(cols) <= max(i_label, i_fwd, i_bwd or 0):
            continue
        if cols[i_label].strip().lower() != 'attack':
            continue
        try:
            b = float(cols[i_fwd]) + (float(cols[i_bwd]) if i_bwd is not None else 0.0)
        except ValueError:
            continue
        n += 1
        tot_all += b
        involves_lb = True
        if lb_vip and i_src is not None and i_dst is not None:
            involves_lb = lb_vip in (cols[i_src].strip(), cols[i_dst].strip())
        if not involves_lb:
            tot_non_lb += b
            continue
        tot_lb_full += b
        if win is not None and i_ts is not None:
            start = lab.cic_timestamp_to_epoch(cols[i_ts], offset)
            if start is None or not (win['start_epoch'] < start <= win['end_epoch']):
                continue
        tot_lb += b
    res['flows'] = n
    if n == 0:
        res['note'] = 'no attack-labelled flows in final_report.csv'
        return res
    res.update({'bytes': tot_lb, 'bytes_all_flows': tot_all,
                'bytes_lb_full_run': tot_lb_full, 'bytes_non_lb': tot_non_lb})
    res['note'] = (f"{n} attack flows; fwd+bwd bytes at the edge of flows with "
                   f"the LB VIP starting inside the window (flow Timestamp is "
                   f"UTC, offset {offset:.0f}s)")
    # Capture diagnostic (see edos_labeling.consolidate_rows).
    try:
        _, _, cst = lab.consolidate_rows(header, rows, offset)
        res['median_syn_per_tcp_conn'] = cst.get('median_syn_per_tcp_conn')
        res['connections'] = cst.get('connections')
        m = res['median_syn_per_tcp_conn']
        res['duplicated_capture_suspected'] = (m is not None and m >= 4)
    except Exception:
        pass
    return res


# --- QoS (benign HTTP clients) -------------------------------------------
def _qos_bucket():
    return {'req': 0, 'ok': 0, 'retry': 0, 'retry_known': 0, 'lat': []}


def _qos_add(b, ok, retry, lat):
    b['req'] += 1
    if ok:
        b['ok'] += 1
        if lat is not None:
            b['lat'].append(lat)
    if retry is not None:
        b['retry_known'] += 1
        b['retry'] += retry


def _qos_summary(b):
    lat = sorted(b['lat'])
    return {'requests': b['req'],
            'success_rate': rate(b['ok'], b['req']),
            'retry_rate': rate(b['retry'], b['retry_known']),
            'latency_ms_p50': _percentile(lat, 50),
            'latency_ms_p95': _percentile(lat, 95)}


def load_qos(flows_dir, win=None, on_intervals=None):
    """Per-request QoS of the benign HTTP clients. A request belongs to the
    window/phase of its START (timestamp is written at completion, so start =
    timestamp - latency)."""
    files = sorted(glob.glob(os.path.join(flows_dir, 'qos_*.csv')))
    agg = {'files': len(files), 'requests_untrimmed': 0,
           'all': _qos_bucket(), 'by_profile': {},
           'on': _qos_bucket(), 'off': _qos_bucket()}
    for path in files:
        try:
            with open(path, newline='') as f:
                for r in csv.DictReader(f):
                    agg['requests_untrimmed'] += 1
                    ts = _float(r.get('timestamp'))
                    lat = _float(r.get('latency_ms'))
                    if ts is None:
                        continue
                    start = ts - (lat or 0.0) / 1000.0
                    if win is not None and not (win['start_epoch'] < start <= win['end_epoch']):
                        continue
                    ok = (r.get('ok') or '0').strip() == '1'
                    rv = r.get('retry')
                    retry = None if rv in (None, '') else (1 if rv.strip() not in ('0', '') else 0)
                    _qos_add(agg['all'], ok, retry, lat)
                    prof = r.get('profile', '?')
                    _qos_add(agg['by_profile'].setdefault(prof, _qos_bucket()), ok, retry, lat)
                    if on_intervals is not None:
                        ph = 'on' if in_intervals(start, on_intervals) else 'off'
                        _qos_add(agg[ph], ok, retry, lat)
        except OSError:
            continue
    return agg


# --- QoE (pyDash per-segment log) ----------------------------------------
def find_segment_files(flows_dir):
    files = glob.glob(os.path.join(flows_dir, 'pydash_segments_*.csv'))
    files += glob.glob(os.path.join(flows_dir, 'pydash_l*', 'pydash_segments*.csv'))
    return sorted(set(files))


def _qoe_bucket():
    return {'segments': 0, 'failed_segments': 0, 'failed_attempts': 0,
            'download_s': [], 'time_s': 0.0, 'low_buffer_s': 0.0}


def _qoe_summary(b, threshold):
    d = sorted(b['download_s'])
    return {'segments': b['segments'], 'failed_segments': b['failed_segments'],
            'failed_attempts': b['failed_attempts'],
            'download_s_p50': _percentile(d, 50),
            'download_s_p95': _percentile(d, 95),
            'observed_s': b['time_s'],
            f'buffer_below_{threshold:g}s_fraction': rate(b['low_buffer_s'], b['time_s']),
            'buffer_below_fraction': rate(b['low_buffer_s'], b['time_s'])}


def load_qoe_segments(flows_dir, win=None, on_intervals=None,
                      buffer_low_s=DEFAULT_BUFFER_LOW_S):
    """pydash_segments_<client>.csv (epoch,loop,segment,quality_bps,bytes,
    download_s,throughput_bps,buffer_s,attempts,status). A segment belongs to
    the window/phase of its epoch. The buffer level of a row holds until the
    next row of the same client (time-weighted fraction below buffer_low_s)."""
    files = find_segment_files(flows_dir)
    phased = on_intervals is not None
    agg = {'files': len(files), 'clients': [], 'all': _qoe_bucket(),
           'on': _qoe_bucket(), 'off': _qoe_bucket()}
    a = win['start_epoch'] if win else float('-inf')
    b = win['end_epoch'] if win else float('inf')
    for path in files:
        name = re.sub(r'^pydash_segments_?|\.csv$', '', os.path.basename(path)) \
            or os.path.basename(os.path.dirname(path))
        rows = []
        try:
            with open(path, newline='') as f:
                for r in csv.DictReader(f):
                    ep = _float(r.get('epoch'))
                    if ep is not None:
                        rows.append((ep, r))
        except OSError:
            continue
        rows.sort(key=lambda x: x[0])
        agg['clients'].append(name)
        for k, (ep, r) in enumerate(rows):
            # Buffer time from this row to the next, clipped to the window.
            if k + 1 < len(rows):
                lo, hi = max(ep, a), min(rows[k + 1][0], b)
                buf = _float(r.get('buffer_s'))
                if hi > lo and buf is not None:
                    low = buf < buffer_low_s
                    span = hi - lo
                    agg['all']['time_s'] += span
                    agg['all']['low_buffer_s'] += span if low else 0.0
                    if phased:
                        on_s = overlap(lo, hi, on_intervals)
                        agg['on']['time_s'] += on_s
                        agg['off']['time_s'] += span - on_s
                        if low:
                            agg['on']['low_buffer_s'] += on_s
                            agg['off']['low_buffer_s'] += span - on_s
            if not (a < ep <= b):
                continue
            failed = (r.get('status') or '').strip().lower() == 'failed'
            attempts = int(_float(r.get('attempts'), 1) or 1)
            dl = _float(r.get('download_s'))
            targets = [agg['all']]
            if phased:
                targets.append(agg['on' if in_intervals(ep, on_intervals) else 'off'])
            for t in targets:
                t['segments'] += 1
                if failed:
                    t['failed_segments'] += 1
                    t['failed_attempts'] += attempts
                else:
                    t['failed_attempts'] += max(attempts - 1, 0)
                    if dl is not None:
                        t['download_s'].append(dl)
    return agg


def load_pydash_qoe(flows_dir):
    clients = []
    for path in sorted(glob.glob(os.path.join(flows_dir, 'pydash_l*',
                                               'pydash_qoe.json'))):
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        client_name = os.path.basename(os.path.dirname(path))
        if client_name.startswith('pydash_'):
            client_name = client_name[len('pydash_'):]
        clients.append({
            'client': client_name,
            'return_code': data.get('return_code'),
            # False: the run ended before the video did (partial summary).
            'completed': data.get('completed'),
            'last_execution_time_seconds': data.get('last_execution_time_seconds'),
            'segments_downloaded': data.get('segments_downloaded'),
            'pauses_number': data.get('pauses_number'),
            'average_pause_seconds': data.get('average_pause_seconds'),
            'total_pause_seconds': data.get('total_pause_seconds'),
            'average_quality_index': data.get('average_quality_index'),
            'buffer_samples': data.get('buffer_samples', 0),
            'minimum_buffer_segments': data.get('minimum_buffer_segments'),
            'mean_throughput_bps': data.get('mean_throughput_bps'),
        })
    return {'clients': clients, 'client_count': len(clients)}


def check_client_count(manifest, qos_files, pydash_files):
    """Compara os arquivos de QoS com a frota declarada no manifesto. Mais
    arquivos que clientes indica sobra de outra rodada; menos indica cliente que
    não gravou QoS."""
    fleet = manifest.get('fleet_expanded')
    if not isinstance(fleet, list):
        return {'expected': None, 'message': None}
    expected = sum(1 for p in fleet if p != 'pydash')
    expected_pydash = len(fleet) - expected
    problems = []
    if qos_files != expected:
        problems.append(f'{qos_files} arquivos qos_l*.csv para {expected} clientes HTTP')
    if pydash_files != expected_pydash:
        problems.append(f'{pydash_files} resumos do pyDash para {expected_pydash} clientes pyDash')
    return {'expected': expected, 'message': '; '.join(problems) or None}


# --- W_yoyo ---------------------------------------------------------------
def w_yoyo(details, phases, cfg):
    if phases['mode'] == 'benign':
        return None, 'benign run'
    if cfg['ATTACK_MODE'] != 'yoyo':
        return None, 'not a yoyo run'
    total = details['replica_seconds_on'] + details['replica_seconds_off']
    if total <= 0:
        return None, 'no billed replica-seconds'
    wasted = details['replica_seconds_off']
    return wasted / total, (f"{wasted:.0f}/{total:.0f} replica-s in OFF time "
                            f"({phases['source']})")


# --- paired baseline --------------------------------------------------------
def _fleet_summary(fleet):
    if not isinstance(fleet, list):
        return 'n/a'
    counts = {}
    for p in fleet:
        counts[p] = counts.get(p, 0) + 1
    return f"{len(fleet)} clients " + ', '.join(f"{k}={v}" for k, v in sorted(counts.items()))


def _short(v, n=60):
    s = json.dumps(v, sort_keys=True)
    return s if len(s) <= n else s[:n - 3] + '...'


def compare_manifests(attacked, benign):
    """Differences that make the pair not truly paired. Seed, attack knobs and
    paths are expected to differ and are not listed as config differences."""
    diffs = []
    if attacked.get('fleet_expanded') != benign.get('fleet_expanded'):
        diffs.append(f"fleet differs: attacked {_fleet_summary(attacked.get('fleet_expanded'))}"
                     f" vs benign {_fleet_summary(benign.get('fleet_expanded'))}")
    if attacked.get('duration') != benign.get('duration'):
        diffs.append(f"duration differs: attacked {attacked.get('duration')}s "
                     f"vs benign {benign.get('duration')}s")
    if attacked.get('seed') != benign.get('seed'):
        diffs.append(f"seed differs: {attacked.get('seed')} vs {benign.get('seed')} "
                     f"(benign traffic is not the same sequence)")
    if attacked.get('git_sha') != benign.get('git_sha'):
        diffs.append(f"git_sha differs: {str(attacked.get('git_sha'))[:8]} vs "
                     f"{str(benign.get('git_sha'))[:8]}")
    if benign.get('config', {}).get('NUM_ATTACKERS', 0):
        diffs.append(f"baseline run has NUM_ATTACKERS="
                     f"{benign['config']['NUM_ATTACKERS']}: it is not benign")
    ca, cb = attacked.get('config', {}), benign.get('config', {})
    only = []
    for k in sorted(set(ca) | set(cb)):
        if k in PAIRING_IGNORED_KEYS or k.startswith(PAIRING_IGNORED_PREFIXES):
            continue
        tag = '[shaping] ' if ('SHAPING' in k.upper() or 'BW' in k.upper()) else ''
        if k not in ca or k not in cb:
            only.append(f"{tag}{k} (only in {'attacked' if k in ca else 'benign'})")
        elif ca[k] != cb[k]:
            diffs.append(f"{tag}config {k}: attacked={_short(ca[k])} benign={_short(cb[k])}")
    if only:
        diffs.append("config keys in only one manifest: " + ', '.join(only))
    return diffs


def paired_cost(att_comp, ben_comp):
    out = {}
    for k in ('total',) + COST_COMPONENTS:
        a, b = att_comp.get(k), ben_comp.get(k)
        out[k] = (a - b) if (a is not None and b is not None) else None
    return out


# --- main -----------------------------------------------------------------
def analyze(flows_dir, baseline_dir=None, trim_start=None, trim_end=None,
            buffer_low_s=DEFAULT_BUFFER_LOW_S):
    manifest = load_manifest(flows_dir)
    cfg = resolve_config(manifest)
    tick = cfg['TICK_SECONDS']
    p_vm = cfg['PRICING'].get('p_vm_per_sec', 0.0416 / 3600)
    ts = cfg['METRICS_TRIM_START_S'] if trim_start is None else trim_start
    te = cfg['METRICS_TRIM_END_S'] if trim_end is None else trim_end

    cost = load_cost(flows_dir, tick)
    win = analysis_window(cost, ts, te)
    phases = resolve_phases(flows_dir, cost, cfg)
    attack = phases['mode'] == 'attack'
    on_iv = phases['intervals'] if attack else None
    details = cost_details(cost, win, on_iv or [])
    comp = details['components']
    on_s = overlap(win['start_epoch'], win['end_epoch'], on_iv) if attack else 0.0

    # Reference (old definition, now over the window): MIN_REPLICAS compute floor.
    ref_base = cfg['MIN_REPLICAS'] * p_vm * win['length_s']
    ref_extra = comp['total'] - ref_base
    ab = attacker_bytes(flows_dir, win, cfg.get('lb_vip'),
                        (cost['run_start'], cost['run_end'])) if attack else \
        {'bytes': None, 'bytes_all_flows': None, 'bytes_lb_full_run': None,
         'bytes_non_lb': None, 'note': 'benign run: no attacker',
         'flow_clock_offset_s': None, 'median_syn_per_tcp_conn': None,
         'duplicated_capture_suspected': None}
    abytes = ab['bytes']
    ref = {
        'note': 'REFERENCE only: MIN_REPLICAS * p_vm_per_sec * window '
                '(compute floor; ignores LB and bandwidth cost of benign traffic)',
        'baseline': ref_base, 'extra': ref_extra,
        'NCO': (ref_extra / ref_base) if ref_base > 0 else None,
        'EAF': (ref_extra / abytes) if (abytes and attack) else None,
    }
    ref['EAF_cost_per_MB'] = ref['EAF'] * 1e6 if ref['EAF'] is not None else None

    paired = None
    if baseline_dir:
        bman = load_manifest(baseline_dir)
        bcfg = resolve_config(bman)
        bcost = load_cost(baseline_dir, bcfg['TICK_SECONDS'])
        bwin = analysis_window(bcost, ts, te)
        # The teardown makes two runs of the same EXPERIMENT_DURATION end a few
        # ticks apart, so their trimmed windows differ by some seconds. Compare
        # the same length: both windows are cut to the shorter one (end moved
        # back, snapped to a tick) before subtracting the costs.
        common = min(win['length_s'], bwin['length_s'])
        awin_p, bwin_p = win, bwin
        for _ in range(4):   # ticks are irregular: snap both until they agree
            awin_p = shorten_window(cost, awin_p, common)
            bwin_p = shorten_window(bcost, bwin_p, common)
            common = min(awin_p['length_s'], bwin_p['length_s'])
            if abs(awin_p['length_s'] - bwin_p['length_s']) <= tick:
                break
        acomp = cost_in_window(cost, awin_p)
        bcomp = cost_in_window(bcost, bwin_p)
        extra = paired_cost(acomp, bcomp)
        warnings = compare_manifests(manifest, bman)
        window_note = None
        if abs(awin_p['length_s'] - bwin_p['length_s']) > tick:
            warnings.append(f"trimmed windows differ: attacked {awin_p['length_s']:.0f}s "
                            f"vs benign {bwin_p['length_s']:.0f}s")
        elif abs(bwin['length_s'] - win['length_s']) > tick:
            window_note = (f"windows cut to a common {common:.0f}s (attacked "
                             f"{win['length_s']:.0f}s, benign {bwin['length_s']:.0f}s)")
        if cost['schema'] != bcost['schema']:
            warnings.append(f"edos_cost.csv schemas differ (attacked {cost['schema']}, "
                            f"benign {bcost['schema']}): lb/bw costs follow different models")
        ex = extra['total']
        paired = {
            'baseline_dir': os.path.abspath(baseline_dir),
            'window_s': {'attacked': win['length_s'], 'benign': bwin['length_s'],
                         'common': common},
            'window_note': window_note,
            'attacked': acomp, 'benign': bcomp, 'extra': extra,
            'NCO': (ex / bcomp['total']) if (bcomp['total'] or 0) > 0 else None,
            'EAF': (ex / abytes) if (abytes and attack) else None,
            'warnings': warnings, 'paired': not warnings,
        }
        paired['EAF_cost_per_MB'] = paired['EAF'] * 1e6 if paired['EAF'] is not None else None

    use = paired if paired is not None else ref
    method = 'paired_baseline' if paired is not None else 'reference_min_pool'

    wy, wy_note = w_yoyo(details, phases, cfg)
    qos = load_qos(flows_dir, win, on_iv)
    qoe = load_qoe_segments(flows_dir, win, on_iv, buffer_low_s)
    pydash_qoe = load_pydash_qoe(flows_dir)
    qos_warning = check_client_count(manifest, qos['files'], pydash_qoe['client_count'])

    full_total = cost['cum']['total'][-1]
    lat = sorted(qos['all']['lat'])
    qsum = _qos_summary(qos['all'])
    result = {
        'run': {
            'dir': os.path.abspath(flows_dir),
            'git_sha': manifest.get('git_sha'),
            'seed': manifest.get('seed'),
            'attack_mode': cfg['ATTACK_MODE'],
            'mode': phases['mode'],
            'num_attackers': cfg.get('NUM_ATTACKERS'),
            'duration_s': round(cost['duration'], 1),
            'cost_csv_schema': cost['schema'],
        },
        'window': win,
        'phases': {
            'source': phases['source'], 'note': phases['note'],
            'files': phases.get('files'), 'attackers': phases.get('attackers'),
            'on_intervals_epoch': on_iv or [],
            'on_s_in_window': on_s if attack else None,
            'off_s_in_window': (win['length_s'] - on_s) if attack else None,
            'slowhttptest_launches': phases.get('launches'),
            'slowhttptest_early_exits': phases.get('early_exits'),
        },
        'cost': {
            # Window values (trimmed); see full_run for the whole timeline.
            'total': comp['total'], 'baseline_min_pool': ref_base,
            'extra_above_baseline': ref_extra,
            'replica_seconds': details['replica_seconds'],
            'vm_cost': comp['vm_cost'], 'lcu_cost': comp['lcu_cost'],
            'bw_cost': comp['bw_cost'],
            'lb_cost_model': ('NLB NLCU (lcu_cost column)' if cost['schema'] == 'new'
                              else 'ALB LCU (lcu_cost column, old run)'),
            'cost_attack_on': details['cost_attack_on'] if attack else None,
            'cost_attack_off': details['cost_attack_off'] if attack else None,
            'bytes_total': details['bytes_total'], 'bytes_in': details['bytes_in'],
            'bytes_out': details['bytes_out'], 'nlcu_mean': details['nlcu_mean'],
            'host_cpu_pct': details['host_cpu_pct'],
            'host_mem_pct': details['host_mem_pct'],
            'cut_conns': details['cut_conns'],
            'billed_column': cost['billed_column'],
            'full_run': {
                'total': full_total,
                **{c: (cost['cum'][c][-1] if cost['cum'][c] is not None else None)
                   for c in COST_COMPONENTS},
                'replica_seconds': sum(b * tick for b in cost['billed']),
                'duration_s': cost['duration'],
            },
        },
        'NCO': use['NCO'],
        'EAF': use['EAF'],
        'EAF_cost_per_MB': use['EAF_cost_per_MB'],
        'nco_eaf_method': method,
        'reference_min_pool': ref,
        'paired': paired,
        'attacker_bytes': abytes,
        'attacker_bytes_note': ab['note'],
        'attacker_bytes_all_flows': ab['bytes_all_flows'],
        'attacker_bytes_lb_full_run': ab['bytes_lb_full_run'],
        'attacker_bytes_non_lb': ab['bytes_non_lb'],
        'capture': {
            'flow_clock_offset_s': ab['flow_clock_offset_s'],
            'median_syn_per_tcp_conn': ab['median_syn_per_tcp_conn'],
            'duplicated_capture_suspected': ab['duplicated_capture_suspected'],
        },
        'W_yoyo': wy,
        'W_yoyo_note': wy_note,
        'qos': {
            'files': qos['files'], 'requests': qsum['requests'],
            'requests_untrimmed': qos['requests_untrimmed'],
            'expected_files': qos_warning['expected'],
            'warning': qos_warning['message'],
            'success_rate': qsum['success_rate'],
            'retry_rate': qsum['retry_rate'],
            'latency_ms': {
                'mean': (sum(lat) / len(lat)) if lat else None,
                'p50': _percentile(lat, 50), 'p95': _percentile(lat, 95),
                'p99': _percentile(lat, 99),
            },
            'by_profile': {k: _qos_summary(v) for k, v in qos['by_profile'].items()},
            'success_rate_attack_on': rate(qos['on']['ok'], qos['on']['req']) if attack else None,
            'success_rate_attack_off': rate(qos['off']['ok'], qos['off']['req']) if attack else None,
            'attack_on': _qos_summary(qos['on']) if attack else None,
            'attack_off': _qos_summary(qos['off']) if attack else None,
        },
        'qoe': {
            'files': qoe['files'], 'clients': qoe['clients'],
            'buffer_low_threshold_s': buffer_low_s,
            'all': _qoe_summary(qoe['all'], buffer_low_s),
            'attack_on': _qoe_summary(qoe['on'], buffer_low_s) if attack else None,
            'attack_off': _qoe_summary(qoe['off'], buffer_low_s) if attack else None,
        },
        'pydash_qoe': pydash_qoe,
        'assumptions': {
            'time': 'all timestamps are epoch seconds; CICFlowMeter Timestamp is UTC',
            'window': (f"first {ts}s and last {te}s of the cost timeline left out of "
                       f"cost, QoS (by request start) and QoE (by segment epoch)"),
            'baseline': ('paired: cost(attacked) - cost(benign run) per component, same '
                         'trimmed window' if paired is not None else
                         'reference: MIN_REPLICAS * p_vm_per_sec * window (compute floor)'),
            'NCO': 'extra_cost / benign_total_cost' if paired is not None
                   else 'extra_cost / reference_baseline (reference only)',
            'EAF': 'extra_cost / attacker_bytes; ' + str(ab['note']),
            'W_yoyo': 'billed replica-seconds in OFF time / total, in the window; '
                      'phases from ' + phases['source'],
            'pricing_p_vm_per_sec': p_vm,
        },
    }
    return result


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--run-dir', '--flows-dir', dest='flows_dir', default=None,
                    help='pasta da rodada (padrão: a mais recente em rodadas/)')
    ap.add_argument('--baseline', default=None,
                    help='pasta da rodada benigna pareada (custo do ataque = '
                         'custo(atacada) - custo(benigna))')
    ap.add_argument('--trim-start', type=float, default=None,
                    help='segundos descartados no início (padrão: '
                         'METRICS_TRIM_START_S do manifesto, ou 15)')
    ap.add_argument('--trim-end', type=float, default=None,
                    help='segundos descartados no fim (padrão: '
                         'METRICS_TRIM_END_S do manifesto, ou 60)')
    ap.add_argument('--buffer-low-s', type=float, default=DEFAULT_BUFFER_LOW_S,
                    help='limiar de buffer baixo do pyDash, em segundos (padrão 5)')
    ap.add_argument('--out', default=None)
    args = ap.parse_args(argv)
    if args.flows_dir is None:
        import edos_rodadas
        latest = edos_rodadas.latest_run_dir()
        if latest is None:
            raise SystemExit("[metrics] Nenhuma rodada com edos_cost.csv em rodadas/; "
                             "use --run-dir.")
        args.flows_dir = str(latest)
        print(f"[metrics] Usando a rodada mais recente: {latest}")
    out_path = args.out or os.path.join(args.flows_dir, 'edos_metrics.json')

    result = analyze(args.flows_dir, args.baseline, args.trim_start,
                     args.trim_end, args.buffer_low_s)
    with open(out_path, 'w') as f:
        json.dump(result, f, indent=2)

    _print_report(result)
    print(f"\n[metrics] wrote {out_path}")
    return result


def _fmt(x, nd=4):
    return 'n/a' if x is None else f'{x:.{nd}f}'


def _print_report(r):
    attack = r['run']['mode'] == 'attack'
    print("\n[LST2.0][EDoS] ===== Derived metrics =====")
    print(f"  Pasta          : {r['run']['dir']}")
    print(f"  Run            : mode={r['run']['mode']} attack_mode={r['run']['attack_mode']} "
          f"seed={r['run']['seed']} duration={r['run']['duration_s']}s "
          f"cost_csv={r['run']['cost_csv_schema']}")
    w = r['window']
    print(f"  Window         : {w['length_s']:.0f}s (trim {w['trim_start_s']:g}s start, "
          f"{w['trim_end_s']:g}s end; epoch {w['start_epoch']:.0f}-{w['end_epoch']:.0f})"
          + (f" -- {w['note']}" if w['note'] else ''))
    ph = r['phases']
    if attack:
        print(f"  Phases         : source={ph['source']} ON={_fmt(ph['on_s_in_window'], 0)}s "
              f"OFF={_fmt(ph['off_s_in_window'], 0)}s in window | {ph['note']}")
    else:
        print(f"  Phases         : {ph['note']}")
    c = r['cost']
    print(f"  Cost (window)  : total={_fmt(c['total'])} vm={_fmt(c['vm_cost'])} "
          f"lb={_fmt(c['lcu_cost'])} bw={_fmt(c['bw_cost'])} [{c['lb_cost_model']}]")
    fr = c['full_run']
    print(f"  Cost (full run): total={_fmt(fr['total'])} vm={_fmt(fr['vm_cost'])} "
          f"lb={_fmt(fr['lcu_cost'])} bw={_fmt(fr['bw_cost'])}")
    if attack and c['cost_attack_on'] is not None:
        print(f"    attack ON/OFF: cost {_fmt(c['cost_attack_on'])} / {_fmt(c['cost_attack_off'])}")
    if c['host_cpu_pct']:
        print(f"    host cpu %   : mean={_fmt(c['host_cpu_pct']['mean'], 1)} "
              f"max={_fmt(c['host_cpu_pct']['max'], 1)}")
    p = r['paired']
    if p is not None:
        e = p['extra']
        print(f"  Paired baseline: {p['baseline_dir']}")
        print(f"    benign cost  : total={_fmt(p['benign']['total'])} "
              f"vm={_fmt(p['benign']['vm_cost'])} lb={_fmt(p['benign']['lcu_cost'])} "
              f"bw={_fmt(p['benign']['bw_cost'])}")
        print(f"    attack extra : total={_fmt(e['total'])} vm={_fmt(e['vm_cost'])} "
              f"lb={_fmt(e['lcu_cost'])} bw={_fmt(e['bw_cost'])}")
        for wmsg in p['warnings']:
            print(f"    AVISO (pareamento): {wmsg}")
    if attack:
        label = 'paired' if r['nco_eaf_method'] == 'paired_baseline' else 'REFERENCE MIN_REPLICAS pool'
        print(f"  NCO            : {_fmt(r['NCO'])}  ({label})")
        print(f"  EAF            : {_fmt(r['EAF'], 10)} per byte  "
              f"({_fmt(r['EAF_cost_per_MB'])} per MB) | {r['attacker_bytes_note']}")
        ref = r['reference_min_pool']
        if r['nco_eaf_method'] == 'paired_baseline':
            print(f"  Reference      : NCO={_fmt(ref['NCO'])} EAF/MB={_fmt(ref['EAF_cost_per_MB'])} "
                  f"(MIN_REPLICAS*p_vm floor {_fmt(ref['baseline'])}; reference only)")
        if r['attacker_bytes_non_lb']:
            print(f"    excluded     : {r['attacker_bytes_non_lb']:.0f} bytes of attack-labelled "
                  f"flows not involving the LB VIP (e.g. apt-get)")
        cap = r['capture']
        if cap.get('duplicated_capture_suspected'):
            print(f"    AVISO        : median {cap['median_syn_per_tcp_conn']:g} SYN flags per "
                  f"TCP connection (2 expected): packets look captured twice, so "
                  f"attacker_bytes is likely ~2x")
        print(f"  W_yoyo         : {_fmt(r['W_yoyo'], 3)}  ({r['W_yoyo_note']})")
    else:
        print(f"  NCO/EAF/W_yoyo : not applicable (benign run); "
              f"reference NCO={_fmt(r['reference_min_pool']['NCO'])}")
    q = r['qos']
    lm = q['latency_ms']
    print(f"  QoS (benign)   : {q['requests']} reqs in window ({q['requests_untrimmed']} total) "
          f"from {q['files']} clients, success={_fmt(q['success_rate'], 3)} "
          f"retry={_fmt(q['retry_rate'], 3)} p50={_fmt(lm['p50'], 1)}ms p95={_fmt(lm['p95'], 1)}ms")
    if q.get('warning'):
        print(f"    AVISO        : {q['warning']}")
    print(f"    latency ms   : mean={_fmt(lm['mean'],1)} p50={_fmt(lm['p50'],1)} "
          f"p95={_fmt(lm['p95'],1)} p99={_fmt(lm['p99'],1)}")
    if attack:
        for name in ('attack_on', 'attack_off'):
            s = q[name]
            print(f"    {name:<13}: {s['requests']} reqs, success={_fmt(s['success_rate'],3)} "
                  f"retry={_fmt(s['retry_rate'],3)} p50={_fmt(s['latency_ms_p50'],1)}ms "
                  f"p95={_fmt(s['latency_ms_p95'],1)}ms")
    for prof, v in q['by_profile'].items():
        print(f"    {prof:<12}: {v['requests']} reqs, success={_fmt(v['success_rate'],3)} "
              f"retry={_fmt(v['retry_rate'],3)}")
    qoe = r['qoe']
    if qoe['files']:
        thr = qoe['buffer_low_threshold_s']
        for name in ('all', 'attack_on', 'attack_off'):
            s = qoe[name]
            if s is None:
                continue
            print(f"  QoE {name:<10}: {s['segments']} segs, failed segs={s['failed_segments']} "
                  f"failed attempts={s['failed_attempts']}, download p50/p95="
                  f"{_fmt(s['download_s_p50'],2)}/{_fmt(s['download_s_p95'],2)}s, "
                  f"buffer<{thr:g}s {_fmt(s['buffer_below_fraction'],3)} of time")
    else:
        print("  QoE (segments): no pydash_segments_*.csv in this run")
    pydash = r['pydash_qoe']
    for client in pydash['clients']:
        playback = ('complete' if client['completed']
                    else f"partial ({_fmt(client['last_execution_time_seconds'], 0)}s)")
        print(f"  pyDash {client['client']}: playback={playback}, "
              f"pauses={client['pauses_number']}, "
              f"avg_pause={_fmt(client['average_pause_seconds'], 2)}s, "
              f"total_pause={_fmt(client['total_pause_seconds'], 1)}s, "
              f"mean_throughput={_fmt(client['mean_throughput_bps'], 0)}bps")


if __name__ == '__main__':
    main()

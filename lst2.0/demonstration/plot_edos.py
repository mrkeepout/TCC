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

# Brief: Plots the EDoS cost timeline produced by the autoscaler
# (<pasta da rodada>/edos_cost.csv) into a figure showing, over time: the
# replicas SERVING (in the LB pool) and the replicas BILLED (warming + serving +
# draining), the active connections at the load balancer, and the cumulative
# cost. The MAX_REPLICAS line applies to the serving/desired capacity only:
# draining replicas are billed but do not count toward it, so the billed series
# can legitimately sit above that line for a while after a scale-in.
# Works with old CSVs (no warming/active/draining/billed columns).
#
# Usage:
#   pip install matplotlib
#   python3 plot_edos.py [--run-dir rodadas/<rodada>] [--csv ...] [--out ...]
#   (sem argumentos: usa a rodada mais recente em rodadas/)

import argparse
import os
import csv
import sys


def _num(row, key, cast=float):
    value = row.get(key)
    if value is None or value == '':
        return None
    try:
        return cast(float(value))
    except ValueError:
        return None


def load(path):
    data = {'t': [], 'billed': [], 'serving': [], 'conns': [], 'cost': [],
            'cut': []}
    with open(path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            t = _num(row, 'timestamp')
            if t is None:
                continue
            # 'active_replicas' has always been the BILLED count (every alive
            # replica); 'billed' repeats it in newer CSVs.
            billed = _num(row, 'billed', int)
            if billed is None:
                billed = _num(row, 'active_replicas', int)
            serving = _num(row, 'active', int)
            data['t'].append(t)
            data['billed'].append(billed)
            data['serving'].append(serving)
            data['conns'].append(_num(row, 'active_conns', int))
            data['cost'].append(_num(row, 'cumulative_cost'))
            data['cut'].append(_num(row, 'cut_conns', int))
    if not data['t']:
        raise SystemExit(f"[plot] {path} has no data rows yet.")
    t0 = data['t'][0]
    data['t'] = [x - t0 for x in data['t']]  # seconds since experiment start
    return data


def _max_replicas():
    try:
        import edos_config
        return getattr(edos_config, 'MAX_REPLICAS', None)
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run-dir', default=None,
                    help='pasta da rodada (padrão: a mais recente em rodadas/)')
    ap.add_argument('--csv', default=None, help='padrão: <run-dir>/edos_cost.csv')
    ap.add_argument('--out', default=None, help='padrão: ao lado do CSV, edos_plot.png')
    ap.add_argument('--max-replicas', type=int, default=None,
                    help='linha de MAX_REPLICAS (padrão: edos_config.MAX_REPLICAS)')
    ap.add_argument('--show', action='store_true', help='open an interactive window')
    args = ap.parse_args()
    if args.csv is None:
        run_dir = args.run_dir
        if run_dir is None:
            import edos_rodadas
            run_dir = edos_rodadas.latest_run_dir()
            if run_dir is None:
                sys.exit("[plot] Nenhuma rodada com edos_cost.csv em rodadas/; "
                         "use --run-dir ou --csv.")
            print(f"[plot] Usando a rodada mais recente: {run_dir}")
        args.csv = os.path.join(str(run_dir), 'edos_cost.csv')
    if args.out is None:
        args.out = os.path.join(os.path.dirname(os.path.abspath(args.csv)), 'edos_plot.png')

    try:
        import matplotlib
        if not args.show:
            matplotlib.use('Agg')  # headless: just write the PNG
        import matplotlib.pyplot as plt
    except ImportError:
        sys.exit("[plot] matplotlib not installed. Run: pip install matplotlib")

    d = load(args.csv)
    t = d['t']
    has_serving = any(v is not None for v in d['serving'])

    fig, ax_left = plt.subplots(figsize=(11, 5))

    # Left axis: counts (replicas as step lines, connections as a thin line).
    ax_left.step(t, [v if v is not None else float('nan') for v in d['billed']],
                 where='post', color='#d62728', linewidth=2.2,
                 label='Réplicas pagas (aquecendo + atendendo + saindo)')
    if has_serving:
        ax_left.step(t, [v if v is not None else float('nan') for v in d['serving']],
                     where='post', color='#2ca02c', linewidth=1.8,
                     label='Réplicas atendendo (no pool)')
    max_r = args.max_replicas if args.max_replicas is not None else _max_replicas()
    if max_r:
        ax_left.axhline(max_r, color='#2ca02c', linestyle='--', linewidth=1.0,
                        label=f'MAX_REPLICAS = {max_r} (capacidade desejada)')
    ax_left.plot(t, [v if v is not None else float('nan') for v in d['conns']],
                 color='#7f7f7f', linewidth=1.0, alpha=0.8, label='Conexões no LB')
    cut_t = [x for x, c in zip(t, d['cut']) if c]
    if cut_t:
        for x in cut_t:
            ax_left.axvline(x, color='#9467bd', linestyle=':', linewidth=1.0)
        ax_left.plot([], [], color='#9467bd', linestyle=':',
                     label=f"Conexões cortadas ({sum(c for c in d['cut'] if c)})")
    ax_left.set_xlabel('Tempo (s desde o início)')
    ax_left.set_ylabel('Réplicas / Conexões')
    ax_left.set_ylim(bottom=0)
    ax_left.grid(True, alpha=0.3)

    # Right axis: cumulative cost.
    ax_right = ax_left.twinx()
    ax_right.plot(t, [v if v is not None else float('nan') for v in d['cost']],
                  color='#1f77b4', linewidth=2.2, label='Custo acumulado')
    ax_right.set_ylabel('Custo acumulado (US$)')
    ax_right.set_ylim(bottom=0)

    # Merge legends from both axes.
    lines = ax_left.get_lines() + ax_right.get_lines()
    lines = [l for l in lines if not l.get_label().startswith('_')]
    ax_left.legend(lines, [l.get_label() for l in lines], loc='upper left', fontsize=8)

    plt.title('EDoS — elasticidade e custo ao longo do ataque')
    fig.tight_layout()

    fig.savefig(args.out, dpi=130)
    print(f"[plot] saved {args.out}")
    billed = [v for v in d['billed'] if v is not None]
    costs = [v for v in d['cost'] if v is not None]
    msg = f"[plot] billed replicas: min={min(billed)} max={max(billed)}" if billed else "[plot]"
    if has_serving:
        serving = [v for v in d['serving'] if v is not None]
        msg += f" | serving: min={min(serving)} max={max(serving)}"
    if costs:
        msg += f" | final cost={costs[-1]:.4f} over {t[-1]:.0f}s"
    print(msg)
    if args.show:
        plt.show()


if __name__ == '__main__':
    main()

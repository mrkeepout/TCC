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

# Brief: agrega a varredura mimetica (coerencia/varredura_mimetico.sh) numa
# tabela por ponto do grid (origens x sessoes/origem x think-scale), com a
# mediana das seeds. Para cada ponto diz:
#   - escalou? (billed >= 2 em alguma amostra -> forcou replica paga)
#   - lucrativo? (NCO pareado > 0; NCO < 0 = virou DoS, banda caiu)
#   - custo da vitima (NCO) e custo do atacante (bytes no edge + conexao-hora)
#   - fator de amplificacao: sobrecusto da vitima por MB do atacante (EAF, ja
#     calculado pelo edos_metrics.py) e por conexao-hora do atacante.
#
# Le, por rodada: run_manifest.json (config: NUM_ATTACKERS, MIMIC_CONNS,
# MIMIC_THINK_SCALE, PULSE_ON, SCALE_UP_CONN), edos_cost.csv (active_conns,
# billed) e edos_metrics_pareado.json (NCO, EAF, attacker_bytes). So depende da
# biblioteca padrao. Nao toca na deteccao (D1/D2/D3): isso vem do
# detection/furtividade/montar_dados.py (dois eixos), depois.
#
# Uso:
#   python3 coerencia/analise_mimetico.py                      # cenario c, rodadas/
#   python3 coerencia/analise_mimetico.py --prefixo mimetico-c --out /tmp/t.csv
#   python3 coerencia/analise_mimetico.py --rodadas /caminho/rodadas

import argparse
import csv
import glob
import json
import os
import re
import statistics as st
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.dirname(HERE)
# O nome da pasta troca o ponto do think-scale por traco (ts1.0 -> ts1-0), entao
# aceitamos [0-9.\-] no token; M, C e seed vem do nome, o think-scale vem do
# manifesto (float exato), para nao depender da forma do token.
NAME_RE = re.compile(r'-m(\d+)-c(\d+)-ts[0-9.\-]+-s(\d+)(?:_|$)')


def _latest(pattern):
    paths = sorted(glob.glob(pattern), key=os.path.getmtime, reverse=True)
    return paths[0] if paths else None


def _ensure_pareado(run_dir, rodadas, prefixo, seed, compute):
    """Return the paired-metrics dict. If edos_metrics_pareado.json is present
    in the run dir, read it. Otherwise (the sweep's paired step did not write
    it), compute it read-only against the same-seed benign run, writing the JSON
    to a temp file (rodadas/ is root-owned, so we never write there)."""
    inplace = _load_json(os.path.join(run_dir, 'edos_metrics_pareado.json'))
    if inplace is not None:
        return inplace
    if not compute:
        return None
    baseline = _latest(os.path.join(rodadas, f'{prefixo}-benigna-s{seed}_*'))
    if not baseline:
        return None
    out = os.path.join(tempfile.gettempdir(),
                       f'pareado_{os.path.basename(run_dir)}.json')
    try:
        subprocess.run([sys.executable, 'edos_metrics.py', '--run-dir', run_dir,
                        '--baseline', baseline, '--out', out],
                       cwd=DEMO, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                       timeout=180)
    except (subprocess.SubprocessError, OSError):
        return None
    return _load_json(out)


def _load_json(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _cost_series(run_dir):
    """max active_conns and max billed over the whole run (billed>=2 means an
    extra paid replica was forced at some point)."""
    path = os.path.join(run_dir, 'edos_cost.csv')
    ac, billed = [], []
    try:
        with open(path, newline='') as f:
            for row in csv.DictReader(f):
                for col, acc in (('active_conns', ac),
                                 ('billed', billed),
                                 ('active_replicas', billed)):
                    v = row.get(col)
                    if v not in (None, '') and (col != 'active_replicas' or not billed):
                        try:
                            acc.append(float(v))
                        except ValueError:
                            pass
    except OSError:
        return None, None
    return (max(ac) if ac else None), (max(billed) if billed else None)


def collect(rodadas, prefixo, compute=True):
    rounds = {}  # (M, C, TS) -> list of per-seed dicts
    seen = set()
    for metrics in glob.glob(os.path.join(rodadas, f'{prefixo}-m*-c*-ts*', 'edos_metrics.json')):
        run_dir = os.path.dirname(metrics)
        base = os.path.basename(run_dir)
        m = NAME_RE.search(base)
        if not m:
            continue
        M, C, seed = int(m[1]), int(m[2]), int(m[3])
        man = _load_json(os.path.join(run_dir, 'run_manifest.json')) or {}
        cfg = man.get('config', {})
        TS = float(cfg.get('MIMIC_THINK_SCALE', 1.0))
        if (M, C, TS, seed) in seen:
            continue
        seen.add((M, C, TS, seed))
        pulse_on = cfg.get('PULSE_ON', 720)
        trigger = cfg.get('SCALE_UP_CONN')
        pareado = _ensure_pareado(run_dir, rodadas, prefixo, seed, compute)
        ac_max, billed_max = _cost_series(run_dir)
        rec = {
            'seed': seed, 'dir': base,
            'ac_max': ac_max, 'billed_max': billed_max,
            'trigger': trigger, 'pulse_on': pulse_on,
            'nco': None, 'eaf_per_mb': None, 'atk_bytes': None,
            'conn_hours': M * C * (pulse_on / 3600.0),
        }
        if pareado:
            rec['nco'] = pareado.get('NCO')
            rec['eaf_per_mb'] = pareado.get('EAF_cost_per_MB')
            rec['atk_bytes'] = pareado.get('attacker_bytes')
        rounds.setdefault((M, C, TS), []).append(rec)
    return rounds


def _med(vals):
    vals = [v for v in vals if v is not None]
    return st.median(vals) if vals else None


def summarize(rounds):
    out = []
    for (M, C, TS), recs in sorted(rounds.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        recs.sort(key=lambda r: r['seed'])
        n = len(recs)
        scaled = sum(1 for r in recs if (r['billed_max'] or 0) >= 2)
        ncos = [r['nco'] for r in recs if r['nco'] is not None]
        lucr = sum(1 for v in ncos if v > 0)
        out.append({
            'origens': M, 'sessoes_por_ip': C, 'think_scale': TS,
            'sessoes_total': M * C, 'seeds': n,
            'escalou_n': scaled, 'lucrativo_n': lucr,
            'ac_max_med': _med([r['ac_max'] for r in recs]),
            'billed_max_med': _med([r['billed_max'] for r in recs]),
            'nco_med': _med(ncos),
            'eaf_per_mb_med': _med([r['eaf_per_mb'] for r in recs]),
            'atk_bytes_med': _med([r['atk_bytes'] for r in recs]),
            'conn_hours': recs[0]['conn_hours'],
            'trigger': recs[0]['trigger'],
        })
    return out


def _fmt(v, nd=3):
    if v is None:
        return '-'
    if isinstance(v, float):
        return f'{v:.{nd}f}'
    return str(v)


def main():
    p = argparse.ArgumentParser(description='Agrega a varredura mimetica')
    p.add_argument('--rodadas', default=os.path.join(DEMO, 'rodadas'))
    p.add_argument('--prefixo', default='mimetico-c')
    p.add_argument('--out', default=None, help='CSV de saida (opcional)')
    p.add_argument('--no-compute', action='store_true',
                   help='nao recalcular o pareado que faltar (so le o que existe)')
    a = p.parse_args()

    rounds = collect(a.rodadas, a.prefixo, compute=not a.no_compute)
    if not rounds:
        print(f'nenhuma rodada de ataque {a.prefixo}-m*-c*-ts* com edos_metrics.json '
              f'em {a.rodadas}')
        return
    rows = summarize(rounds)
    trig = next((r['trigger'] for r in rows if r['trigger'] is not None), '?')
    print(f'\nVarredura mimetica ({a.prefixo}) — gatilho SCALE_UP_CONN = {trig}')
    print('escalou/lucrativo = nº de seeds em que billed>=2 / NCO>0 (de "seeds")\n')
    hdr = ('orig', 'sess/IP', 'ts', 'sess.tot', 'seeds', 'escalou',
           'lucr', 'ac_max', 'billed', 'NCO', 'EAF $/MB', 'atk_MB', 'conn-h')
    print('{:>4} {:>7} {:>4} {:>8} {:>5} {:>7} {:>5} {:>7} {:>6} {:>7} {:>9} {:>7} {:>7}'.format(*hdr))
    for r in rows:
        atk_mb = (r['atk_bytes_med'] / 1e6) if r['atk_bytes_med'] is not None else None
        print('{:>4} {:>7} {:>4} {:>8} {:>5} {:>7} {:>5} {:>7} {:>6} {:>7} {:>9} {:>7} {:>7}'.format(
            r['origens'], r['sessoes_por_ip'], _fmt(r['think_scale'], 1),
            r['sessoes_total'], r['seeds'],
            f"{r['escalou_n']}/{r['seeds']}", f"{r['lucrativo_n']}/{r['seeds']}",
            _fmt(r['ac_max_med'], 1), _fmt(r['billed_max_med'], 1),
            _fmt(r['nco_med'], 3), _fmt(r['eaf_per_mb_med'], 4),
            _fmt(atk_mb, 1), _fmt(r['conn_hours'], 2)))
    print('\nLeitura: "escalou" consistente (ex. 3/3) + NCO>0 = ataque confiavel e lucrativo.')
    print('Comparar o nº de IPs (origens) entre pontos que escalam: menos IPs = mais barato.')
    if a.out:
        with open(a.out, 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        print(f'\nCSV: {a.out}')


if __name__ == '__main__':
    main()

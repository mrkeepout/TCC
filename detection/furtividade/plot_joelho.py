#!/usr/bin/env python3
"""Figura do joelho detecção × dano em função do nº de conexões do ataque.

(a) P(detecção por trecho de 60 s) com IC de Wilson 95 %, uma curva por janela
    j, e a FPR medida nas benignas (mesmo recorte) como faixa de referência;
(b) NCO pareado de cada rodada e a mediana por nível, no mesmo eixo x.
A faixa cinza marca a folga H: entre o maior nível que NÃO escalou e o menor
que escalou (lido do edos_cost.csv de cada rodada, coluna billed).
Se a detecção já está em ~1 abaixo de H, a janela "furtivo e danoso" é vazia.

Uso:
  python3 plot_joelho.py --dados det_conns.csv --rodadas <pastas varredura-c*> \
      --detector maha --saida fig_joelho
"""
import argparse
import csv
import glob
import os

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


def wilson(k, n, z=1.96):
    if n == 0:
        return np.nan, np.nan
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return c - h, c + h


def escalou(pasta):
    with open(os.path.join(pasta, 'edos_cost.csv')) as f:
        return max(int(r['billed']) for r in csv.DictReader(f)) > 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dados', required=True)
    ap.add_argument('--rodadas', nargs='+', required=True)
    ap.add_argument('--detector', default='maha')
    ap.add_argument('--janelas', type=float, nargs='+', default=[5, 30])
    ap.add_argument('--saida', default='fig_joelho')
    a = ap.parse_args()

    d = pd.read_csv(a.dados)
    d = d[d.detector == a.detector]
    ben = d[d.teste == 'benigno']
    atk = d[d.teste != 'benigno'].copy()
    atk['total'] = atk.conns * atk.atacantes

    # folga empírica: maior total que não escalou, menor que escalou
    lvl = {}
    for p in a.rodadas:
        if not os.path.isdir(p):
            continue
        nome = os.path.basename(p.rstrip('/'))
        sub = atk[atk.rodada == nome]
        if sub.empty:
            continue
        lvl.setdefault(int(sub.total.iloc[0]), []).append(escalou(p))
    nao = [t for t, v in lvl.items() if not any(v)]
    sim = [t for t, v in lvl.items() if all(v)]
    h_lo, h_hi = (max(nao) if nao else 0), (min(sim) if sim else None)

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(6.4, 5.6), sharex=True,
                                   gridspec_kw={'height_ratios': [1.1, 1]})
    cores = ['#1f5fa8', '#c2502a', '#2a8a57', '#7a4fa0']
    for i, j in enumerate(a.janelas):
        s = atk[atk.j == j].groupby('total').detectado.agg(['sum', 'count'])
        x = s.index.values
        p = (s['sum'] / s['count']).values
        lo, hi = zip(*[wilson(k, n) for k, n in zip(s['sum'], s['count'])])
        ax1.plot(x, p, 'o-', color=cores[i % 4], ms=4, label=f'ataque, j = {j:g} s')
        ax1.fill_between(x, lo, hi, color=cores[i % 4], alpha=.15, lw=0)
        b = ben[ben.j == j].detectado
        if len(b):
            ax1.axhline(b.mean(), color=cores[i % 4], ls=':', lw=1)
    ax1.plot([], [], 'k:', lw=1, label='FPR medida (benignas)')
    ax1.set_ylabel('P(detecção) por trecho de 60 s')
    ax1.set_ylim(-0.03, 1.05)
    ax1.legend(loc='center right', fontsize=8, frameon=False)

    por = atk.drop_duplicates('rodada')[['rodada', 'total', 'nco']]
    ax2.scatter(por.total, 100 * por.nco, s=14, color='#555', alpha=.7,
                label='rodada (NCO pareado)')
    med = por.groupby('total').nco.median()
    ax2.plot(med.index, 100 * med.values, 'k-', lw=1.4, label='mediana')
    ax2.axhline(0, color='#999', lw=.8)
    ax2.set_ylabel('NCO pareado (%)')
    ax2.set_xlabel('Conexões simultâneas do ataque (2 atacantes × SLOW_CONNS)')
    ax2.legend(loc='upper left', fontsize=8, frameon=False)

    for ax in (ax1, ax2):
        ax.set_xscale('log')
        if h_hi is not None:
            ax.axvspan(h_lo, h_hi, color='#bbb', alpha=.35, lw=0)
    if h_hi is not None:
        ax1.text(np.sqrt(h_lo * h_hi), 0.45, 'folga H\n(1º scale-out)',
                 ha='center', fontsize=8)
    xt = sorted(atk.total.unique())
    ax2.set_xticks(xt)
    ax2.set_xticklabels([str(int(t)) for t in xt])
    ax2.minorticks_off()
    fig.tight_layout()
    for ext in ('pdf', 'png'):
        fig.savefig(f'{a.saida}.{ext}', dpi=200)
    print(f'folga empírica entre {h_lo} e {h_hi} conexões; figura em {a.saida}.pdf/.png')


if __name__ == '__main__':
    main()

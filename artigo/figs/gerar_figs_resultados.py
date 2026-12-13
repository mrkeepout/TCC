#!/usr/bin/env python3
"""Figuras da Seção de Resultados a partir de janelas.csv e rodadas.csv
(gerados por metricas_resultados.py). Uso: python3 gerar_figs_resultados.py DIR_CSV DIR_SAIDA"""
import sys
import numpy as np, pandas as pd, matplotlib, matplotlib.ticker, matplotlib.text
matplotlib.use('Agg'); import matplotlib.pyplot as plt
src, out = sys.argv[1], sys.argv[2]
# Também grava .pgf (texto), que o Overleaf aceita via \input sem upload de binário.
matplotlib.rcParams.update({'pgf.texsystem': 'pdflatex', 'pgf.rcfonts': False})
def salvar(fig, nome):
    fig.savefig(f'{out}/{nome}.pdf')
    for t in fig.findobj(matplotlib.text.Text):
        t.set_text(t.get_text().replace('%', r'\%'))
    fig.savefig(f'{out}/{nome}.pgf', backend='pgf')
W = pd.read_csv(f'{src}/janelas.csv'); R = pd.read_csv(f'{src}/rodadas.csv')
plt.rcParams.update({'font.size': 7.5, 'font.family': 'serif', 'axes.spines.top': False,
                     'axes.spines.right': False, 'axes.linewidth': .6, 'lines.linewidth': 1.4})
COR = {'A': '#257de0', 'C': '#f47230'}
NOME = {'A': 'folga grande (A)', 'C': 'folga pequena (C)'}
fig, (a, b) = plt.subplots(2, 1, figsize=(3.45, 3.9), sharex=True)
for cen in ('A', 'C'):
    r = R[R.cen == cen]; m = r.groupby('rel').nco.median()
    a.scatter(r.rel, r.nco, s=7, color=COR[cen], alpha=.35, lw=0)
    a.plot(m.index, m.values, color=COR[cen], marker='o', ms=3, label=NOME[cen])
    w = W[W.cen == cen]
    for j, ls in ((10, '-'), (30, '--')):
        t = w[w.j == j].groupby('rel').tpr_ss.median() * 100
        b.plot(t.index, t.values, color=COR[cen], ls=ls, marker='o', ms=2.5,
               label=f'{NOME[cen]}, $j$ = {j} s')
for ax in (a, b):
    ax.axvline(1, color='#666666', lw=.7, ls=':'); ax.set_xscale('log'); ax.grid(color='#e6e6e6', lw=.5)
a.axhline(0, color='#999999', lw=.6)
a.set_ylabel('NCO pareado (%)'); a.legend(frameon=False, loc='lower left')
a.text(1.04, a.get_ylim()[1]*.8, 'gatilho', fontsize=6.5, color='#666666')
b.axhline(1, color='#999999', lw=.6, ls=':')
b.set_ylabel('Detecção por janela (%)\nFPR = 1%, sem sondas'); b.set_ylim(-3, 103)
b.set_xlabel('Conexões do ataque / gatilho de expansão')
b.set_xticks([.15, .3, .5, 1, 2, 3, 5]); b.set_xticklabels(['0,15', '0,3', '0,5', '1', '2', '3', '5'])
for ax in (a, b): ax.xaxis.set_minor_formatter(matplotlib.ticker.NullFormatter()); ax.tick_params(which='minor', length=0)
b.legend(frameon=False, fontsize=6, loc='lower right')
a.set_title('(a)', loc='left', fontsize=7.5); b.set_title('(b)', loc='left', fontsize=7.5)
fig.tight_layout(h_pad=.6); salvar(fig, 'fronteira')
# decomposição do sobrecusto no cenário C
fig, ax = plt.subplots(figsize=(3.45, 1.9))
r = R[R.cen == 'C']; m = r.groupby('conns')[['d_vm', 'd_bw', 'd_lb']].median()
m['tot'] = m.sum(axis=1)
for k, cor, lab, ls in (('d_vm', '#257de0', 'VM (réplicas)', '-'), ('d_bw', '#f47230', 'banda de saída', '-'),
                        ('d_lb', '#00b894', 'balanceador (NLCU)', '-'), ('tot', '#191919', 'total', '--')):
    ax.plot(m.index, m[k], color=cor, ls=ls, marker='o', ms=2.5, label=lab)
ax.axhline(0, color='#999999', lw=.6); ax.set_xscale('log')
ax.set_xticks(m.index); ax.set_xticklabels([int(v) for v in m.index]); ax.minorticks_off()
ax.set_xlabel('Conexões do ataque (gatilho = 14)'); ax.set_ylabel('$\\Delta$ custo (US\\$ $\\times 10^{-3}$)')
ax.grid(color='#e6e6e6', lw=.5); ax.legend(frameon=False, fontsize=6, ncol=1, loc='lower left')
fig.tight_layout(); salvar(fig, 'decomposicao_c')

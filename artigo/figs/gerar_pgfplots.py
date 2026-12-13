#!/usr/bin/env python3
"""Gera as figuras da Seção de Resultados em pgfplots (texto, editável no Overleaf).
Uso: python3 gerar_pgfplots.py DIR_CSV DIR_SAIDA. Requer \\usepackage{pgfplots}
e \\usepgfplotslibrary{groupplots} no preâmbulo."""
import sys
import pandas as pd
src, out = sys.argv[1], sys.argv[2]
W = pd.read_csv(f'{src}/janelas.csv'); R = pd.read_csv(f'{src}/rodadas.csv')
COR = {'A': 'corA', 'C': 'corC'}
NOME = {'A': 'folga grande (A)', 'C': 'folga pequena (C)'}
def coords(s): return ' '.join(f'({x:.4g},{y:.4g})' for x, y in s.items())
def pts(df, x, y): return ' '.join(f'({a:.4g},{b:.4g})' for a, b in zip(df[x], df[y]))
L = [r'% Gerado por gerar_pgfplots.py; não editar à mão os dados.',
     r'\definecolor{corA}{HTML}{257DE0}\definecolor{corC}{HTML}{F47230}',
     r'\begin{tikzpicture}',
     r'\begin{groupplot}[group style={group size=1 by 2, vertical sep=10pt, x descriptions at=edge bottom},',
     r'  width=\columnwidth, height=4.4cm, xmode=log, xmin=0.12, xmax=8,',
     r'  xtick={0.15,0.3,0.5,1,2,3,5}, xticklabels={0{,}15,0{,}3,0{,}5,1,2,3,5}, minor xtick={},',
     r'  tick label style={font=\scriptsize}, label style={font=\footnotesize}, legend style={font=\tiny, draw=none, fill=none},',
     r'  grid=major, grid style={gray!20}, axis lines=left]',
     r'\nextgroupplot[ylabel={NCO pareado (\%)}, legend pos=south west]']
for cen in ('A', 'C'):
    r = R[R.cen == cen]; m = r.groupby('rel').nco.median()
    L.append(rf'\addplot[{COR[cen]}, thick, mark=*, mark size=1.2pt] coordinates {{{coords(m)}}}; \addlegendentry{{{NOME[cen]}}}')
for cen in ('A', 'C'):
    r = R[R.cen == cen]
    L.append(rf'\addplot[only marks, mark=*, mark size=0.8pt, {COR[cen]}, opacity=0.35, forget plot] coordinates {{{pts(r, "rel", "nco")}}};')
L += [r'\draw[gray, dotted] (axis cs:1,\pgfkeysvalueof{/pgfplots/ymin}) -- (axis cs:1,\pgfkeysvalueof{/pgfplots/ymax});',
      r'\draw[gray!60] (axis cs:0.12,0) -- (axis cs:8,0);',
      r'\node[font=\tiny, gray, anchor=north west] at (axis cs:1.03,28) {gatilho};',
      r'\node[font=\footnotesize, anchor=north west] at (rel axis cs:0,1.12) {(a)};',
      r'\nextgroupplot[ylabel={Detecção por janela (\%)}, ymin=-3, ymax=103, xlabel={Conexões do ataque / gatilho de expansão}, legend pos=south east]']
for cen in ('A', 'C'):
    w = W[W.cen == cen]
    for j, ls in ((10, 'solid'), (30, 'dashed')):
        t = w[w.j == j].groupby('rel').tpr_ss.median() * 100
        L.append(rf'\addplot[{COR[cen]}, thick, {ls}, mark=*, mark size=1pt] coordinates {{{coords(t)}}}; \addlegendentry{{{NOME[cen]}, $j={j}$\,s}}')
L += [r'\draw[gray, dotted] (axis cs:1,-3) -- (axis cs:1,103);',
      r'\node[font=\footnotesize, anchor=north west] at (rel axis cs:0,1.12) {(b)};',
      r'\end{groupplot}', r'\end{tikzpicture}']
open(f'{out}/fronteira.tex', 'w').write('\n'.join(L) + '\n')
r = R[R.cen == 'C']; m = r.groupby('conns')[['d_vm', 'd_bw', 'd_lb']].median(); m['tot'] = m.sum(axis=1)
L = [r'% Gerado por gerar_pgfplots.py; não editar à mão os dados.',
     r'\definecolor{corA}{HTML}{257DE0}\definecolor{corC}{HTML}{F47230}\definecolor{corL}{HTML}{00B894}',
     r'\begin{tikzpicture}', r'\begin{axis}[width=\columnwidth, height=4.2cm, xmode=log, xmin=1.7, xmax=120,',
     r'  xtick={2,4,8,12,20,40,100}, xticklabels={2,4,8,12,20,40,100}, minor xtick={},',
     r'  xlabel={Conexões do ataque (gatilho = 14)}, ylabel={$\Delta$ custo (US\$ $\times10^{-3}$)},',
     r'  tick label style={font=\scriptsize}, label style={font=\footnotesize}, legend style={font=\tiny, draw=none, fill=none},',
     r'  legend pos=south west, grid=major, grid style={gray!20}, axis lines=left]']
for k, cor, lab, ls in (('d_vm', 'corA', 'VM (réplicas)', 'solid'), ('d_bw', 'corC', 'banda de saída', 'solid'),
                        ('d_lb', 'corL', 'balanceador (NLCU)', 'solid'), ('tot', 'black', 'total', 'dashed')):
    L.append(rf'\addplot[{cor}, thick, {ls}, mark=*, mark size=1pt] coordinates {{{coords(m[k])}}}; \addlegendentry{{{lab}}}')
L += [r'\draw[gray!60] (axis cs:1.7,0) -- (axis cs:120,0);', r'\end{axis}', r'\end{tikzpicture}']
open(f'{out}/decomposicao_c.tex', 'w').write('\n'.join(L) + '\n')

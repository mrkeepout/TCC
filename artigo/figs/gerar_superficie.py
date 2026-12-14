"""Superfície 3D (pgfplots) da detecção do D2 × conexões × janela j, cenários A e C.

Lê janelas.csv (limiar LOO, FPR de 1% por janela) e usa a detecção sem as sondas
do slowhttptest (tpr_ss), a mesma da Fig. fronteira; mediana das 3 seeds.
Saída: superficie.tex (incluída com \\input dentro de uma figure*).
"""
import os
import pandas as pd

AQUI = os.path.dirname(os.path.abspath(__file__))
W = pd.read_csv(os.path.join(AQUI, 'janelas.csv'))
M = W.groupby(['cen', 'conns', 'j']).tpr_ss.median().mul(100).reset_index()
JS = sorted(M.j.unique())


def painel(cen, titulo, letra):
    m = M[M.cen == cen]
    niveis = sorted(m.conns.unique())
    linhas = []
    for i, c in enumerate(niveis):          # uma linha da malha por nível de conexões
        for j in JS:
            z = m[(m.conns == c) & (m.j == j)].tpr_ss.iloc[0]
            linhas.append(f'{i} {j} {z:.1f}')
        linhas.append('')                   # linha vazia separa as linhas da malha
    ticks = ','.join(str(i) for i in range(len(niveis)))
    rot = ','.join(str(c) for c in niveis)
    dados = '\n'.join(linhas)
    return f"""\\nextgroupplot[title={{({letra}) {titulo}}}, xtick={{{ticks}}}, xticklabels={{{rot}}},
  xmin=0, xmax={len(niveis) - 1}]
\\addplot3[surf, faceted color=black!45, line width=0.2pt, opacity=0.95,
  mesh/rows={len(niveis)}] table[row sep=newline] {{
x y z
{dados}}};
"""


saida = f"""% Gerado por gerar_superficie.py; não editar à mão os dados.
\\usepgfplotslibrary{{colormaps}}
\\begin{{tikzpicture}}
\\begin{{groupplot}}[group style={{group size=2 by 1, horizontal sep=1.6cm}},
  width=0.48\\textwidth, height=5.6cm, view={{-35}}{{28}},
  colormap/viridis, point meta min=0, point meta max=100,
  ymin=5, ymax=30, ytick={{{','.join(str(j) for j in JS)}}}, zmin=0, zmax=100,
  ztick={{0,25,50,75,100}},
  xlabel={{Conexões do ataque}}, ylabel={{Janela $j$ (s)}}, zlabel={{Detecção (\\%)}},
  tick label style={{font=\\scriptsize}}, label style={{font=\\footnotesize}},
  title style={{font=\\footnotesize}}, grid=major, grid style={{gray!20}}]
{painel('A', 'Folga grande (A)', 'a')}{painel('C', 'Folga pequena (C)', 'b')}\\end{{groupplot}}
\\end{{tikzpicture}}
"""
with open(os.path.join(AQUI, 'superficie.tex'), 'w') as f:
    f.write(saida)
print('ok')

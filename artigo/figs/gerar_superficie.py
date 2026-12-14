"""Superfície 3D (pgfplots): detecção do D2 × conexões × janela j, colorida pelo NCO.

Altura: detecção do D2 por janela (janelas.csv: limiar LOO, FPR de 1% por janela,
sem as sondas do slowhttptest, tpr_ss), mediana das 3 seeds.
Cor: NCO pareado do nível de conexões (rodadas.csv), mediana das 3 seeds.
Região "boa para o atacante EDoS": baixa na altura (pouca detecção) e vermelha
(fatura maior). Azul = NCO negativo (o ataque virou DoS e a fatura caiu).
Saída: superficie.tex (incluída com \\input dentro de uma figure*).
"""
import os
import pandas as pd

AQUI = os.path.dirname(os.path.abspath(__file__))
W = pd.read_csv(os.path.join(AQUI, 'janelas.csv'))
R = pd.read_csv(os.path.join(AQUI, 'rodadas.csv'))
DET = W.groupby(['cen', 'conns', 'j']).tpr_ss.median().mul(100)
NCO = R.groupby(['cen', 'conns']).nco.median()
JS = sorted(W.j.unique())
NMIN, NMAX = -50, 25          # faixa da cor; 0 fica cinza


def painel(cen, titulo, letra, barra):
    niveis = sorted(W[W.cen == cen].conns.unique())
    linhas = []
    for i, c in enumerate(niveis):          # uma linha da malha por nível de conexões
        for j in JS:
            linhas.append(f'{i} {j} {DET[(cen, c, j)]:.1f} {NCO[(cen, c)]:.1f}')
        linhas.append('')
    dados = '\n'.join(linhas)
    ticks = ','.join(str(i) for i in range(len(niveis)))
    rot = ','.join(str(c) for c in niveis)
    cb = (', colorbar right, colorbar style={ylabel={NCO (\\%)}, width=2.5mm, '
          'ytick={-50,-25,0,25}, yticklabel style={font=\\scriptsize}, '
          'ylabel style={font=\\footnotesize}}') if barra else ''
    return f"""\\nextgroupplot[title={{({letra}) {titulo}}}, xtick={{{ticks}}}, xticklabels={{{rot}}},
  xmin=0, xmax={len(niveis) - 1}{cb}]
\\addplot3[surf, shader=faceted interp, faceted color=black!50, line width=0.2pt,
  point meta=\\thisrow{{nco}}, mesh/rows={len(niveis)}] table[row sep=newline] {{
x y z nco
{dados}}};
\\addplot3[only marks, mark=*, mark size=1pt, black] table[row sep=newline] {{
x y z nco
{dados}}};
"""


saida = f"""% Gerado por gerar_superficie.py; não editar à mão os dados.
\\begin{{tikzpicture}}
\\begin{{groupplot}}[group style={{group size=2 by 1, horizontal sep=1.4cm}},
  width=0.45\\textwidth, height=5.8cm, view={{-35}}{{25}},
  colormap={{nco}}{{rgb255(-50)=(33,102,172) rgb255(-20)=(146,197,222)
    rgb255(0)=(235,235,235) rgb255(10)=(244,165,130) rgb255(25)=(178,24,43)}},
  point meta min={NMIN}, point meta max={NMAX},
  ymin={JS[0]}, ymax={JS[-1]}, ytick={{{','.join(str(j) for j in JS)}}},
  zmin=0, zmax=100, ztick={{0,25,50,75,100}},
  xlabel={{Conexões do ataque}}, ylabel={{Janela $j$ (s)}}, zlabel={{Detecção (\\%)}},
  tick label style={{font=\\scriptsize}}, label style={{font=\\footnotesize}},
  title style={{font=\\footnotesize}}, grid=major, grid style={{gray!25}}]
{painel('A', 'Folga grande (A)', 'a', False)}{painel('C', 'Folga pequena (C)', 'b', True)}\\end{{groupplot}}
\\end{{tikzpicture}}
"""
with open(os.path.join(AQUI, 'superficie.tex'), 'w') as f:
    f.write(saida)
print('ok')

#!/usr/bin/env python3
"""Versao interativa (HTML que gira com o mouse) da superficie Dt x j.

Le a saida do superficie_dt_j.py (superficie_dt_j.csv) e grava um HTML
autocontido (plotly embutido, abre offline) com um seletor da metrica:
acuracia balanceada, acuracia, deteccao do ataque (TPR) e alarme falso (FPR).

Uso:
  python3 superficie_html.py out/furtividade/superficie_dt_j.csv \
      --saida out/furtividade/superficie_dt_j.html
"""
import argparse

import pandas as pd
import plotly.graph_objects as go

METRICAS = [
    ('balanced', 'Acurácia balanceada', 'Viridis', (0.5, 1.0)),
    ('accuracy', 'Acurácia (como no Jefferson)', 'Viridis', (0.5, 1.0)),
    ('tpr', 'Detecção do ataque (TPR)', 'Viridis', (0.0, 1.0)),
    ('fpr', 'Alarme falso (FPR)', 'Reds', (0.0, 1.0)),
]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('csv')
    ap.add_argument('--titulo', default='Detector Mahalanobis × Δt × janela j '
                    '(dados reais LST 2.0)')
    ap.add_argument('--nota', default='')
    ap.add_argument('--saida', default='out/furtividade/superficie_dt_j.html')
    a = ap.parse_args(argv)
    g = pd.read_csv(a.csv)
    fig = go.Figure()
    for i, (col, nome, cmap, (lo, hi)) in enumerate(METRICAS):
        piv = g.pivot(index='j', columns='delta_t', values=col)
        hov = ('Δt = %{x} s<br>j = %{y} s<br>' + nome + ' = %{z:.3f}<extra></extra>')
        fig.add_trace(go.Surface(
            x=piv.columns.values, y=piv.index.values, z=piv.values,
            colorscale=cmap, cmin=lo, cmax=hi, opacity=0.9,
            colorbar=dict(title=nome, len=0.7), hovertemplate=hov,
            contours=dict(z=dict(show=False)), visible=(i == 0), name=nome))
        fig.add_trace(go.Scatter3d(
            x=g.delta_t, y=g.j, z=g[col], mode='markers',
            marker=dict(size=4, color='crimson'),
            hovertemplate=hov, visible=(i == 0), name='pontos medidos',
            showlegend=False))
    botoes = []
    for i, (col, nome, _, (lo, hi)) in enumerate(METRICAS):
        vis = [False] * (2 * len(METRICAS))
        vis[2 * i] = vis[2 * i + 1] = True
        botoes.append(dict(label=nome, method='update',
                           args=[{'visible': vis},
                                 {'scene.zaxis.title.text': nome,
                                  'scene.zaxis.range': [min(lo, 0.4), 1.02]}]))
    fig.update_layout(
        title=dict(text=a.titulo + (f'<br><sup>{a.nota}</sup>' if a.nota else ''), x=0.01, y=0.96),
        updatemenus=[dict(buttons=botoes, direction='down', x=0.0, y=0.98,
                          xanchor='left', showactive=True)],
        scene=dict(xaxis_title='Intervalo do ataque Δt (s)',
                   yaxis_title='Janela do detector j (s)',
                   zaxis=dict(title='Acurácia balanceada', range=[0.4, 1.02]),
                   camera=dict(eye=dict(x=-1.6, y=1.6, z=0.9))),
        margin=dict(l=0, r=0, t=100, b=0), height=760)
    fig.write_html(a.saida, include_plotlyjs=True, full_html=True)
    print(a.saida)


if __name__ == '__main__':
    main()

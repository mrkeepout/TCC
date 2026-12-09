#!/usr/bin/env python3
"""Figura detecção × furtividade (o gráfico do quadro, para o artigo).

Painel (a): probabilidade de detecção por trecho de 60 s do pulso (ou por pulso), com FPR fixo, em função da
            furtividade do ataque; uma curva por janela j do detector, com
            IC de 95 % (Wilson) e a FPR medida nas benignas como referência.
Painel (b): sobrecusto pareado (NCO) no mesmo eixo x: o quanto o ataque
            ainda custa à vítima naquele nível de furtividade.
Painel (c): (opcional, --latencia) mediana da latência do 1º alarme vs a do
            1º scale-out: alarme acima da linha = a réplica já foi paga.

Entrada: o CSV do montar_dados.py (uma linha por pulso × detector × j).
Com --demo, gera dados SIMULADOS só para ver o layout; a figura sai carimbada
"DADOS SIMULADOS" e não pode ir para o artigo.

Uso:
  python3 plot_deteccao_furtividade.py --dados out/furtividade/deteccao_furtividade.csv \
      --detector maha --rotulo-x "Intervalo entre envios Δt (s)" --latencia
  python3 plot_deteccao_furtividade.py --demo
"""
import argparse
import os

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt   # noqa: E402

# Paleta de referência (categórica, ordem fixa) + tintas de texto.
SERIES = ['#257de0', '#f47230', '#00b894', '#6a4ce2']
MARKERS = ['o', 's', '^', 'D']
DASHES = ['-', '--', '-.', ':']          # identidade também sem cor (impressão P&B)
INK, INK2, GRID, NEUTRO = '#191919', '#666666', '#e6e6e6', '#8c8c8c'


def wilson(k, n, z=1.96):
    if n == 0:
        return np.nan, np.nan, np.nan
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return p, max(0.0, c - h), min(1.0, c + h)


def demo(seed=7):
    """Dados SIMULADOS no formato do montar_dados.py (só para o layout)."""
    rng = np.random.default_rng(seed)
    linhas = []
    for x in (1, 3, 5, 8, 12, 20):
        for j in (5, 10, 20, 30):
            for s in range(5):
                for p in range(2):
                    base = 1 / (1 + np.exp((x - 6 - j / 6) / 2.0))
                    lat = 20 + 3 * x + j + rng.normal(0, 8)
                    linhas.append(dict(furtividade=x, j=j, seed=s, pulso=p, detector='maha',
                                       detectado=int(rng.random() < base), atacantes=2,
                                       latencia_s=lat, scaleout_s=240 + rng.normal(0, 20),
                                       nco=max(0, 0.9 * np.exp(-x / 10) + rng.normal(0, .05))))
    for j in (5, 10, 20, 30):
        for k in range(40):
            linhas.append(dict(furtividade=None, j=j, seed=k % 5, pulso=-1, detector='maha',
                               detectado=int(rng.random() < 0.02), atacantes=0,
                               latencia_s=np.nan, scaleout_s=np.nan, nco=0.0))
    return pd.DataFrame(linhas)


def estilo(ax):
    ax.grid(True, color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    for s in ('top', 'right'):
        ax.spines[s].set_visible(False)
    for s in ('left', 'bottom'):
        ax.spines[s].set_color(INK2)
    ax.tick_params(colors=INK2, labelsize=7)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--dados', help='CSV do montar_dados.py')
    ap.add_argument('--demo', action='store_true', help='usa dados simulados (layout)')
    ap.add_argument('--detector', default='maha', choices=('maha', '1d'))
    ap.add_argument('--janelas', type=float, nargs='+', default=None,
                    help='quais j desenhar (máx. 4)')
    ap.add_argument('--rotulo-x', default='Intervalo entre envios do ataque Δt (s)')
    ap.add_argument('--seta-furtivo', choices=('direita', 'esquerda'), default='direita',
                    help='para que lado o ataque fica mais furtivo')
    ap.add_argument('--log-x', action='store_true')
    ap.add_argument('--latencia', action='store_true', help='inclui o painel (c)')
    ap.add_argument('--saida', default='out/furtividade/fig_deteccao_furtividade')
    a = ap.parse_args(argv)

    if a.demo:
        df, carimbo = demo(), True
    elif a.dados:
        df, carimbo = pd.read_csv(a.dados), False
    else:
        ap.error('use --dados <csv> ou --demo')
    df = df[df['detector'] == a.detector]
    atk = df[df['atacantes'] > 0]
    ben = df[df['atacantes'] == 0]
    js = sorted(a.janelas or atk['j'].unique())[:4]

    n_pan = 3 if a.latencia else 2
    fig, axes = plt.subplots(1, n_pan, figsize=(7.16, 2.6), sharex=True,
                             gridspec_kw={'wspace': 0.42})
    ax_d, ax_c = axes[0], axes[1]

    # (a) detecção
    for i, j in enumerate(js):
        g = atk[atk['j'] == j].groupby('furtividade')['detectado'].agg(['sum', 'count'])
        if g.empty:
            continue
        st = np.array([wilson(k, n) for k, n in zip(g['sum'], g['count'])])
        x = g.index.values.astype(float)
        ax_d.fill_between(x, st[:, 1], st[:, 2], color=SERIES[i], alpha=0.07, lw=0)
        ax_d.plot(x, st[:, 0], DASHES[i], color=SERIES[i], marker=MARKERS[i], ms=4,
                  lw=1.5, label=f'j = {j:g} s')
    if len(ben):
        fpr = ben[ben['j'].isin(js)]['detectado'].mean()
        ax_d.axhline(fpr, color=NEUTRO, lw=1, ls=(0, (2, 2)))
        ax_d.annotate(f'FPR medida (benignas) = {fpr:.0%}', xy=(0.98, fpr),
                      xycoords=('axes fraction', 'data'), ha='right', va='bottom',
                      fontsize=6.5, color=INK2)
    ax_d.set_ylim(-0.03, 1.03)
    ax_d.set_ylabel('P(detecção)', fontsize=8, color=INK)
    ax_d.set_title('(a) Detecção com FPR fixa', fontsize=8.5, color=INK, loc='left')
    h, l = ax_d.get_legend_handles_labels()
    fig.legend(h, l, loc='upper center', bbox_to_anchor=(0.5, 1.13), ncol=len(js),
               fontsize=7, frameon=False, handlelength=2.6, title='Janela do detector',
               title_fontsize=7)

    # (b) dano econômico
    g = atk.drop_duplicates(['furtividade', 'seed', 'pulso'] if 'rodada' not in atk
                            else ['rodada']).groupby('furtividade')['nco']
    m, s, n = g.mean() * 100, g.std() * 100, g.count()
    ic = 1.96 * s / np.sqrt(n.clip(lower=1))
    x = m.index.values.astype(float)
    ax_c.fill_between(x, m - ic, m + ic, color=INK2, alpha=0.15, lw=0)
    ax_c.plot(x, m, '-', color=INK, marker='o', ms=4, lw=1.5)
    ax_c.axhline(0, color=NEUTRO, lw=0.8)
    ax_c.set_ylabel('Sobrecusto pareado NCO (%)', fontsize=8, color=INK)
    ax_c.set_title('(b) Dano econômico', fontsize=8.5, color=INK, loc='left')

    # (c) latência vs scale-out
    if a.latencia:
        ax_l = axes[2]
        for i, j in enumerate(js):
            cols = [c for c in ('rodada', 'pulso') if c in atk]
            uni = atk[atk['j'] == j].drop_duplicates(cols) if cols else atk[atk['j'] == j]
            g = uni.dropna(subset=['latencia_s']).groupby('furtividade')['latencia_s'].median()
            ax_l.plot(g.index.values.astype(float), g.values, DASHES[i], color=SERIES[i],
                      marker=MARKERS[i], ms=4, lw=1.5)
        su = atk.groupby('furtividade')['scaleout_s'].median()
        ax_l.plot(su.index.values.astype(float), su.values, color=INK, lw=1.2, ls=(0, (4, 2)))
        if len(su.dropna()):
            ax_l.annotate('1º scale-out', xy=(su.index[-1], su.values[-1]), xytext=(0, 4),
                          textcoords='offset points', ha='right', fontsize=6.5, color=INK)
        ax_l.set_ylabel('Mediana até o 1º alarme (s)', fontsize=8, color=INK)
        ax_l.set_title('(c) Alarme × faturamento', fontsize=8.5, color=INK, loc='left')

    for ax in axes:
        estilo(ax)
        if a.log_x:
            ax.set_xscale('log')
        ax.set_xlabel(a.rotulo_x, fontsize=7.5, color=INK)
        xs = sorted(atk['furtividade'].dropna().unique())
        if 0 < len(xs) <= 8:
            ax.set_xticks(xs)
            ax.set_xticklabels([f'{v:g}' for v in xs])
    seta = 'mais furtivo →' if a.seta_furtivo == 'direita' else '← mais furtivo'
    fig.text(0.5, -0.04, seta, ha='center', va='top', fontsize=7, color=INK2)
    if carimbo:
        fig.text(0.5, 0.5, 'DADOS SIMULADOS', ha='center', va='center', rotation=18,
                 fontsize=34, color='#d62728', alpha=0.18, weight='bold')
        fig.text(0.5, -0.10, 'esqueleto de layout com dados simulados: não usar no artigo',
                 ha='center', va='top', fontsize=7, color='#d62728')  # rodapé

    os.makedirs(os.path.dirname(os.path.abspath(a.saida)), exist_ok=True)
    for ext in ('pdf', 'png'):
        fig.savefig(f'{a.saida}.{ext}', dpi=300, bbox_inches='tight')
    print(f'salvo: {a.saida}.pdf / .png')


if __name__ == '__main__':
    main()

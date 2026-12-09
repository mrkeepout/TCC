#!/usr/bin/env python3
"""Figuras da campanha extensiva (mesmas do relatorio do Jefferson) com dados reais.

Le a saida do montar_matriz.py e gera, no mesmo formato das figuras dele:
  1. curva_sensibilidade_janela_j: evasao (%) x janela j, uma curva por perfil
     de ataque (atacantes x conexoes, com N_clientes fixo), media das seeds e
     IC 95%; faixas de micro-janela (j <= 10 s) e macro-janela (j >= 15 s).
  2. superficie_3d_dano_vs_deteccao: total de conexoes x N_clientes x NCO,
     cor = deteccao em j = 10 s.
  3. pareto_e_heatmap_arquitetura: deteccao (j = 10 s) por atacantes x
     conexoes para cada N_clientes, e o Pareto NCO x evasao.

Uso:
  python3 plot_vale_evasao.py out/furtividade/matriz_campanha.csv \
      --detector maha --clientes 5 --saida out/furtividade/
"""
import argparse
import os

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

CORES = ['#2CA02C', '#1F77B4', '#FF7F0E', '#D62728', '#9467BD', '#8C564B',
         '#E377C2', '#17BECF']
MARC = ['o', 's', '^', 'd', 'x', 'v', 'P', '*']


def ic95(v):
    v = np.asarray(v, float)
    v = v[np.isfinite(v)]
    if len(v) < 2:
        return (v.mean() if len(v) else np.nan), 0.0
    return v.mean(), 1.96 * v.std(ddof=1) / np.sqrt(len(v))


def carimbo(fig, txt):
    if txt:
        fig.text(0.99, 0.01, txt, ha='right', va='bottom', fontsize=7,
                 color='#666')


def fig_curva(df, cli, saida, carim):
    d = df[df.clientes == cli]
    perfis = (d[['atacantes', 'conns']].drop_duplicates()
              .sort_values(['atacantes', 'conns']).values.tolist())
    js = sorted(d.j.unique())
    fig, ax = plt.subplots(figsize=(10, 5.5), dpi=150)
    ax.axvspan(min(js), 10, color='green', alpha=0.08)
    ax.axvspan(15, max(js), color='red', alpha=0.08)
    for i, (na, nc) in enumerate(perfis):
        g = d[(d.atacantes == na) & (d.conns == nc)]
        m, e = zip(*[ic95(g[g.j == j].evasao_pct) for j in js])
        ns = g.seed.nunique()
        ax.errorbar(js, m, yerr=e, fmt=MARC[i % 8] + '-', color=CORES[i % 8],
                    lw=2, ms=7, capsize=3,
                    label=f'{na} atk × {nc} conns ({na * nc} total, n={ns})')
    ax.set_xlabel('Tamanho da janela de auditoria $j$ (s)', weight='bold')
    ax.set_ylabel('Taxa de evasão do detector (%)', weight='bold')
    ax.set_title(f'Sensibilidade da evasão ao tamanho da janela $j$ '
                 f'({cli} clientes legítimos)', weight='bold')
    ax.set_xticks(js)
    ax.set_ylim(-5, 105)
    ax.grid(True, ls='--', alpha=0.5)
    ax.legend(loc='upper right', framealpha=0.9, fontsize=8)
    ax.text(min(js) + 0.5, 92, 'Micro-janelas ($j \\leq 10$ s)',
            color='#145A32', weight='bold', fontsize=9)
    ax.text(15.5, 92, 'Macro-janelas ($j \\geq 15$ s)', color='#900C3F',
            weight='bold', fontsize=9)
    carimbo(fig, carim)
    fig.tight_layout()
    p = os.path.join(saida, f'curva_sensibilidade_janela_j_c{cli}')
    fig.savefig(p + '.png')
    fig.savefig(p + '.pdf')
    plt.close(fig)
    return p + '.png'


def agreg(df, jref):
    g = df[df.j == jref].groupby(['clientes', 'atacantes', 'conns', 'total_conns'])
    return g.agg(det=('det_pct', 'mean'), evasao=('evasao_pct', 'mean'),
                 nco=('nco', 'mean'), n=('seed', 'nunique')).reset_index()


def fig_3d(df, jref, saida, carim):
    a = agreg(df, jref)
    fig = plt.figure(figsize=(10, 5.5), dpi=150)
    ax = fig.add_subplot(111, projection='3d')
    p = ax.scatter(a.total_conns, a.clientes, 100 * a.nco, c=a.det,
                   cmap='RdYlGn_r', vmin=0, vmax=100, s=85, edgecolors='black')
    cb = fig.colorbar(p, ax=ax, pad=0.1, shrink=0.7)
    cb.set_label(f'Detecção (j={jref:g} s) %', weight='bold', fontsize=8.5)
    ax.set_xlabel('Conexões de ataque (total)')
    ax.set_ylabel('Clientes legítimos')
    ax.set_zlabel('Sobrecusto NCO (%)')
    ax.set_title('Dano econômico × detecção × conexões', weight='bold')
    carimbo(fig, carim)
    p = os.path.join(saida, 'superficie_3d_dano_vs_deteccao')
    fig.savefig(p + '.png')
    fig.savefig(p + '.pdf')
    plt.close(fig)
    return p + '.png'


def fig_pareto_heat(df, jref, saida, carim):
    a = agreg(df, jref)
    clis = sorted(a.clientes.unique())
    fig, axs = plt.subplots(1, len(clis) + 1, figsize=(4 * (len(clis) + 1), 4.2),
                            dpi=150)
    axs = np.atleast_1d(axs)
    for ax, c in zip(axs, clis):
        t = a[a.clientes == c].pivot(index='atacantes', columns='conns',
                                     values='det')
        im = ax.imshow(t.values, cmap='RdYlGn_r', vmin=0, vmax=100,
                       origin='lower', aspect='auto')
        ax.set_xticks(range(len(t.columns)), [str(x) for x in t.columns])
        ax.set_yticks(range(len(t.index)), [str(x) for x in t.index])
        for (i, k), v in np.ndenumerate(t.values):
            if np.isfinite(v):
                ax.text(k, i, f'{v:.0f}', ha='center', va='center', fontsize=8)
        ax.set_xlabel('Conexões por atacante')
        ax.set_ylabel('Atacantes')
        ax.set_title(f'{c} clientes: detecção j={jref:g} s (%)', fontsize=9,
                     weight='bold')
    fig.colorbar(im, ax=axs[:-1].tolist(), shrink=0.8)
    ax = axs[-1]
    for i, c in enumerate(clis):
        s = a[a.clientes == c]
        ax.scatter(s.evasao, 100 * s.nco, color=CORES[i % 8], s=50,
                   edgecolors='black', label=f'{c} clientes')
        # fronteira de Pareto do atacante: max evasao e max NCO
        s = s.sort_values('evasao', ascending=False)
        best, fr = -np.inf, []
        for _, r in s.iterrows():
            if r.nco > best:
                fr.append(r)
                best = r.nco
        if fr:
            f = pd.DataFrame(fr).sort_values('evasao')
            ax.plot(f.evasao, 100 * f.nco, '--', color=CORES[i % 8], lw=1)
    ax.set_xlabel(f'Evasão (j={jref:g} s) %')
    ax.set_ylabel('Sobrecusto NCO (%)')
    ax.set_title('Pareto do atacante', fontsize=9, weight='bold')
    ax.grid(True, ls='--', alpha=0.5)
    ax.legend(fontsize=8)
    carimbo(fig, carim)
    p = os.path.join(saida, 'pareto_e_heatmap_arquitetura')
    fig.savefig(p + '.png', bbox_inches='tight')
    fig.savefig(p + '.pdf', bbox_inches='tight')
    plt.close(fig)
    return p + '.png'


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('csv')
    ap.add_argument('--detector', default='maha', choices=('maha', '1d'))
    ap.add_argument('--clientes', type=int, nargs='*',
                    help='N_clientes das curvas (padrão: todos)')
    ap.add_argument('--jref', type=float, default=10.0,
                    help='janela usada no 3D e no heatmap (dele: 10 s)')
    ap.add_argument('--carimbo', default='',
                    help='texto no canto (ex.: "DADOS PARCIAIS")')
    ap.add_argument('--saida', default='out/furtividade/')
    a = ap.parse_args(argv)
    df = pd.read_csv(a.csv)
    df = df[df.detector == a.detector]
    os.makedirs(a.saida, exist_ok=True)
    for c in (a.clientes or sorted(df.clientes.unique())):
        print(fig_curva(df, c, a.saida, a.carimbo))
    if df.total_conns.nunique() > 1 or df.clientes.nunique() > 1:
        print(fig_3d(df, a.jref, a.saida, a.carimbo))
        print(fig_pareto_heat(df, a.jref, a.saida, a.carimbo))


if __name__ == '__main__':
    main()

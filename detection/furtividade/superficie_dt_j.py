#!/usr/bin/env python3
"""Superficie 3D acuracia x Dt x j (a mesma figura do evaluate_real_grid.py do
Jefferson, branch exp-stealth-surface) com as rodadas reais da varredura de Dt.

Mesmas definicoes dele: janelas de j s com passo fixo, rotulo da janela =
1 se ela cai dentro de um pulso de ataque, acuracia = acertos / janelas da
rodada de ataque, limiar no percentil 95 do benigno. Diferencas: o detector e o
limiar vem de rodadas BENIGNAS separadas (leave-one-run-out, nao o p95 do
proprio treino), as features sao as do montar_dados.py e cada ponto e a media
das seeds. Alem da acuracia, grava TPR e FPR de cada ponto, porque a acuracia
sozinha mistura deteccao e alarme falso.

Uso:
  python3 superficie_dt_j.py --benignas R/varredura-benigna-s* \
      --ataques R/varredura-dt* --saida out/furtividade/
"""
import argparse
import os

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

import montar_dados as md  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--benignas', nargs='+', required=True)
    ap.add_argument('--ataques', nargs='+', required=True)
    ap.add_argument('--janelas', type=float, nargs='+',
                    default=[5, 10, 15, 20, 30, 45, 60])
    ap.add_argument('--fpr', type=float, default=0.05)
    ap.add_argument('--modo', choices=('causal', 'retrospectivo'),
                    default='retrospectivo')
    ap.add_argument('--detector', default='maha', choices=('maha', '1d'))
    ap.add_argument('--carimbo', default='')
    ap.add_argument('--metrica', choices=('accuracy', 'balanced'), default='balanced',
                    help='balanced = (TPR + 1 - FPR) / 2 por rodada (padrao); '
                         'accuracy = a do Jefferson (engana com janelas desbalanceadas)')
    ap.add_argument('--saida', default='out/furtividade/')
    a = ap.parse_args(argv)
    os.makedirs(a.saida, exist_ok=True)
    ben = {d: md.conexoes(d) for d in a.benignas}
    rows = []
    for j in a.janelas:
        feats = {d: md.janelas(ben[d], *md.faixa(d), j, a.modo)[1] for d in a.benignas}
        loo = []
        for k in a.benignas:
            det = md.Det([feats[d] for d in a.benignas if d != k])
            loo.append(det.score(feats[k])[a.detector])
        thr = float(np.percentile(np.concatenate(loo), 100 * (1 - a.fpr)))
        det = md.Det(list(feats.values()))
        for d in a.ataques:
            cfg = md.manifest(d).get('config', {})
            con = md.conexoes(d)
            t0, t1 = md.faixa(d)
            st, X = md.janelas(con, t0, t1, j, a.modo)
            y = np.zeros(len(st), dtype=bool)
            for on, off in md.pulsos(d):
                y |= (st + j > on) & (st < off)
            p = det.score(X)[a.detector] > thr
            tp, fn = int((p & y).sum()), int((~p & y).sum())
            fp, tn = int((p & ~y).sum()), int((~p & ~y).sum())
            rows.append(dict(rodada=os.path.basename(d.rstrip('/')),
                             seed=md.manifest(d).get('seed'),
                             delta_t=cfg.get('SLOW_INTERVAL'), j=j,
                             accuracy=(tp + tn) / max(1, len(y)),
                             tpr=tp / max(1, tp + fn),
                             fpr=fp / max(1, fp + tn) if fp + tn else np.nan,
                             balanced=(tp / max(1, tp + fn)
                                       + (tn / (fp + tn) if fp + tn else np.nan)) / 2,
                             n_atk=tp + fn, n_ben=fp + tn, thr=thr))
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(a.saida, 'superficie_dt_j_por_rodada.csv'), index=False)
    g = df.groupby(['delta_t', 'j']).agg(accuracy=('accuracy', 'mean'),
                                         balanced=('balanced', 'mean'),
                                         tpr=('tpr', 'mean'), fpr=('fpr', 'mean'),
                                         n=('seed', 'nunique')).reset_index()
    g.to_csv(os.path.join(a.saida, 'superficie_dt_j.csv'), index=False)
    met = a.metrica
    nome = {'accuracy': 'Acurácia', 'balanced': 'Acurácia balanceada'}[met]
    piv = g.pivot(index='j', columns='delta_t', values=met)
    dts, js = piv.columns.values, piv.index.values
    fig = plt.figure(figsize=(10, 7), dpi=150)
    ax = fig.add_subplot(111, projection='3d')
    Xg, Yg = np.meshgrid(dts, js)
    surf = ax.plot_surface(Xg, Yg, piv.values, cmap='viridis_r', edgecolor='k',
                           lw=0.6, alpha=0.88,
                           vmin=0.5 if met == 'balanced' else 0.8, vmax=1.0)
    ax.scatter(g.delta_t, g.j, g[met], color='crimson', s=45,
               label='Pontos experimentais LST 2.0 (média das seeds)')
    ax.set_xlabel(r'Intervalo do ataque $\Delta t$ (s)', fontsize=11, labelpad=10)
    ax.set_ylabel(r'Janela do detector $j$ (s)', fontsize=11, labelpad=10)
    ax.set_zlabel(nome, fontsize=11, labelpad=10)
    ax.set_title(f'Superfície 3D: {nome.lower()} do Mahalanobis × $\\Delta t$ × $j$',
                 fontsize=12, weight='bold')
    ax.set_zlim(0.4, 1.05)
    ax.view_init(elev=26, azim=130)
    cb = fig.colorbar(surf, ax=ax, shrink=0.55, aspect=12, pad=0.12)
    cb.set_label(nome, fontsize=10)
    ax.legend(loc='upper left')
    if a.carimbo:
        fig.text(0.99, 0.01, a.carimbo, ha='right', fontsize=7, color='#666')
    fig.tight_layout()
    for ext in ('png', 'pdf'):
        fig.savefig(os.path.join(a.saida, f'superficie_3d_dt_j_{a.detector}_{met}.{ext}'))
    plt.close(fig)
    print(nome); print(piv.round(3).to_string())
    print('\nTPR'); print(g.pivot(index='j', columns='delta_t', values='tpr').round(3).to_string())
    print('\nFPR'); print(g.pivot(index='j', columns='delta_t', values='fpr').round(3).to_string())


if __name__ == '__main__':
    main()

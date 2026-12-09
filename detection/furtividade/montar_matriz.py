#!/usr/bin/env python3
"""Reproduz a matriz da campanha extensiva do Jefferson com o NOSSO pipeline.

Mesma matriz (N_clientes x N_atacantes x conexoes/atacante) e as mesmas janelas
de auditoria j do relatorio do Jefferson, mas com os dados reais do testbed:

* detector = o nosso (detection/furtividade/montar_dados.py): features por
  janela, Mahalanobis (Ledoit-Wolf) e 1d, treinados SO no benigno;
* limiar = leave-one-run-out no FPR alvo (nao p95 in-sample);
* custo = edos_cost.csv real do ASG/NLB (NCO do edos_metrics pareado), nao o
  autoscaler simulado do evaluate_extensive_campaign.py dele.

Para cada rodada de ataque e cada j, calcula a taxa de deteccao no NIVEL DE
JANELA (fracao das janelas rotuladas como ataque que passam do limiar), que e a
definicao da figura dele (curva_sensibilidade_janela_j.png: evasao = 100 - det).
O baseline de calibracao de cada rodada e o conjunto de benignas com o mesmo
numero de clientes (como ele calibra um baseline por N_clientes).

Saida: uma linha por (rodada, detector, j). Entrada do plot_vale_evasao.py.

Uso:
  python3 montar_matriz.py \
      --benignas R/matriz-c*-a0-* --ataques R/matriz-c*-a[1-9]* \
      --janelas 3 5 10 15 20 30 --fpr 0.05 --modo retrospectivo \
      --saida out/furtividade/matriz_campanha.csv
"""
import argparse
import csv
import json
import os
import sys

import numpy as np
import pandas as pd

import montar_dados as md


def n_clientes(cfg):
    """Numero de clientes legitimos da rodada, do FLEET ou de NUM_CLIENTS."""
    fleet = cfg.get('FLEET')
    if isinstance(fleet, list) and fleet:
        return int(sum(int(x.get('count', 0)) for x in fleet))
    return int(cfg.get('NUM_CLIENTS') or 0)


def det_rate(sc, thr, st, j, pulsos_run, t0, t1):
    """Fracao das janelas de ataque (dentro de algum pulso) acima do limiar."""
    emp = np.zeros(len(st), dtype=bool)
    for on, off in pulsos_run:
        emp |= (st + j > max(on, t0)) & (st < min(off, t1))
    if not emp.any():
        return np.nan, 0
    hit = sc[emp] > thr
    return float(hit.mean()) * 100.0, int(emp.sum())


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--benignas', nargs='+', required=True)
    ap.add_argument('--ataques', nargs='+', required=True)
    ap.add_argument('--fpr', type=float, default=0.05,
                    help='FPR alvo por janela (o Jefferson usa 5%% in-sample; '
                         'aqui o mesmo alvo, mas leave-one-run-out)')
    ap.add_argument('--janelas', type=float, nargs='+',
                    default=[3, 5, 10, 15, 20, 30])
    ap.add_argument('--modo', choices=('causal', 'retrospectivo'),
                    default='retrospectivo',
                    help='retrospectivo = offline, como a analise dele; '
                         'causal = tempo real (conexao entra ao terminar)')
    ap.add_argument('--saida', default='out/furtividade/matriz_campanha.csv')
    a = ap.parse_args(argv)
    if len(a.benignas) < 2:
        sys.exit('preciso de >= 2 rodadas benignas (treino e limiar separados)')

    ben = {d: md.conexoes(d) for d in a.benignas}
    ben_cli = {d: n_clientes(md.manifest(d).get('config', {})) for d in a.benignas}
    linhas = []
    for j in a.janelas:
        feats = {d: md.janelas(ben[d], *md.faixa(d), j, a.modo)[1]
                 for d in a.benignas}
        for d in a.ataques:
            cfg = md.manifest(d).get('config', {})
            nc = n_clientes(cfg)
            # Baseline = benignas com o mesmo N_clientes (como ele). Se nao houver
            # par exato, usa todas (e registra em baseline_match=all).
            pool = [b for b in a.benignas if ben_cli[b] == nc]
            match = f'c{nc}'
            if len(pool) < 2:
                pool, match = list(a.benignas), 'all'
            thr = {}
            for m in ('maha', '1d'):
                loo = []
                for k in pool:
                    det = md.Det([feats[b] for b in pool if b != k])
                    loo.append(det.score(feats[k])[m])
                thr[m] = float(np.percentile(np.concatenate(loo),
                                             100 * (1 - a.fpr)))
            det = md.Det([feats[b] for b in pool])
            con = md.conexoes(d)
            t0, t1 = md.faixa(d)
            st, X = md.janelas(con, t0, t1, j, a.modo)
            sc = det.score(X)
            n_, e_ = md.nco(d)
            pr = md.pulsos(d)
            for m in ('maha', '1d'):
                dr, nj = det_rate(sc[m], thr[m], st, j, pr, t0, t1)
                linhas.append(dict(
                    rodada=os.path.basename(d.rstrip('/')),
                    seed=md.manifest(d).get('seed'),
                    clientes=nc, atacantes=int(cfg.get('NUM_ATTACKERS') or 0),
                    conns=int(cfg.get('SLOW_CONNS') or 0),
                    total_conns=int((cfg.get('NUM_ATTACKERS') or 0)
                                    * (cfg.get('SLOW_CONNS') or 0)),
                    detector=m, j=j, modo=a.modo, fpr_alvo=a.fpr,
                    det_pct=dr, evasao_pct=(100 - dr) if dr == dr else np.nan,
                    n_janelas_atk=nj, limiar=thr[m], baseline=match,
                    nco=n_, eaf_por_mb=e_))
    os.makedirs(os.path.dirname(os.path.abspath(a.saida)), exist_ok=True)
    pd.DataFrame(linhas).to_csv(a.saida, index=False, quoting=csv.QUOTE_MINIMAL)
    print(f"{len(linhas)} linhas em {a.saida}")


if __name__ == '__main__':
    main()

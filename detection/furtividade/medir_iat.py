#!/usr/bin/env python3
"""Mede o ritmo do tráfego legítimo e a vida das conexões lentas.

Serve para centrar a varredura de Δt (SLOW_INTERVAL) em valores medidos, não
num chute:
  * intervalo entre conexões novas de cada cliente legítimo (IAT), por perfil;
  * duração das conexões legítimas;
  * numa rodada de ataque: duração das conexões do atacante. Se elas morrem
    num valor fixo (ex.: 300 s), esse é o timeout efetivo do servidor, acima do
    qual o Slowloris passa a reabrir conexões e fica visível.

Uso:  python3 medir_iat.py <pasta da rodada> [<outra pasta> ...]
"""
import json
import os
import sys

import numpy as np
import pandas as pd

VIP = '192.168.100.10'


def resumo(v):
    v = np.asarray(v, float)
    v = v[np.isfinite(v)]
    if not len(v):
        return 'sem dados'
    p = np.percentile(v, [10, 25, 50, 75, 90])
    return (f"n={len(v)}  p10={p[0]:.2f}  p25={p[1]:.2f}  mediana={p[2]:.2f}  "
            f"p75={p[3]:.2f}  p90={p[4]:.2f} s")


def main(dirs):
    for d in dirs:
        man = json.load(open(os.path.join(d, 'run_manifest.json')))
        fleet = man.get('fleet_expanded') or []
        # mesma alocação de edos_config.client_ip: l1-l49 em .100.51-.99, l50+ em .101.x
        perfil = {(f"192.168.100.{50 + i}" if i <= 49 else f"192.168.101.{i - 49}"): p
                  for i, p in enumerate(fleet, start=1)}
        c = pd.read_csv(os.path.join(d, 'final_report_conn.csv'))
        c = c[c['Server IP'].astype(str) == VIP]
        c['ini'] = pd.to_numeric(c['Start Epoch (s)'], errors='coerce')
        c['dur'] = pd.to_numeric(c['End Epoch (s)'], errors='coerce') - c['ini']
        print(f"\n== {os.path.basename(d.rstrip('/'))} (seed {man.get('seed')})")
        ben = c[c['Label'].astype(str).str.lower() == 'benign'].copy()
        ben['perfil'] = ben['Client IP'].map(perfil).fillna('?')
        iat_todos = []
        for p, g in ben.groupby('perfil'):
            iat = []
            for _, gc in g.groupby('Client IP'):
                iat += list(np.diff(np.sort(gc['ini'].values)))
            iat_todos += iat
            print(f"  IAT {p:9s}: {resumo(iat)}")
        print(f"  IAT todos    : {resumo(iat_todos)}")
        print(f"  duração legít: {resumo(ben['dur'])}")
        atk = c[c['Label'].astype(str).str.lower() == 'attack']
        if len(atk):
            print(f"  duração atac.: {resumo(atk['dur'])}")
            moda = ((atk['dur'] / 5).round() * 5).mode()
            if len(moda):
                print(f"  (duração mais comum das conexões do atacante ≈ {moda.iloc[0]:.0f} s:"
                      " candidato a timeout efetivo do servidor)")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])

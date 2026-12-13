#!/usr/bin/env python3
"""Recalcula o sobrecusto pareado (NCO) de cada rodada com outros perfis de preço.
Usa a série de 5 s do edos_cost.csv (réplicas faturadas, conexões ativas, conexões
novas/s, bytes de entrada e saída/s) e aplica a mesma fórmula do autoescalador
(interval_cost) com os preços de cada perfil do manifesto. A física da rodada não muda:
só o preço de cada recurso consumido.
Uso: python3 custo_perfis.py DIR_RODADAS_A DIR_RODADAS_C SAIDA.csv"""
import glob, json, os, sys
import numpy as np, pandas as pd
RA, RC, OUT = sys.argv[1:4]
CEN = {'A': (RA, 'varredura-benigna-s{}*', 'varredura-c*', 75),
       'C': (RC, 'folga-w7-n20-benigna-s{}*', 'folga-w7-n20-c[0-9]*', 14)}
PERFIS = ('aws', 'aws_alb', 'gcp', 'azure')

def custo(d, p, comp):
    c = pd.read_csv(f'{d}/edos_cost.csv'); t = c.timestamp.astype(float).values
    t0 = t[0] + 15; t1 = t0 + comp
    dt = np.diff(t, prepend=t[0]); m = (t > t0) & (t <= t1)
    c, dt = c[m], dt[m]
    proc = c.bytes_in_per_s + c.bytes_out_per_s
    dims = []
    for col, k in ((c.active_conns, 'lcu_active_conn_dim'), (c.new_conns_per_s, 'lcu_new_conn_dim')):
        if p.get(k, 0) > 0: dims.append(col / p[k])
    if p.get('lcu_processed_gb_per_h_dim', 0) > 0: dims.append(proc * 3600 / 1e9 / p['lcu_processed_gb_per_h_dim'])
    lcu = np.max(np.vstack(dims), 0) if dims else 0 * dt
    vm = (c.billed * p['p_vm_per_sec'] * dt).sum()
    lb = (p['p_lcu_per_sec'] * lcu * dt).sum() + (p.get('p_processed_per_gb', 0) * proc * dt / 1e9).sum()
    bw = (p['p_bw_per_gb'] * c.bytes_out_per_s * dt / 1e9).sum()
    return dict(vm=vm, lb=lb, bw=bw, total=vm + lb + bw)

def dur(d):
    t = pd.read_csv(f'{d}/edos_cost.csv').timestamp.astype(float).values
    return t[-1] - t[0] - 75

rows = []
for cen, (R, pb, pa, gat) in CEN.items():
    for d in sorted(glob.glob(f'{R}/{pa}')):
        man = json.load(open(f'{d}/run_manifest.json')); cf = man['config']; s = man['seed']
        b = glob.glob(f'{R}/' + pb.format(s))[0]
        comp = min(dur(d), dur(b))
        ref = json.load(open(f'{d}/edos_metrics_pareado.json'))['NCO']
        for pf in PERFIS:
            p = cf['PRICING_PROFILES'][pf]
            ca, cb = custo(d, p, comp), custo(b, p, comp)
            rows.append(dict(cen=cen, conns=2 * cf['SLOW_CONNS'], seed=s, perfil=pf,
                             nco=100 * (ca['total'] / cb['total'] - 1), nco_ref=100 * ref,
                             **{f'd_{k}': 1e3 * (ca[k] - cb[k]) for k in ('vm', 'lb', 'bw')},
                             **{f'frac_{k}': cb[k] / cb['total'] for k in ('vm', 'lb', 'bw')}))
D = pd.DataFrame(rows); D.to_csv(OUT, index=False)
pd.set_option('display.width', 200)
print('validação AWS (recalculado vs. edos_metrics):')
a = D[D.perfil == 'aws']; print((a.nco - a.nco_ref).abs().describe().round(2).to_string())
print(D.pivot_table(index=['cen', 'conns'], columns='perfil', values='nco', aggfunc='median').round(1).to_string())
print('composição da conta benigna (mediana):')
print(D.groupby(['cen', 'perfil'])[['frac_vm', 'frac_lb', 'frac_bw']].median().round(2).to_string())

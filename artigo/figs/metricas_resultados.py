#!/usr/bin/env python3
"""Métricas da Seção de Resultados (FPR 1% por janela, AUC, latência, custo).
Uso: python3 metricas_resultados.py DIR_MONTAR_DADOS DIR_RODADAS_A DIR_RODADAS_C DIR_SAIDA
DIR_MONTAR_DADOS = detection/furtividade (branch feat/testes-coerencia)."""
import glob, json, os, sys
MD, RA, RC, OUT = sys.argv[1:5]
sys.path.insert(0, MD)
import numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score
import montar_dados as M
CEN = {'A': (RA, 'varredura-benigna-s*', 'varredura-c*', 75),
       'C': (RC, 'folga-w7-n20-benigna-s*', 'folga-w7-n20-c[0-9]*', 14)}
JS = (5, 10, 20, 30)
win, run = [], []
for cen, (R, pb, pa, gat) in CEN.items():
    ben = sorted(glob.glob(f'{R}/{pb}')); atk = sorted(glob.glob(f'{R}/{pa}'))
    B = {d: M.conexoes(d) for d in ben}
    for j in JS:
        F = {d: M.janelas(B[d], *M.faixa(d), j, 'causal')[1] for d in ben}
        loo = []
        for k in ben:
            loo.append(M.Det([F[d] for d in ben if d != k]).score(F[k])['maha'])
        sb = np.concatenate(loo); thr = np.percentile(sb, 99); fpr = np.mean(sb > thr)
        det = M.Det(list(F.values()))
        for d in atk:
            man = M.manifest(d); cf = man['config']; con = M.conexoes(d); t0, t1 = M.faixa(d)
            dur = np.expm1(con.logdur)
            r = dict(cen=cen, rodada=os.path.basename(d), conns=2*cf['SLOW_CONNS'], rel=2*cf['SLOW_CONNS']/gat, seed=man['seed'], j=j, fpr=fpr)
            for nome, c in (('', con), ('_ss', con[~(con.atk & (dur < 1))])):
                st, X = M.janelas(c, t0, t1, j, 'causal'); sc = det.score(X)['maha']
                y = np.zeros(len(st), bool)
                for on, off in M.pulsos(d): y |= (st >= on) & (st + j <= off)
                r['tpr'+nome] = np.mean(sc[y] > thr)
                r['auc'+nome] = roc_auc_score(np.r_[np.zeros(len(sb)), np.ones(y.sum())], np.r_[sb, sc[y]])
                on = M.pulsos(d)[0][0]; hit = st[(sc > thr) & (st + j > on)]
                r['lat'+nome] = (hit[0] + j - on) if len(hit) else np.nan
            win.append(r)
    for d in atk:
        man = M.manifest(d); cf = man['config']; m = json.load(open(f'{d}/edos_metrics_pareado.json'))
        c = pd.read_csv(f'{d}/edos_cost.csv'); tc, warm = M.custo(d); on = M.pulsos(d)[0][0]
        so = next((tc[i]-on for i in range(len(tc)) if tc[i] >= on and warm[i] > 0), np.nan)
        q = m['qos']
        run.append(dict(cen=cen, conns=2*cf['SLOW_CONNS'], rel=2*cf['SLOW_CONNS']/gat, seed=man['seed'], reps=int(c.billed.max()),
                        nco=100*m['NCO'], d_vm=1e3*m['paired']['extra']['vm_cost'], d_bw=1e3*m['paired']['extra']['bw_cost'],
                        d_lb=1e3*m['paired']['extra']['lcu_cost'], succ=100*q.get('success_rate_attack_on', np.nan),
                        p95=q.get('attack_on', {}).get('latency_ms_p95', np.nan), scaleout=so))
W = pd.DataFrame(win); Rn = pd.DataFrame(run)
W.to_csv(f'{OUT}/janelas.csv', index=False); Rn.to_csv(f'{OUT}/rodadas.csv', index=False)
pd.set_option('display.width', 220)
print(W.groupby(['cen','j']).fpr.first().unstack('j').round(4))
for col in ('tpr','tpr_ss','auc','lat'):
    print(col); print(W.groupby(['cen','conns','j'])[col].median().unstack('j').round(3).to_string())
print(Rn.groupby(['cen','conns']).agg(reps=('reps','max'), nco=('nco','median'), lo=('nco','min'), hi=('nco','max'), succ=('succ','median'), p95=('p95','median'), so=('scaleout','median'), dvm=('d_vm','median'), dbw=('d_bw','median')).round(1).to_string())

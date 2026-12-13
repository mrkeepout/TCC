#!/usr/bin/env python3
"""D1 (anomalia por conexão) e D4 (origem mais ativa por janela), limiar LOO a 1% de FPR.
Uso: python3 metricas_d1_d4.py DIR_MONTAR_DADOS DIR_RODADAS_A DIR_RODADAS_C DIR_SAIDA"""
import glob, os, sys
MD, RA, RC, OUT = sys.argv[1:5]
sys.path.insert(0, MD)
import numpy as np, pandas as pd
from sklearn.covariance import LedoitWolf
from sklearn.metrics import roc_auc_score
import montar_dados as M
CEN = {'A': (RA, 'varredura-benigna-s*', 'varredura-c*', 75),
       'C': (RC, 'folga-w7-n20-benigna-s*', 'folga-w7-n20-c[0-9]*', 14)}
JS = (5, 10, 20, 30)
VIP = M.VIP

def conexoes(d):
    """Uma linha por conexão com os atributos de D1 (os que o relatório por conexão traz)."""
    df = pd.read_csv(os.path.join(d, 'final_report_conn.csv'))
    df = df[(df['Server IP'].astype(str) == VIP) | (df['Client IP'].astype(str) == VIP)].copy()
    n = lambda c: pd.to_numeric(df[c], errors='coerce').fillna(0).values
    ini, fim = n('Start Epoch (s)'), n('End Epoch (s)')
    dur = np.clip(fim - ini, 0, None)
    fp, bp, fb, bb = n('Fwd Packets (client->server)'), n('Bwd Packets (server->client)'), n('Fwd Bytes (client->server)'), n('Bwd Bytes (server->client)')
    pk, by = fp + bp, fb + bb
    d_ = np.maximum(dur, 1e-3)
    X = np.c_[np.log1p(dur), np.log1p(fp), np.log1p(bp), np.log1p(fb), np.log1p(bb),
              np.log1p(by / d_), np.log1p(pk / d_), np.log1p(by / np.maximum(pk, 1))]
    return pd.DataFrame(dict(ini=ini, fim=fim, dur=dur, src=df['Client IP'].astype(str).values,
                             atk=df['Label'].astype(str).str.lower().eq('attack').values)), X

class Maha:
    def __init__(self, X):
        self.mu = X.mean(0); self.VI = np.linalg.pinv(LedoitWolf().fit(X - self.mu).covariance_)
    def __call__(self, X):
        d = X - self.mu; return np.einsum('ij,jk,ik->i', d, self.VI, d)

def d4_janelas(con, t0, t1, j):
    """Maior número de conexões abertas AO MESMO TEMPO por uma mesma origem, dentro da janela
    [s, s+j) (amostrado a cada 1 s). É a grandeza que o limite de conexões por IP do mod_qos
    (QS_SrvMaxConnPerIP) e do nginx (limit_conn) controla; causal, pois o servidor vê a
    conexão aberta desde o início."""
    ini, fim, src = con.ini.values, con.fim.values, con.src.values
    tt = np.arange(t0, t1 + 1)
    conc = np.zeros(len(tt))
    for u in np.unique(src):
        m = src == u; a, b = np.sort(ini[m]), np.sort(fim[m])
        c = np.searchsorted(a, tt, 'right') - np.searchsorted(b, tt, 'left')
        conc = np.maximum(conc, c)
    st = np.arange(t0, t1 - j + 1e-9, M.STEP)
    X = [conc[(tt >= s) & (tt < s + j)].max() for s in st]
    return st, np.array(X, float)

rows1, rows4 = [], []
for cen, (R, pb, pa, gat) in CEN.items():
    ben = sorted(glob.glob(f'{R}/{pb}')); atk = sorted(glob.glob(f'{R}/{pa}'))
    B = {d: conexoes(d) for d in ben}
    # ---- D1: LOO por rodada benigna, sobre conexões (só as que terminam na faixa)
    def faixa_con(d, c):
        t0, t1 = M.faixa(d); return (c.fim >= t0) & (c.fim < t1)
    loo = []
    for k in ben:
        tr = np.vstack([B[d][1][faixa_con(d, B[d][0]).values] for d in ben if d != k])
        loo.append(Maha(tr)(B[k][1][faixa_con(k, B[k][0]).values]))
    sb1 = np.concatenate(loo); thr1 = np.percentile(sb1, 99); fpr1 = np.mean(sb1 > thr1)
    det1 = Maha(np.vstack([B[d][1][faixa_con(d, B[d][0]).values] for d in ben]))
    # ---- D4: LOO não precisa de treino (contagem pura); limiar = p99 das janelas benignas
    thr4, fpr4 = {}, {}
    for j in JS:
        sb = np.concatenate([d4_janelas(B[d][0], *M.faixa(d), j)[1] for d in ben])
        thr4[j] = np.percentile(sb, 99); fpr4[j] = np.mean(sb > thr4[j]); thr4[(j, 'sb')] = sb
    for d in atk:
        man = M.manifest(d); cf = man['config']; con, X = conexoes(d); P = M.pulsos(d); on = P[0][0]
        base = dict(cen=cen, rodada=os.path.basename(d), conns=2*cf['SLOW_CONNS'], rel=2*cf['SLOW_CONNS']/gat, seed=man['seed'])
        dentro = np.zeros(len(con), bool)
        for a, b in P: dentro |= (con.fim.values >= a) & (con.fim.values <= b + 30)
        sc = det1(X); sonda = con.atk.values & (con.dur.values < 1)
        r = dict(base, fpr=fpr1, thr=thr1)
        for nome, m in (('', con.atk.values & dentro), ('_ss', con.atk.values & dentro & ~sonda)):
            r['tpr'+nome] = np.mean(sc[m] > thr1) if m.any() else np.nan
            r['auc'+nome] = roc_auc_score(np.r_[np.zeros(len(sb1)), np.ones(m.sum())], np.r_[sb1, sc[m]]) if m.any() else np.nan
            hit = con.fim.values[m & (sc > thr1)]
            r['lat'+nome] = hit.min() - on if len(hit) else np.nan
            r['n'+nome] = int(m.sum())
        rows1.append(r)
        for j in JS:
            r = dict(base, j=j, fpr=fpr4[j], thr=thr4[j])
            for nome, c in (('', con), ('_ss', con[~sonda])):
                st, s4 = d4_janelas(c, *M.faixa(d), j)
                y = np.zeros(len(st), bool)
                for a, b in P: y |= (st >= a) & (st + j <= b)
                r['tpr'+nome] = np.mean(s4[y] > thr4[j])
                r['auc'+nome] = roc_auc_score(np.r_[np.zeros(len(thr4[(j,'sb')])), np.ones(y.sum())], np.r_[thr4[(j,'sb')], s4[y]])
                hit = st[(s4 > thr4[j]) & (st + j > on)]
                r['lat'+nome] = hit[0] + j - on if len(hit) else np.nan
            rows4.append(r)
D1 = pd.DataFrame(rows1); D4 = pd.DataFrame(rows4)
D1.to_csv(f'{OUT}/d1.csv', index=False); D4.to_csv(f'{OUT}/d4.csv', index=False)
pd.set_option('display.width', 220)
print('D1 FPR/limiar', D1.groupby('cen')[['fpr','thr']].first().round(4).to_string())
print(D1.groupby(['cen','conns'])[['n','n_ss','tpr','tpr_ss','auc','auc_ss','lat','lat_ss']].median().round(3).to_string())
print('D4 FPR/limiar'); print(D4.groupby(['cen','j'])[['fpr','thr']].first().round(4).to_string())
for col in ('tpr','tpr_ss','auc_ss','lat_ss'):
    print(col); print(D4.groupby(['cen','conns','j'])[col].median().unstack('j').round(3).to_string())

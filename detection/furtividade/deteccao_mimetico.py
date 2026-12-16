#!/usr/bin/env python3
"""Deteccao D1/D2/D3 sobre a varredura do atacante mimetico (2 eixos: origens x sessoes/origem).

Mesmas definicoes do artigo (artigo/figs/metricas_d1_d4.py e montar_dados.py), limiar a
FPR 1% calibrado SO nas rodadas benignas da propria varredura (mesma frota/cenario):

* D1 (por conexao): Mahalanobis (Ledoit-Wolf) sobre 8 atributos da conexao; limiar = p99
  dos escores benignos leave-one-run-out (LOO). TPR = fracao das conexoes do atacante,
  terminadas durante o pulso (+30 s), acima do limiar.
* D2 (por janela, cego a IP): montar_dados.Det sobre 5 atributos da janela [s, s+j)
  (log n conexoes, log n lentas, fracao lenta, mediana log duracao, n de origens),
  detectores 'maha' e '1d', limiar LOO. TPR = fracao das janelas inteiramente dentro do pulso
  acima do limiar.
* D3 (atribuicao por IP): maior numero de conexoes simultaneas de uma mesma origem na janela
  (grandeza do QS_SrvMaxConnPerIP do mod_qos); sem treino, limiar = p99 das janelas benignas.

Tambem: FPR real (LOO) nas janelas benignas, latencia do 1o alarme no pulso (s) e o 1o
scale-out (1o tick com replica 'warming' depois do inicio do pulso), para ver se o alarme
chega antes de a replica ser cobrada. O rotulo (Label, por faixa de IP .103-.254) so avalia.

Uso:
  python3 deteccao_mimetico.py --rodadas .../rodadas [--prefixo mimetico-c] [--saida dir]
Saida: <saida>/mimetico_det_rodadas.csv (uma linha por rodada x j) e a tabela agregada
(mediana das seeds por ponto do grid) no stdout e em <saida>/mimetico_det.csv.
"""
import argparse
import glob
import os
import re
import sys

import numpy as np
import pandas as pd
from sklearn.covariance import LedoitWolf

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import montar_dados as M  # noqa: E402

NAME_RE = re.compile(r'-m(\d+)-c(\d+)-ts[0-9.\-]+-s(\d+)(?:_|$)')


# ------------------------------------------------------------------ D1
def conexoes_d1(d):
    df = pd.read_csv(os.path.join(d, 'final_report_conn.csv'))
    df = df[(df['Server IP'].astype(str) == M.VIP) | (df['Client IP'].astype(str) == M.VIP)].copy()
    n = lambda c: pd.to_numeric(df[c], errors='coerce').fillna(0).values  # noqa: E731
    ini, fim = n('Start Epoch (s)'), n('End Epoch (s)')
    dur = np.clip(fim - ini, 0, None)
    fp, bp = n('Fwd Packets (client->server)'), n('Bwd Packets (server->client)')
    fb, bb = n('Fwd Bytes (client->server)'), n('Bwd Bytes (server->client)')
    pk, by = fp + bp, fb + bb
    d_ = np.maximum(dur, 1e-3)
    X = np.c_[np.log1p(dur), np.log1p(fp), np.log1p(bp), np.log1p(fb), np.log1p(bb),
              np.log1p(by / d_), np.log1p(pk / d_), np.log1p(by / np.maximum(pk, 1))]
    con = pd.DataFrame(dict(ini=ini, fim=fim, src=df['Client IP'].astype(str).values,
                            atk=df['Label'].astype(str).str.lower().eq('attack').values))
    return con, X


class Maha:
    def __init__(self, X):
        self.mu = X.mean(0)
        self.VI = np.linalg.pinv(LedoitWolf().fit(X - self.mu).covariance_)

    def __call__(self, X):
        d = X - self.mu
        return np.einsum('ij,jk,ik->i', d, self.VI, d)


def na_faixa(d, con):
    t0, t1 = M.faixa(d)
    return ((con.fim >= t0) & (con.fim < t1)).values


# ------------------------------------------------------------------ D3
def d3_janelas(con, t0, t1, j):
    ini, fim, src = con.ini.values, con.fim.values, con.src.values
    tt = np.arange(t0, t1 + 1)
    conc = np.zeros(len(tt))
    for u in np.unique(src):
        m = src == u
        a, b = np.sort(ini[m]), np.sort(fim[m])
        conc = np.maximum(conc, np.searchsorted(a, tt, 'right') - np.searchsorted(b, tt, 'left'))
    st = np.arange(t0, t1 - j + 1e-9, M.STEP)
    return st, np.array([conc[(tt >= s) & (tt < s + j)].max() for s in st], float)


def dentro_pulso(st, j, P):
    y = np.zeros(len(st), bool)
    for a, b in P:
        y |= (st >= a) & (st + j <= b)
    return y


def lat(st, alarme, j, on):
    h = st[alarme & (st + j > on)]
    return float(h[0] + j - on) if len(h) else np.nan


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--rodadas', required=True)
    ap.add_argument('--prefixo', default='mimetico-c')
    ap.add_argument('--prefixo-ben', default=None,
                    help='prefixo das benignas (padrao = --prefixo); ex. slowesp-c usa mimetico-c')
    ap.add_argument('--janelas', type=float, nargs='+', default=[10, 30])
    ap.add_argument('--fpr', type=float, default=0.01)
    ap.add_argument('--saida', default='out/mimetico')
    ap.add_argument('--picos', nargs='*', default=[],
                    help='rodadas benignas de pico legitimo (flash crowd): fracao das janelas '
                         'em alarme com os mesmos limiares (D2 separa ataque de crescimento?)')
    a = ap.parse_args(argv)

    ben = sorted(glob.glob(os.path.join(a.rodadas, f'{a.prefixo_ben or a.prefixo}-benigna-s*')))
    ben = [d for d in ben if os.path.isfile(os.path.join(d, 'final_report_conn.csv'))]
    atk = sorted(d for d in glob.glob(os.path.join(a.rodadas, f'{a.prefixo}-m*'))
                 if NAME_RE.search(os.path.basename(d))
                 and os.path.isfile(os.path.join(d, 'final_report_conn.csv')))
    if len(ben) < 2:
        sys.exit(f'preciso de >= 2 benignas {a.prefixo}-benigna-s* (achei {len(ben)})')
    print(f'{len(ben)} benignas, {len(atk)} rodadas de ataque', file=sys.stderr)
    q = 100 * (1 - a.fpr)

    # ---- D1: limiar LOO sobre conexoes benignas
    B1 = {d: conexoes_d1(d) for d in ben}
    loo = []
    for k in ben:
        tr = np.vstack([B1[d][1][na_faixa(d, B1[d][0])] for d in ben if d != k])
        loo.append(Maha(tr)(B1[k][1][na_faixa(k, B1[k][0])]))
    sb1 = np.concatenate(loo)
    thr1 = np.percentile(sb1, q)
    fpr1 = float(np.mean(sb1 > thr1))
    det1 = Maha(np.vstack([B1[d][1][na_faixa(d, B1[d][0])] for d in ben]))

    # ---- D2 / D3: limiares por j
    B2 = {d: M.conexoes(d) for d in ben}
    cal = {}
    for j in a.janelas:
        feats = {d: M.janelas(B2[d], *M.faixa(d), j, 'causal')[1] for d in ben}
        lo = {m: [] for m in ('maha', '1d')}
        for k in ben:
            sc = M.Det([feats[d] for d in ben if d != k]).score(feats[k])
            for m in lo:
                lo[m].append(sc[m])
        thr2 = {m: float(np.percentile(np.concatenate(v), q)) for m, v in lo.items()}
        fpr2 = {m: float(np.mean(np.concatenate(v) > thr2[m])) for m, v in lo.items()}
        sb3 = np.concatenate([d3_janelas(B1[d][0], *M.faixa(d), j)[1] for d in ben])
        thr3 = float(np.percentile(sb3, q))
        cal[j] = dict(det2=M.Det(list(feats.values())), thr2=thr2, fpr2=fpr2,
                      thr3=thr3, fpr3=float(np.mean(sb3 > thr3)), max3=float(sb3.max()))

    linhas = []
    for d in atk:
        nome = os.path.basename(d.rstrip('/'))
        mm = NAME_RE.search(nome)
        M_, C_, seed = int(mm.group(1)), int(mm.group(2)), int(mm.group(3))
        P = M.pulsos(d)
        if not P:
            print(f'  {nome}: sem pulsos, pulando', file=sys.stderr)
            continue
        on = P[0][0]
        tc, warm = M.custo(d)
        w = np.where((tc >= on) & (warm > 0))[0]
        scaleout = float(tc[w[0]] - on) if len(w) else np.nan
        con1, X1 = conexoes_d1(d)
        dentro = np.zeros(len(con1), bool)
        for p0, p1 in P:
            dentro |= (con1.fim.values >= p0) & (con1.fim.values <= p1 + 30)
        ma = con1.atk.values & dentro
        sc1 = det1(X1)
        t1_tpr = float(np.mean(sc1[ma] > thr1)) if ma.any() else np.nan
        con2 = M.conexoes(d)
        t0, t1 = M.faixa(d)
        for j in a.janelas:
            c = cal[j]
            st, X2 = M.janelas(con2, t0, t1, j, 'causal')
            sc2 = c['det2'].score(X2)
            y = dentro_pulso(st, j, P)
            st3, s3 = d3_janelas(con1, t0, t1, j)
            y3 = dentro_pulso(st3, j, P)
            r = dict(rodada=nome, origens=M_, sess_ip=C_, seed=seed, j=j,
                     scaleout_s=scaleout,
                     d1_tpr=t1_tpr, d1_n=int(ma.sum()), d1_fpr=fpr1, d1_thr=thr1,
                     d3_tpr=float(np.mean(s3[y3] > c['thr3'])) if y3.any() else np.nan,
                     d3_max_pulso=float(s3[y3].max()) if y3.any() else np.nan,
                     d3_thr=c['thr3'], d3_fpr=c['fpr3'], d3_max_ben=c['max3'],
                     d3_lat=lat(st3, s3 > c['thr3'], j, on))
            for m in ('maha', '1d'):
                al = sc2[m] > c['thr2'][m]
                r[f'd2{m}_tpr'] = float(np.mean(al[y])) if y.any() else np.nan
                r[f'd2{m}_fpr'] = c['fpr2'][m]
                r[f'd2{m}_lat'] = lat(st, al, j, on)
            linhas.append(r)
            print(f'  {nome} j={j:g}: D1 {t1_tpr:.2f}  D2maha {r["d2maha_tpr"]:.2f}  '
                  f'D2_1d {r["d21d_tpr"]:.2f}  D3 {r["d3_tpr"]:.2f} '
                  f'(max/IP {r["d3_max_pulso"]:.0f} vs limiar {c["thr3"]:.0f})', file=sys.stderr)

    os.makedirs(a.saida, exist_ok=True)
    df = pd.DataFrame(linhas)
    df.to_csv(os.path.join(a.saida, 'mimetico_det_rodadas.csv'), index=False)
    cols = ['d1_tpr', 'd2maha_tpr', 'd21d_tpr', 'd3_tpr', 'd3_max_pulso',
            'd2maha_lat', 'd3_lat', 'scaleout_s']
    ag = (df.groupby(['j', 'origens', 'sess_ip'])[cols].median()
          .join(df.groupby(['j', 'origens', 'sess_ip']).seed.nunique().rename('seeds')))
    ag = ag.reset_index().sort_values(['j', 'sess_ip', 'origens'])
    ag.to_csv(os.path.join(a.saida, 'mimetico_det.csv'), index=False)
    pd.set_option('display.width', 200)
    print(f'Limiares (FPR alvo {a.fpr:.0%}, LOO em {len(ben)} benignas): '
          f'D1 thr {thr1:.1f} (FPR real {fpr1:.3f})')
    for j, c in cal.items():
        print(f'  j={j:g}: D2 maha thr {c["thr2"]["maha"]:.1f} (FPR {c["fpr2"]["maha"]:.3f}), '
              f'1d thr {c["thr2"]["1d"]:.1f} (FPR {c["fpr2"]["1d"]:.3f}), '
              f'D3 thr {c["thr3"]:.0f} conns/IP (FPR {c["fpr3"]:.3f}, max benigno {c["max3"]:.0f})')
    print(ag.round(2).to_string(index=False))

    # ---- pico legitimo: mesmas janelas/limiares, rodada inteira (nao ha pulso)
    pic = []
    for d in a.picos:
        if not os.path.isfile(os.path.join(d, 'final_report_conn.csv')):
            continue
        c1, _ = conexoes_d1(d)
        c2 = M.conexoes(d)
        t0, t1 = M.faixa(d)
        for j in a.janelas:
            c = cal[j]
            st, X2 = M.janelas(c2, t0, t1, j, 'causal')
            sc2 = c['det2'].score(X2)
            _, s3 = d3_janelas(c1, t0, t1, j)
            pic.append(dict(rodada=os.path.basename(d.rstrip('/')), j=j,
                            clientes=c1.src.nunique(),
                            d2maha=float(np.mean(sc2['maha'] > c['thr2']['maha'])),
                            d21d=float(np.mean(sc2['1d'] > c['thr2']['1d'])),
                            d3=float(np.mean(s3 > c['thr3'])), d3_max=float(s3.max())))
    if pic:
        dp = pd.DataFrame(pic)
        dp.to_csv(os.path.join(a.saida, 'pico_det.csv'), index=False)
        print('\nPICO LEGITIMO (fracao das janelas da rodada em alarme, mesmos limiares):')
        print(dp.round(2).to_string(index=False))


if __name__ == '__main__':
    main()

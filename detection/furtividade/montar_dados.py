#!/usr/bin/env python3
"""Monta a tabela detecção × furtividade a partir das pastas de rodada.

Uma linha por (rodada de ataque, pulso, detector, janela j). É a entrada do
plot_deteccao_furtividade.py (figura no estilo do quadro: probabilidade de
detecção em função da furtividade do ataque, uma curva por janela j).

Definições (as mesmas do detector por janela de detection/calibracao/calib.py,
com as correções da avaliação de 22/11 sobre a branch exp-stealth-surface):

* Entrada: final_report_conn.csv (uma linha por conexão, já sem a duplicação
  da captura), só conexões com o VIP. O rótulo (Label) é usado SÓ para avaliar;
  o detector nunca vê IP de atacante nem rótulo.
* Features por janela deslizante [s, s+j), passo STEP: log(1+n conexões),
  log(1+n lentas), fração lenta, mediana de log(1+duração), n de origens.
  "Lenta" = bytes/s da conexão < 1000.
* Detectores: '1d' (z² do log de conexões lentas) e 'maha' (Mahalanobis,
  covariância Ledoit-Wolf), treinados em rodadas BENIGNAS.
* Limiar: percentil (1 − FPR alvo) dos escores de janelas benignas que NÃO
  entraram no treino (leave-one-run-out). Nada de limiar no próprio treino.
* Unidade de detecção: o PULSO. Um pulso é detectado se alguma janela que se
  sobrepõe a ele passa do limiar. P(detecção) = pulsos detectados / pulsos.
  FPR por pulso medido nas benignas com o mesmo recorte (segmentos do mesmo
  tamanho do pulso).
* Tempo real (--modo causal, padrão): a conexão só entra na janela quando
  TERMINA (é quando o CICFlowMeter a emite e o detector a conheceria).
  Uma conexão lenta que fica aberta o pulso todo só aparece no fim dele.
  --modo retrospectivo reproduz a análise da branch do Jefferson (conexão
  entra pela hora de início, com a duração já conhecida): é offline.
* Latência = fim da 1ª janela em alarme − início do pulso; comparada com o
  1º scale-out (1º tick com réplica 'warming' depois do início do pulso).

Uso:
  python3 montar_dados.py --benignas R/benigna-seed1* --ataques R/yoyo-* \
      --eixo SLOW_INTERVAL --saida out/furtividade/deteccao_furtividade.csv
"""
import argparse
import csv
import glob
import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.covariance import LedoitWolf

VIP = '192.168.100.10'
SLOW_BPS = 1000.0
STEP = 5.0
JS = (5, 10, 20, 30)


# ---------------------------------------------------------------- leitura
def manifest(d):
    with open(os.path.join(d, 'run_manifest.json')) as f:
        return json.load(f)


def conexoes(d):
    df = pd.read_csv(os.path.join(d, 'final_report_conn.csv'))
    df = df[(df['Server IP'].astype(str) == VIP) | (df['Client IP'].astype(str) == VIP)].copy()
    ini = pd.to_numeric(df['Start Epoch (s)'], errors='coerce')
    fim = pd.to_numeric(df['End Epoch (s)'], errors='coerce')
    dur = (fim - ini).clip(lower=0)
    byt = (pd.to_numeric(df['Fwd Bytes (client->server)'], errors='coerce').fillna(0)
           + pd.to_numeric(df['Bwd Bytes (server->client)'], errors='coerce').fillna(0))
    bps = byt / dur.where(dur > 0)
    out = pd.DataFrame({
        'ini': ini, 'fim': fim,
        'slow': (bps < SLOW_BPS).fillna(False),
        'logdur': np.log1p(dur),
        'src': df['Client IP'].astype(str),
        'atk': df['Label'].astype(str).str.lower().eq('attack'),   # só p/ avaliar
    })
    return out.dropna(subset=['ini', 'fim'])


def pulsos(d):
    """[(on, off)] em epoch, dos attack_events (união dos atacantes)."""
    ev = []
    for p in glob.glob(os.path.join(d, 'attack_events_a*.csv')):
        e = pd.read_csv(p)
        ev += list(zip(e['epoch'].astype(float), e['event'].astype(str)))
    ev.sort()
    out, cur = [], None
    for t, e in ev:
        if e == 'pulse_on' and cur is None:
            cur = t
        elif e in ('pulse_off', 'stop') and cur is not None:
            out.append((cur, t))
            cur = None
    return out


def custo(d):
    c = pd.read_csv(os.path.join(d, 'edos_cost.csv'))
    return c['timestamp'].astype(float).values, c['warming'].astype(float).values


def nco(d):
    for nome in ('edos_metrics_pareado.json', 'edos_metrics.json'):
        p = os.path.join(d, nome)
        if os.path.isfile(p):
            m = json.load(open(p))
            if m.get('nco_eaf_method') == 'paired_baseline':
                return m.get('NCO'), m.get('EAF_cost_per_MB')
    return None, None


# --------------------------------------------------------------- detector
def janelas(con, t0, t1, j, modo):
    """Features das janelas [s, s+j) com s em t0, t0+STEP, ... (fim ≤ t1)."""
    chave = con['fim'] if modo == 'causal' else con['ini']
    t = chave.values
    starts = np.arange(t0, t1 - j + 1e-9, STEP)
    X = []
    for s in starts:
        w = con[(t >= s) & (t < s + j)]
        n, ns = len(w), int(w['slow'].sum())
        X.append([np.log1p(n), np.log1p(ns), ns / n if n else 0.0,
                  float(w['logdur'].median()) if n else 0.0, w['src'].nunique()])
    return starts, np.array(X).reshape(-1, 5)


class Det:
    def __init__(self, Xs):
        X = np.vstack(Xs)
        self.mu = X.mean(0)
        self.VI = np.linalg.pinv(LedoitWolf().fit(X - self.mu).covariance_)
        self.m1, self.s1 = X[:, 1].mean(), X[:, 1].std() or 1.0

    def score(self, X):
        d = X - self.mu
        return {'maha': np.einsum('ij,jk,ik->i', d, self.VI, d),
                '1d': ((X[:, 1] - self.m1) / self.s1) ** 2}


def faixa(d, aparar=(15, 60)):
    t, _ = custo(d)
    return t[0] + aparar[0], t[-1] - aparar[1]


# ------------------------------------------------------------------ main
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--benignas', nargs='+', required=True)
    ap.add_argument('--ataques', nargs='+', required=True)
    ap.add_argument('--eixo', default='SLOW_INTERVAL',
                    help='chave do config (manifesto) que mede a furtividade')
    ap.add_argument('--fpr', type=float, default=0.01, help='FPR alvo por janela')
    ap.add_argument('--janelas', type=float, nargs='+', default=list(JS))
    ap.add_argument('--modo', choices=('causal', 'retrospectivo'), default='causal')
    ap.add_argument('--unidade', choices=('segmento', 'pulso'), default='segmento',
                    help='unidade de detecção: trecho de --segmento s dentro do pulso, '
                         'ou o pulso inteiro')
    ap.add_argument('--segmento', type=float, default=60.0)
    ap.add_argument('--saida', default='out/furtividade/deteccao_furtividade.csv')
    a = ap.parse_args(argv)
    if len(a.benignas) < 2:
        sys.exit('preciso de >= 2 rodadas benignas (treino e limiar em rodadas diferentes)')

    ben = {d: conexoes(d) for d in a.benignas}
    linhas = []
    for j in a.janelas:
        feats = {d: janelas(ben[d], *faixa(d), j, a.modo)[1] for d in a.benignas}
        # Limiar leave-one-run-out: treina sem a rodada k, pontua a rodada k.
        loo = {m: [] for m in ('maha', '1d')}
        for k in a.benignas:
            det = Det([feats[d] for d in a.benignas if d != k])
            sc = det.score(feats[k])
            for m in loo:
                loo[m].append(sc[m])
        thr = {m: float(np.percentile(np.concatenate(v), 100 * (1 - a.fpr)))
               for m, v in loo.items()}
        det = Det(list(feats.values()))

        # FPR por "pulso" nas benignas: segmentos do tamanho do pulso médio.
        for d in a.ataques:
            man = manifest(d)
            cfg = man.get('config', {})
            if cfg.get(a.eixo) is None:
                sys.exit(f"{d}: o manifesto não tem '{a.eixo}' (escolha outro --eixo)")
            con = conexoes(d)
            tc, warm = custo(d)
            t0, t1 = faixa(d)
            st, X = janelas(con, t0, t1, j, a.modo)
            sc = det.score(X)
            n_, e_ = nco(d)
            for p, (on, off) in enumerate(pulsos(d)):
                on_c, off_c = max(on, t0), min(off, t1)
                if off_c - on_c < j:
                    continue
                w = np.where(tc >= on)[0]
                su = next((tc[i] - on for i in w if warm[i] > 0 and tc[i] < off), np.nan)
                if a.unidade == 'pulso':
                    trechos = [(on_c, off_c)]
                else:
                    trechos = [(u, u + a.segmento) for u in
                               np.arange(on_c, off_c - a.segmento + 1e-9, a.segmento)]
                selp = (st + j > on_c) & (st < off_c)
                lat_p = {}
                for m in ('maha', '1d'):
                    hp = sc[m][selp] > thr[m]
                    lat_p[m] = (st[selp][hp][0] + j - on) if hp.any() else np.nan
                for k, (u0, u1) in enumerate(trechos):
                  sel = (st >= u0) & (st + j <= u1) if a.unidade == 'segmento' \
                      else (st + j > u0) & (st < u1)
                  if not sel.any():
                      continue
                  for m in ('maha', '1d'):
                    hit = sc[m][sel] > thr[m]
                    lat = lat_p[m]          # 1º alarme do pulso (igual em todos os trechos)
                    linhas.append(dict(
                        rodada=os.path.basename(d.rstrip('/')), seed=man.get('seed'),
                        furtividade=cfg.get(a.eixo), eixo=a.eixo, pulso=p, trecho=k,
                        detector=m, j=j, modo=a.modo, fpr_alvo=a.fpr,
                        detectado=int(hit.any()), latencia_s=lat, scaleout_s=su,
                        nco=n_, eaf_por_mb=e_, limiar=thr[m],
                        conns=cfg.get('SLOW_CONNS'), atacantes=cfg.get('NUM_ATTACKERS'),
                        teste=cfg.get('SLOW_TEST')))
        # FPR por segmento nas benignas (mesmo critério "algum alarme no trecho")
        dur_p = (a.segmento if a.unidade == 'segmento' else
                 np.median([off - on for d in a.ataques for on, off in pulsos(d)] or [60]))
        for k in a.benignas:
            dk = Det([feats[d] for d in a.benignas if d != k])
            t0, t1 = faixa(k)
            st, X = janelas(ben[k], t0, t1, j, a.modo)
            sc = dk.score(X)
            for s0 in np.arange(t0, t1 - dur_p + 1e-9, dur_p):
                sel = ((st >= s0) & (st + j <= s0 + dur_p)) if a.unidade == 'segmento' \
                    else (st + j > s0) & (st < s0 + dur_p)
                if not sel.any():
                    continue
                for m in ('maha', '1d'):
                    linhas.append(dict(
                        rodada=os.path.basename(k.rstrip('/')), seed=manifest(k).get('seed'),
                        furtividade=None, eixo=a.eixo, pulso=-1, trecho=-1, detector=m, j=j,
                        modo=a.modo, fpr_alvo=a.fpr,
                        detectado=int((sc[m][sel] > thr[m]).any()),
                        latencia_s=np.nan, scaleout_s=np.nan, nco=0.0, eaf_por_mb=None,
                        limiar=thr[m], conns=0, atacantes=0, teste='benigno'))
    os.makedirs(os.path.dirname(os.path.abspath(a.saida)), exist_ok=True)
    pd.DataFrame(linhas).to_csv(a.saida, index=False, quoting=csv.QUOTE_MINIMAL)
    print(f"{len(linhas)} linhas em {a.saida}")


if __name__ == '__main__':
    main()

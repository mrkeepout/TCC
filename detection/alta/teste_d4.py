"""D4 — detector por ATRIBUIÇÃO (concentração de origem).
Hipótese: crescimento orgânico sobe a carga ADICIONANDO fontes distintas;
um atacante sobe a carga inflando conexões a partir de POUCAS fontes.
Feature por janela (deslizante j=10s, passo 5s), só fluxos -> VIP:80:
  busiest = nº de fluxos da origem mais ativa na janela
  ratio   = total de fluxos / nº de IPs de origem distintos
Treino/limiar: benignas ben12-15 (p99). Comparo a margem (score/limiar) com D1/D2."""
import os, glob, numpy as np, pandas as pd
HERE=os.path.dirname(os.path.abspath(__file__)); D=os.path.join(HERE,"..","data","alta")
VIP="192.168.100.10"; J=10; STEP=5
def flows(path):
    df=pd.read_csv(path,low_memory=False,usecols=["Src IP","Dst IP","Dst Port","Timestamp"])
    df["Dst Port"]=pd.to_numeric(df["Dst Port"],errors="coerce")
    v=df[(df["Dst IP"].astype(str)==VIP)&(df["Dst Port"]==80)].copy()
    ts=pd.to_datetime(v["Timestamp"],format="%d/%m/%Y %I:%M:%S %p",errors="coerce")
    v["t"]=(ts-ts.min()).dt.total_seconds()
    v["atk"]=v["Src IP"].astype(str).str.startswith(tuple(f"192.168.100.{i}" for i in range(103,111)))
    return v.dropna(subset=["t"])
def winfeat(v,a,b):
    out=[]
    for s in np.arange(a,b-J+1e-9,STEP):
        w=v[(v.t>=s)&(v.t<s+J)]
        if len(w)==0: continue
        vc=w["Src IP"].value_counts()
        out.append((int(vc.iloc[0]), len(w)/vc.size, vc.size))   # busiest, ratio, n_src
    return np.array(out) if out else np.zeros((0,3))
BEN=["ben12","ben13","ben14","ben15"]; ATK=[("c5",5),("c10",10),("c15",15),("c25",25),("c40",40)]
B={b:flows(f"{D}/{b}/final_report.csv") for b in BEN}
# limiar p99 no benigno (janela [15,200])
BW=np.vstack([winfeat(B[b],15,200) for b in BEN])
thr_busy=np.percentile(BW[:,0],99); thr_ratio=np.percentile(BW[:,1],99)
print(f"BENIGNO (4 rodadas, {len(BW)} janelas):")
print(f"  origem mais ativa/janela: mediana {np.median(BW[:,0]):.0f}, p99 {thr_busy:.0f}, máx {BW[:,0].max():.0f}")
print(f"  conexões por IP distinto : mediana {np.median(BW[:,1]):.2f}, p99 {thr_ratio:.2f}, máx {BW[:,1].max():.2f}")
print(f"  IPs distintos/janela     : mediana {np.median(BW[:,2]):.0f}\n")
# margens D1/D2 já medidas
DT=pd.read_csv(os.path.join(HERE,"..","out","alta","deteccao.csv"))
m12=DT[(DT.j==10)].groupby(["rodada","det"]).margem.min().unstack()
print(f"{'rodada':7}{'conns':>6}{'orig.ativa(pulso)':>19}{'ratio(pulso)':>14}{'margem D4':>11}{'margem D1':>11}{'margem D2':>11}")
rows=[]
for d,c in ATK:
    v=flows(f"{D}/{d}/final_report.csv")
    bm=[]; rm=[]
    for a in (0,120,240):
        f=winfeat(v,a,a+95)
        if len(f): bm.append(f[:,0].max()); rm.append(f[:,1].max())
    busy=max(bm); ratio=max(rm)
    mD4b=busy/thr_busy; mD4r=ratio/thr_ratio
    d1=m12.loc[d,"1d"]; d2=m12.loc[d,"maha"]
    print(f"{d:7}{c:>6}{busy:>19.0f}{ratio:>14.1f}{mD4b:>10.0f}×{d1:>10.1f}×{d2:>10.1f}×")
    rows.append(dict(rodada=d,conns=c,busiest=busy,ratio=ratio,margem_D4=mD4b,margem_D4_ratio=mD4r,margem_D1=d1,margem_D2=d2))
pd.DataFrame(rows).to_csv(os.path.join(HERE,"..","out","alta","teste_d4.csv"),index=False)
print("\n(margem = quantas vezes o pior pulso passa do limiar p99 do benigno; D4 pelo 'origem mais ativa')")

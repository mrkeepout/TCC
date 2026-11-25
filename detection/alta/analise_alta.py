"""Cenário de alta utilização (49 clientes, scale-up 32 / down 13, autoscaler warm-aware).
Custo: janela comum [0,180s] (carga benigna completa nas benignas de 240s e nas de ataque de 360s).
Detecção: treino nas benignas ben12-15 (janelas em [15,200s]); FPR por leave-one-out.
Pulsos: [0,60) [120,180) [240,300) — avaliados em segmentos de 100s, sem a rampa final de clientes."""
import os, glob, json, numpy as np, pandas as pd
HERE=os.path.dirname(os.path.abspath(__file__))
CAL=os.path.join(HERE,"..","calibracao","calib.py")
ns={"__file__":CAL}; exec(open(CAL).read().split("ben={k:load")[0], ns)
load,windows,Det,LedoitWolf=ns["load"],ns["windows"],ns["Det"],ns["LedoitWolf"]
D=os.path.join(HERE,"..","data","alta"); OUT=os.path.join(HERE,"..","out","alta")
BEN=["ben12","ben13","ben14","ben15"]; ATK=["c5","c10","c15","c25","c40"]
def cost_at(d,T):
    e=pd.read_csv(f"{D}/{d}/edos_cost.csv"); t=e.timestamp-e.timestamp.iloc[0]
    return float(np.interp(T,t,e.cumulative_cost)), e, t.values
def seg(df,a,b): return df[(df.t>=a)&(df.t<b)].assign(t=lambda x:x.t-a)
# ---------- custo ----------
cb=np.array([cost_at(b,180)[0] for b in BEN]); mu,sd=cb.mean(),cb.std(ddof=1)
rows=[]
for d in ATK:
    c180,e,t=cost_at(d,180)
    m=json.load(open(f"{D}/{d}/run_manifest.json"))["config"]
    up=[]
    for a in (0,120,240):
        w=(t>=a)&(t<a+60); up.append(bool((e.warming.values[w]>0).any()))
    win=t<=180; dt=np.diff(np.r_[0,t])
    rs=float(((e.warming+e.active+e.draining).values*dt)[win].sum())
    rows.append(dict(rodada=d,conns=m["SLOW_CONNS"],custo180=c180,dC_pct=100*(c180/mu-1),
        z=(c180-mu)/sd,escalou_pulsos="".join("S" if x else "-" for x in up),
        rep_max=int(e.active_replicas.max()),warming_max=int(e.warming.max()),replica_s_180=rs))
R=pd.DataFrame(rows)
# ---------- QoS ----------
def qos(d,t0):
    q=pd.concat([pd.read_csv(p) for p in glob.glob(f"{D}/{d}/qos_*.csv")]); q["t"]=q.timestamp-t0
    q=q[(q.t>=0)&(q.t<300)]
    on=q[(q.t%120)<60]; off=q[(q.t%120)>=60]
    pc=q.groupby("client_id").agg(ok=("ok","mean"),p95=("latency_ms",lambda x:x.quantile(.95)))
    return dict(sucesso=q.ok.mean(),p95_on=on.latency_ms.quantile(.95),p95_off=off.latency_ms.quantile(.95),
                viol_slo=int(((pc.ok<.99)|(pc.p95>500)).sum()),n_cli=len(pc))
for i,d in enumerate(ATK):
    t0=pd.read_csv(f"{D}/{d}/edos_cost.csv").timestamp.iloc[0]
    for k,v in qos(d,t0).items(): R.loc[i,k]=v
qb=[]
for b in BEN:
    t0=pd.read_csv(f"{D}/{b}/edos_cost.csv").timestamp.iloc[0]; qb.append(qos(b,t0))
# ---------- detecção ----------
B={b:load(f"{D}/{b}/final_report.csv") for b in BEN}
A={d:load(f"{D}/{d}/final_report.csv") for d in ATK}
J=[5,10,20,30]; det_rows=[]; fpr_rows=[]
def model(train,j):
    return Det([windows(seg(B[b],15,200),j,185) for b in train],j)
for j in J:
    # FPR leave-one-out por segmento de 60s
    for b in BEN:
        tr=[x for x in BEN if x!=b]; m=model(tr,j)
        thr={k:np.percentile(np.concatenate([m.score(windows(seg(B[x],15,200),j,185))[k] for x in tr]),99) for k in ("1d","maha")}
        for a in (15,75,135):
            s=m.score(windows(seg(B[b],a,a+60),j,60))
            for k in ("1d","maha"): fpr_rows.append(dict(j=j,det=k,alarme=bool(s[k].max()>thr[k])))
    m=model(BEN,j)
    thr={k:np.percentile(np.concatenate([m.score(windows(seg(B[x],15,200),j,185))[k] for x in BEN]),99) for k in ("1d","maha")}
    for d in ATK:
        df=A[d]
        for p,a in enumerate((0,120,240),1):
            s=m.score(windows(seg(df,a,a+95),j,95)); st=np.arange(0,95-j+1e-9,5)
            at=df[df.atk&(df.t>=a)&(df.t<a+95)].t
            share=float(seg(df,a,a+60).atk.mean())
            for k in ("1d","maha"):
                hit=s[k]>thr[k]
                det_rows.append(dict(rodada=d,pulso=p,j=j,det=k,detectado=bool(hit.any()),
                    margem=float(s[k].max()/thr[k]),lat=float(st[hit][0]+j-(at.min()-a)) if hit.any() and len(at) else np.nan,
                    frac_ataque=share))
DT=pd.DataFrame(det_rows); FP=pd.DataFrame(fpr_rows)
R.to_csv(f"{OUT}/custo_qos.csv",index=False); DT.to_csv(f"{OUT}/deteccao.csv",index=False); FP.to_csv(f"{OUT}/fpr_loo.csv",index=False)
json.dump(dict(custo_benigno_180=dict(media=mu,dp=sd,limiar=mu+3*sd),qos_benigno=qb),open(f"{OUT}/ref_benigno.json","w"),indent=2,default=float)
pd.set_option("display.width",250)
print(f"CUSTO benigno [0,180s]: {mu:.5f} ± {sd:.5f}  (limiar μ+3σ = {mu+3*sd:.5f}, +{300*sd/mu:.0f}%)")
print(R[["rodada","conns","custo180","dC_pct","z","escalou_pulsos","rep_max","warming_max","replica_s_180"]].round(4).to_string(index=False))
print("\nQoS benigno (ref): "+" | ".join(f"suc {x['sucesso']:.2%} p95on {x['p95_on']:.0f}" for x in qb))
print(R[["rodada","sucesso","p95_on","p95_off","viol_slo","n_cli"]].round(4).to_string(index=False))
print("\nFPR leave-one-out (alarme por segmento de 60s nas benignas):")
print((FP.groupby(["det","j"]).alarme.mean()*100).round(0).unstack().to_string())
for k in ("1d","maha"):
    x=DT[DT.det==k]
    print(f"\nDETECÇÃO {k}: pulsos detectados de 3 (linhas: rodada, colunas: j) | margem mínima (máx score/limiar)")
    print(x.groupby(["rodada","j"]).detectado.sum().unstack().reindex(ATK).to_string())
    print(x.groupby(["rodada","j"]).margem.min().unstack().reindex(ATK).round(1).to_string())
print("\nfração do tráfego ao VIP que é do atacante, durante o pulso:")
print(DT[(DT.det=="1d")&(DT.j==10)].groupby("rodada").frac_ataque.mean().reindex(ATK).round(2).to_string())
print("\nlatência média do alarme (1D, j=10):",DT[(DT.det=="1d")&(DT.j==10)].groupby("rodada").lat.mean().reindex(ATK).round(0).to_dict())

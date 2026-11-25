import os, json, numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
HERE=os.path.dirname(os.path.abspath(__file__)); OUT=os.path.join(HERE,"..","out","alta")
R=pd.read_csv(f"{OUT}/custo_qos.csv"); DT=pd.read_csv(f"{OUT}/deteccao.csv"); ref=json.load(open(f"{OUT}/ref_benigno.json"))
mu,sd=ref["custo_benigno_180"]["media"],ref["custo_benigno_180"]["dp"]
BLUE,RED,GRAY,K="#4C78A8","#E45756","#9AA3AD","#333333"
plt.rcParams.update({"font.size":10,"axes.spines.top":False,"axes.spines.right":False})
x=np.r_[0,R.conns.values]; dc=np.r_[0,R.dC_pct.values]
# ---------- Figura A: dano econômico x dano ao usuário ----------
fig,(a1,a2)=plt.subplots(1,2,figsize=(11,4))
a1.axhspan(-300*sd/mu,300*sd/mu,color=GRAY,alpha=.25,lw=0,label="faixa benigna (±3σ)")
a1.plot(x,dc,"-o",c=RED,lw=2,ms=6,label="ataque (1 atacante)")
for xi,yi,s in zip(R.conns,R.dC_pct,R.escalou_pulsos):
    a1.annotate(f"{s.count('S')}/3 pulsos\nescalaram",(xi,yi),textcoords="offset points",xytext=(0,9),ha="center",fontsize=7.5,color=K)
a1.axhline(0,c=K,lw=.6); a1.set_xlabel("conexões do atacante"); a1.set_ylabel("custo extra vs. benigno (%)  [janela 0–180s]")
a1.set_title("Dano econômico: escala a partir de ~10 conexões",fontsize=10,weight="bold",loc="left"); a1.legend(fontsize=8,loc="lower right",frameon=False)
a1.set_ylim(-20,35)
suc=np.r_[100,100*R.sucesso.values]; p95=np.r_[np.mean([q["p95_on"] for q in ref["qos_benigno"]]),R.p95_on.values]
a2.plot(x,p95,"-o",c=BLUE,lw=2,ms=6,label="p95 da latência (durante o pulso)")
a2.axhline(500,c=RED,ls="--",lw=1.2,label="limite do SLO (500 ms)")
a2.set_yscale("log"); a2.set_ylim(5,1000); a2.set_xlabel("conexões do atacante"); a2.set_ylabel("p95 (ms, log)")
for xi,yi,s in zip(x,p95,suc): a2.annotate(f"{s:.0f}% ok",(xi,yi),textcoords="offset points",xytext=(0,-14),ha="center",fontsize=7.5,color=K)
a2.set_title("Dano ao usuário legítimo: nenhum (0 de 49 viola o SLO)",fontsize=10,weight="bold",loc="left"); a2.legend(fontsize=8,loc="center right",frameon=False)
fig.suptitle("Cenário de alta utilização (49 clientes, scale-up 32): o atacante paga a conta da vítima sem o usuário perceber",fontsize=11,weight="bold",x=0.01,ha="left")
fig.tight_layout(rect=[0,0,1,.93]); fig.savefig(f"{OUT}/fig_dano_economico_vs_usuario.png",dpi=150)
# Figura B (margem de detecção) foi substituída por fig_margem.py -> fig_margem_deteccao_v2.png
print("ok")

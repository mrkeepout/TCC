"""Figura: margem de detecção por intensidade de ataque (cenário de alta utilização).
Margem = maior score do detector no PIOR dos 3 pulsos / limiar de alarme (p99 das janelas benignas).
1 painel por detector; barras = largura da janela de agregação j."""
import os, numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
from matplotlib.ticker import FixedLocator, FixedFormatter, NullLocator
HERE=os.path.dirname(os.path.abspath(__file__)); OUT=os.path.join(HERE,"..","out","alta")
R=pd.read_csv(f"{OUT}/custo_qos.csv"); DT=pd.read_csv(f"{OUT}/deteccao.csv")
SURF="#fcfcfb"; INK="#0b0b0b"; INK2="#52514e"; GRID="#e4e3df"
C={10:"#2a78d6",20:"#eb6834"}                      # categórico validado (slots 1 e 2)
order=list(R.rodada)
share=DT[(DT.det=="1d")&(DT.j==10)].groupby("rodada").frac_ataque.mean().reindex(order)
esc={"---":"não escala","SS-":"escala em 2/3","SSS":"escala em 3/3"}
ticks=[f"{c} conexões\n{s:.0%} do tráfego\n{esc[e]}" for c,s,e in zip(R.conns,share,R.escalou_pulsos)]
plt.rcParams.update({"font.size":10,"font.family":"DejaVu Sans","axes.edgecolor":INK2,"axes.labelcolor":INK2,
                     "xtick.color":INK2,"ytick.color":INK2,"text.color":INK})
fig,axes=plt.subplots(1,2,figsize=(13,5.2),sharey=True,facecolor=SURF)
x=np.arange(len(order)); w=0.36; Y0=0.7
for ax,(det,nome) in zip(axes,[("1d","Detector 1D — contagem de requisições lentas"),
                               ("maha","Detector Mahalanobis — 5 features por janela")]):
    ax.set_facecolor(SURF)
    ax.axhspan(Y0,1,color="#ece9e4",lw=0,zorder=0)
    ax.text((len(order)-1)/2,0.84,"abaixo do limiar de alarme: o detector não dispara",ha="center",va="center",fontsize=9,color=INK2,zorder=1)
    ax.axhline(1,color=INK,lw=1.4,zorder=3)
    for k,(j,dx) in enumerate([(10,-w/2-0.01),(20,w/2+0.01)]):
        m=DT[(DT.det==det)&(DT.j==j)].groupby("rodada").margem.min().reindex(order).values
        ax.bar(x+dx,m-1,w,bottom=1,color=C[j],edgecolor=SURF,linewidth=1.5,zorder=2,label=f"janela j = {j} s")
        for xi,v in zip(x+dx,m):
            ax.text(xi,v*1.07,f"{v:.1f}×".replace(".",","),ha="center",va="bottom",fontsize=8.5,color=INK)
    ax.set_yscale("log"); ax.set_ylim(Y0,60)
    ax.yaxis.set_major_locator(FixedLocator([1,2,5,10,20,50])); ax.yaxis.set_major_formatter(FixedFormatter(["1× = limiar","2×","5×","10×","20×","50×"]))
    ax.yaxis.set_minor_locator(NullLocator())
    ax.grid(axis="y",color=GRID,lw=.8,zorder=0); ax.set_axisbelow(True)
    for s in ("top","right"): ax.spines[s].set_visible(False)
    ax.set_xticks(x); ax.set_xticklabels(ticks,fontsize=8.5)
    ax.set_title(nome,fontsize=10.5,weight="bold",loc="left",color=INK)
axes[0].set_ylabel("quantas vezes o pior pulso passa do limiar")
axes[0].legend(loc="upper left",frameon=False,fontsize=9)
fig.suptitle("Quanto mais fraco o ataque, mais perto do limiar de alarme",fontsize=13,weight="bold",x=.01,ha="left",y=.995)
fig.text(.01,.935,"Cenário de alta utilização (49 clientes, scale-up 32), 1 atacante slowloris, 3 pulsos por rodada. "
         "No piso do EDoS (5–10 conexões) a margem cai para 1–3×.",fontsize=9.5,color=INK2)
fig.text(.01,.01,"Margem = maior score do detector no pior dos 3 pulsos ÷ limiar (percentil 99 das janelas das 4 rodadas benignas). "
         "Falso alarme nas benignas: 8–17% por trecho de 60 s — margens perto de 1× não se distinguem de ruído.",fontsize=8,color=INK2)
fig.tight_layout(rect=[0,.04,1,.925]); fig.savefig(f"{OUT}/fig_margem_deteccao_v2.png",dpi=160,facecolor=SURF)
print("ok")

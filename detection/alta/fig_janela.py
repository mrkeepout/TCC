"""Opção B — a 'janela de evasão': onde o ataque passa a custar vs. onde passa a aparecer.
Dois painéis, mesmo eixo x (intensidade do ataque).
 Painel 1: tempo de máquina pago (replica-segundos) / sem-ataque  -> 1x = não custa nada.
 Painel 2: score do detector / limiar de alarme                   -> 1x = indistinguível do normal.
A mensagem é visual: as duas curvas saem de 1x na MESMA intensidade (~10 conexões)."""
import os, numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
HERE=os.path.dirname(os.path.abspath(__file__)); D=os.path.join(HERE,"..","data","alta"); OUT=os.path.join(HERE,"..","out","alta")
BEN=["ben12","ben13","ben14","ben15"]; ATK=[("c5",5),("c10",10),("c15",15),("c25",25),("c40",40)]
def rep_seconds(d,T=180):
    e=pd.read_csv(f"{D}/{d}/edos_cost.csv"); t=(e.timestamp-e.timestamp.iloc[0]).values
    dt=np.diff(np.r_[0,t]); alive=(e.warming+e.active+e.draining).values
    return float(alive[t<=T].dot(dt[t<=T]))
base=np.mean([rep_seconds(b) for b in BEN])                 # ~180 replica-s (1 réplica)
conns=np.array([c for _,c in ATK])
cost_x=np.array([rep_seconds(d)/base for d,_ in ATK])       # x vezes o normal
DT=pd.read_csv(f"{OUT}/deteccao.csv")
det_x=DT[(DT.det=="1d")&(DT.j==10)].groupby("rodada").margem.min().reindex([d for d,_ in ATK]).values

SURF="#fcfcfb"; INK="#0b0b0b"; INK2="#52514e"; GRID="#e7e6e2"
BLUE="#2a78d6"; ORANGE="#eb6834"; BAND="#f3d9a4"
plt.rcParams.update({"font.family":"DejaVu Sans","axes.edgecolor":INK2,"xtick.color":INK2,"ytick.color":INK2,"text.color":INK})
fig,(a1,a2)=plt.subplots(2,1,figsize=(10.5,8.4),sharex=True,facecolor=SURF)

# zona de transição comum (onde as duas curvas cruzam o "1x")
Z0,Z1=5,10
def panel(ax,y,color,titulo,ylab,ref_txt,below_txt):
    ax.set_facecolor(SURF)
    ax.axvspan(Z0,Z1,color=BAND,alpha=.55,lw=0,zorder=0)
    ax.axhspan(0,1,color="#eeece7",lw=0,zorder=0)
    ax.axhline(1,color=INK,lw=1.3,zorder=2)
    ax.text(41.5,1,ref_txt,ha="right",va="bottom",fontsize=9,color=INK,zorder=3)
    ax.text(41.5,0.55,below_txt,ha="right",va="center",fontsize=9,color=INK2,zorder=3)
    ax.plot(conns,y,"-o",color=color,lw=2.4,ms=9,mec=SURF,mew=1.5,zorder=4)
    for xi,yi in zip(conns,y):
        ax.annotate(f"{yi:.1f}×".replace(".",","),(xi,yi),textcoords="offset points",
                    xytext=(0,12),ha="center",fontsize=9.5,color=INK,zorder=5,weight="bold")
    ax.set_ylim(0,max(y.max(),1)*1.18); ax.set_ylabel(ylab,fontsize=10.5,color=INK2)
    ax.set_title(titulo,fontsize=12,weight="bold",loc="left",color=INK,pad=8)
    ax.grid(axis="y",color=GRID,lw=.8,zorder=0); ax.set_axisbelow(True)
    for s in ("top","right"): ax.spines[s].set_visible(False)

panel(a1,cost_x,BLUE,"1.  O quanto o ataque infla a conta do dono do serviço",
      "tempo de máquina pago\n(× o normal)","1× = o que você pagaria sem ataque","abaixo: não custa nada")
panel(a2,det_x,ORANGE,"2.  O quanto o ataque se destaca para o detector",
      "score do ataque ÷ limiar de alarme\n(× acima do limiar)","1× = no limite do tráfego normal","abaixo: o detector não dispara")

a2.set_xlabel("intensidade do ataque  —  conexões abertas por 1 atacante",fontsize=10.5,color=INK2)
a2.set_xticks(conns); a2.set_xticklabels([str(c) for c in conns])
a2.set_xlim(2,43)
# rótulo da zona
a1.text(7.5,a1.get_ylim()[1]*0.93,"única faixa\nde evasão\npossível",ha="center",va="top",fontsize=9,color="#8a6d1f",weight="bold")

fig.suptitle("O ataque passa a custar e a aparecer quase na mesma intensidade",fontsize=15,weight="bold",x=.012,ha="left",y=.99)
fig.text(.012,.95,"Abaixo de ~10 conexões o ataque é fraco demais para ligar uma máquina nova (não custa)\n"
         "e fraco demais para sair do ruído (não aparece). Acima, ele faz as duas coisas juntas —\n"
         "a faixa amarela em que ele custaria sem ser visto é estreitíssima.",
         fontsize=10,color=INK2,va="top")
fig.text(.012,.028,"Cenário de alta utilização (49 clientes; o autoscaler liga uma máquina a partir de 32 conexões). 1 atacante slowloris, ataque pulsado (yoyo), 3 pulsos por rodada.\n"
         "Painel 2: detector por contagem de requisições lentas, janela de 10 s; limiar = percentil 99 do tráfego benigno. Uma rodada por intensidade.",
         fontsize=8,color=INK2,va="top")
fig.tight_layout(rect=[0,.055,1,.9])
fig.savefig(f"{OUT}/fig_janela_evasao_v2.png",dpi=160,facecolor=SURF)
print("custo×:",dict(zip(conns,cost_x.round(2)))); print("detecção×:",dict(zip(conns,det_x.round(1)))); print("ok")

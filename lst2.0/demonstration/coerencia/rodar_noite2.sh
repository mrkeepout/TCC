#!/usr/bin/env bash
# Noite 2 do trabalho paralelo (mimetico): duas perguntas, em sequencia.
#
# 1) PICO LEGITIMO no cenario C: 3 benignas com N_PICO_C clientes (padrao 40,
#    o dobro da frota normal). Se o D2 de volume alarmar nelas como alarma no
#    mimetico, ele nao separa ataque de crescimento organico (flash crowd).
# 2) TAMANHO REAL (item 2 do artigo): replica padrao (W=150, gatilho 75),
#    120 clientes legitimos, rede /23. 3 benignas + grade mimetica reescalada
#    (GRADE_R) x 3 seeds, e por fim um pico legitimo real (N_PICO_R clientes).
#    Limite pratico: ~150-170 containers ao mesmo tempo (CPU de 12 nucleos,
#    estimado pelas rodadas de 15/12), por isso a maior rodada tem 120+45.
#
# Checagem de seguranca: depois da 1a rodada grande (mimetico-r-benigna-s1) le
# host_cpu_pct/host_mem_pct; se o p90 de CPU passar de CPU_MAX (padrao 90%),
# PARA antes da grade (medicoes ficariam distorcidas pela maquina saturada).
#
# Retomavel (rodadas prontas sao puladas). Lancar UMA vez como root:
#   sudo bash -c 'nohup setsid bash .../coerencia/rodar_noite2.sh > .../rodadas/rodar_noite2.out 2>&1 </dev/null &'
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
export PYDASH_SOURCE_DIR="${PYDASH_SOURCE_DIR:-/home/mrkeepout/pydash}"
export PYDASH_MEDIA_DIR="${PYDASH_MEDIA_DIR:-/home/mrkeepout/dash-content}"
N_PICO_C="${N_PICO_C:-40}"
N_PICO_R="${N_PICO_R:-160}"
GRADE_R="${GRADE_R:-30:1:1.0 45:1:1.0 20:2:1.0 15:3:1.0}"
CPU_MAX="${CPU_MAX:-90}"
LOG="$DEMO/rodadas/rodar_noite2.log"
mkdir -p "$DEMO/rodadas"
say() { echo "$(date '+%d/%m %H:%M:%S') $*" | tee -a "$LOG"; }

while docker ps --format '{{.Names}}' 2>/dev/null | grep -qE '^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$'; do
  say "containers de experimento no ar; esperando"; sleep 60
done
free -g | tee -a "$LOG"; nproc | tee -a "$LOG"

say "== 1/3: pico legitimo cenario C ($N_PICO_C clientes, 3 benignas)"
CENARIO=C N_CLIENTES="$N_PICO_C" GRADE="" PREFIXO="pico-c-n$N_PICO_C" \
  bash "$HERE/varredura_mimetico.sh" >> "$LOG" 2>&1
say "   fim 1/3 (rc=$?)"

say "== 2/3: tamanho real (W=150, 120 clientes): benigna s1 e checagem de CPU"
CENARIO=R N_CLIENTES=120 GRADE="" SEEDS="1" PREFIXO=mimetico-r \
  bash "$HERE/varredura_mimetico.sh" >> "$LOG" 2>&1
d="$(ls -1dt "$DEMO"/rodadas/mimetico-r-benigna-s1_* 2>/dev/null | head -n1)"
p90=$(python3 - "$d/edos_cost.csv" <<'PYEOF' 2>/dev/null
import csv, sys
v = sorted(float(r['host_cpu_pct']) for r in csv.DictReader(open(sys.argv[1])) if r.get('host_cpu_pct'))
m = sorted(float(r['host_mem_pct']) for r in csv.DictReader(open(sys.argv[1])) if r.get('host_mem_pct'))
print(f"{v[int(.9*len(v))]:.0f} {max(v):.0f} {max(m):.0f}")
PYEOF
)
say "   benigna real s1: cpu p90/max e mem max (%) = ${p90:-?}"
if [ -z "$p90" ] || [ "${p90%% *}" -gt "$CPU_MAX" ]; then
  say "PARADO: CPU p90 acima de ${CPU_MAX}% (ou sem medida) com so 120 clientes; grade real cancelada."
  exit 4
fi

say "== 2/3: grade real ($GRADE_R) x seeds 1-3"
CENARIO=R N_CLIENTES=120 GRADE="$GRADE_R" PREFIXO=mimetico-r \
  bash "$HERE/varredura_mimetico.sh" >> "$LOG" 2>&1
say "   fim 2/3 (rc=$?)"

say "== 3/3: pico legitimo real ($N_PICO_R clientes, 3 benignas)"
CENARIO=R N_CLIENTES="$N_PICO_R" GRADE="" PREFIXO="pico-r-n$N_PICO_R" \
  bash "$HERE/varredura_mimetico.sh" >> "$LOG" 2>&1
say "== noite 2 concluida (rc=$?)"

#!/usr/bin/env bash
# Teste inicial do trabalho paralelo (mimetico + tamanho real), ~1 h:
#   1) teste curto do mimetico no cenario C: 1 benigna + 1 ataque (20 origens x 1 sessao);
#   2) benigna de 15 min com N_REAL clientes e replica padrao (W=150), para
#      medir RAM/CPU do host (host_mem_pct/host_cpu_pct no edos_cost.csv),
#      a carga benigna real e testar a rede /23 pela primeira vez.
# Uso (WSL, root): sudo env PYDASH_SOURCE_DIR=... PYDASH_MEDIA_DIR=... bash teste_inicial.sh
# Log resumido: rodadas/teste_inicial.log
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-python3}"
OVR="$DEMO/.edos_overrides.py"
N_REAL="${N_REAL:-120}"
DUR="${DUR:-900}"
LOG="$DEMO/rodadas/teste_inicial.log"
mkdir -p "$DEMO/rodadas"
say() { echo "$(date '+%d/%m %H:%M:%S') $*" | tee -a "$LOG"; }

say "== 1/2: teste curto do mimetico (cenario C, 20 origens x 1 sessao)"
GRADE="20:1:1.0" SEEDS="1" bash "$HERE/varredura_mimetico.sh" >>"$LOG" 2>&1
say "   fim da etapa 1 (rc=$?)"

say "== 2/2: benigna com $N_REAL clientes, W=150"
nome="real-benigna-n$N_REAL-s1"
r=$(( N_REAL - 1 )); mixed=$(( r / 2 )); brow=$(( (r - mixed) / 2 )); mail=$(( r - mixed - brow ))
[ -e "$OVR" ] && { say "ERRO: $OVR ja existe"; exit 1; }
cat > "$OVR" <<PY
EXPERIMENT_NAME = '$nome'
SEED = 1
NUM_ATTACKERS = 0
EXPERIMENT_DURATION = $DUR
FLEET = [
    {'profile': 'mixed',    'count': $mixed},
    {'profile': 'browsing', 'count': $brow},
    {'profile': 'mailing',  'count': $mail},
    {'profile': 'pydash',   'count': 1},
]
PYDASH_ENABLED = True
CLIENT_BW_MBIT = 120
PY
trap 'rm -f "$OVR"' EXIT
(cd "$DEMO" && "$PY" edos.py --gui-overrides) >>"$LOG" 2>&1
rm -f "$OVR"; trap - EXIT
docker ps -aq --filter name='^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$' | xargs -r docker rm -f >/dev/null
d="$(ls -1dt "$DEMO"/rodadas/"$nome"_* 2>/dev/null | head -n1)"
say "   pasta: $d"
if [ -n "$d" ] && [ -f "$d/edos_cost.csv" ]; then
  "$PY" - "$d/edos_cost.csv" <<'PYEOF' | tee -a "$LOG"
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
def col(k):
    return [float(r[k]) for r in rows if r.get(k) not in (None, '')]
for k in ('active_conns', 'billed', 'host_cpu_pct', 'host_mem_pct'):
    v = col(k)
    if v:
        s = sorted(v)
        print(f"   {k}: media {sum(v)/len(v):.1f}  p90 {s[int(.9*len(s))]:.1f}  max {max(v):.1f}")
PYEOF
fi
say "== teste inicial concluido"

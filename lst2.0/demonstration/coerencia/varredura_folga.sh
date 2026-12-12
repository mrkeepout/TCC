#!/usr/bin/env bash
# Cenário de FOLGA PEQUENA para o joelho detecção × dano (seção de limites de
# furtividade). Na varredura padrão a carga benigna fica em ~2,5 % do limiar de
# scale-out (≈1,9 conexão contra 75 por réplica), uma folga H ≈ 73 conexões que
# favorece o detector. Em produção o target tracking deixa a métrica "at or just
# below the target value" (AWS EC2 Auto Scaling, target tracking). Aqui a folga
# encolhe pelos dois lados, sem inventar limiar:
#   - frota benigna maior (N_CLIENTES, mesma proporção da varredura da matriz);
#   - réplica menor: Apache com MaxRequestWorkers = W (REPLICA_MAX_WORKERS), o
#     equivalente a uma instância com menos RAM (Apache perf-tuning), e o limiar
#     MEDIDO de novo pelo edos_benchmark.py com esse W (75 % do joelho).
#
# Três etapas (WSL, root; mesmas variáveis do pyDash da varredura_dt.sh):
#   N_CLIENTES=20 sudo env ... bash varredura_folga.sh medir     # 1 benigna, mede C_b
#   W=12 sudo env ... bash varredura_folga.sh bench               # limiar da réplica W
#   W=12 N_CLIENTES=20 sudo env ... bash varredura_folga.sh rodar # benignas s1-3 + ataques
#   W=12 N_CLIENTES=20 bash varredura_folga.sh plano              # só lista
# "medir" imprime a carga benigna por datapoint de 60 s (o que o autoscaler vê)
# e sugere W. "rodar" usa flows/benchmark_w<W>.json e chama a varredura_dt.sh
# com EIXO=conns e PREFIXO=folga-w<W>-n<N>.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-python3}"
OVR="$DEMO/.edos_overrides.py"
N_CLIENTES="${N_CLIENTES:-20}"
W="${W:-}"
# utilização benigna alvo (C_b / limiar) usada só para SUGERIR W
U_ALVO="${U_ALVO:-0.7}"
# conexões POR ATACANTE (2 atacantes): densa perto da folga esperada (poucas conexões)
CONNS="${CONNS:-1 2 4 6 10 20 50}"
SEEDS="${SEEDS:-1 2 3}"
DUR="${DUR:-900}"

frota() {  # imprime o bloco FLEET para N_CLIENTES (1 pyDash + resto ~2:1:1)
  local r=$(( N_CLIENTES - 1 )); local mixed=$(( r / 2 )); local brow=$(( (r - mixed) / 2 ))
  local mail=$(( r - mixed - brow ))
  cat <<PY
FLEET = [
    {'profile': 'mixed',    'count': $mixed},
    {'profile': 'browsing', 'count': $brow},
    {'profile': 'mailing',  'count': $mail},
    {'profile': 'pydash',   'count': 1},
]
PYDASH_ENABLED = True
CLIENT_BW_MBIT = 120
PY
}

carga_benigna() {  # $1 pasta da rodada: C_b por datapoint de 60 s
  "$PY" - "$1" <<'PYEOF'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1] + '/edos_cost.csv')))
t0 = float(rows[0]['timestamp'])
b = {}
for r in rows:
    b.setdefault(int((float(r['timestamp']) - t0) // 60), []).append(float(r['active_conns']))
av = [sum(v) / len(v) for _, v in sorted(b.items())][1:-1]   # bordas parciais fora
s = sorted(av)
print(f"C_b por datapoint de 60 s: média {sum(av)/len(av):.2f}  p90 {s[int(.9*len(s))]:.2f}  "
      f"máx {max(av):.2f}  ({len(av)} datapoints)")
print(f"MAXCB={max(av):.4f}")
PYEOF
}

case "${1:-}" in
  medir)
    nome="folga-medir-n$N_CLIENTES-s1"
    [ -e "$OVR" ] && { echo "ERRO: $OVR já existe (GUI aberta?)"; exit 1; }
    { echo "EXPERIMENT_NAME = '$nome'"; echo "SEED = 1"; echo "NUM_ATTACKERS = 0"
      echo "EXPERIMENT_DURATION = $DUR"; frota; } > "$OVR"
    trap 'rm -f "$OVR"' EXIT
    (cd "$DEMO" && "$PY" edos.py --gui-overrides) || true
    rm -f "$OVR"; trap - EXIT
    docker ps -aq --filter name='^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$' | xargs -r docker rm -f >/dev/null
    d="$(ls -1dt "$DEMO"/rodadas/"$nome"_* | head -n1)"
    out="$(carga_benigna "$d")"; echo "$out" | grep -v '^MAXCB='
    maxcb="$(echo "$out" | sed -n 's/^MAXCB=//p')"
    "$PY" - "$maxcb" "$U_ALVO" <<'PYEOF'
import math, sys
maxcb, u = float(sys.argv[1]), float(sys.argv[2])
alvo = max(2, math.ceil(maxcb / u))           # limiar desejado
w = max(2, math.ceil(alvo / 0.75))             # o benchmark recomenda 75 % do joelho
print(f"Para utilização ~{u:.0%} no pico benigno: limiar ~{alvo} -> tente W={w}.")
print("O joelho medido pode ficar acima de W (fila de keep-alive); confira no bench.")
PYEOF
    ;;
  bench)
    [ -n "$W" ] || { echo "defina W"; exit 1; }
    [ -e "$OVR" ] && { echo "ERRO: $OVR já existe"; exit 1; }
    hi=$(( 4 * W ))
    lv="$("$PY" -c "import sys; w=int(sys.argv[1]); print(sorted({max(1,round(w*f)) for f in (.25,.5,.75,1,1.25,1.5,2,2.5,3,4)}))" "$W")"
    { echo "REPLICA_MAX_WORKERS = $W"; echo "BENCH_LEVELS = $lv"; } > "$OVR"
    trap 'rm -f "$OVR"' EXIT
    (cd "$DEMO" && "$PY" edos_benchmark.py --gui-overrides)
    rm -f "$OVR"; trap - EXIT
    echo "-> $DEMO/flows/benchmark_w$W.json (níveis até $hi)"
    ;;
  rodar|plano)
    [ -n "$W" ] || { echo "defina W"; exit 1; }
    bj="$DEMO/flows/benchmark_w$W.json"
    if [ "$1" = rodar ] && [ ! -f "$bj" ]; then echo "falta $bj: rode a etapa bench"; exit 1; fi
    extra="$(mktemp)"; trap 'rm -f "$extra"' EXIT
    { frota; echo "REPLICA_MAX_WORKERS = $W"
      if [ -f "$bj" ]; then
        "$PY" - "$bj" <<'PYEOF'
import json, sys
rec = json.load(open(sys.argv[1]))['recommended']
print(f"SCALE_UP_CONN = {int(rec['SCALE_UP_CONN'])}")
print(f"SCALE_DOWN_CONN = {int(rec['SCALE_DOWN_CONN'])}")
print(f"SCALE_THRESHOLDS_SOURCE = 'measured: {sys.argv[1]}'")
PYEOF
      fi; } > "$extra"
    echo "--- override extra:"; cat "$extra"; echo "---"
    EIXO=conns CONNS="$CONNS" SEEDS="$SEEDS" DUR="$DUR" PREFIXO="folga-w$W-n$N_CLIENTES" \
      EXTRA_OVR="$extra" bash "$HERE/varredura_dt.sh" $([ "$1" = plano ] && echo plano)
    ;;
  *) sed -n 2,22p "$0"; exit 1 ;;
esac

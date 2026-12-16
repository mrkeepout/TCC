#!/usr/bin/env bash
# Retomada da campanha depois do travamento de memoria (15/12 ~22 h): a grade
# de tamanho real com ate 3 replicas W=150 + 120 clientes estourou os 24 GB do
# WSL. Ordem nova: etapas leves (cenario C) primeiro, grade real por ultimo com
# MAX_REPLICAS=2 (tamanho maximo do grupo e escolha do operador no ASG da AWS)
# (sem trava automatica de memoria: acompanhar host_mem_pct na 1a rodada real).
#   3) slowloris espalhado, cenario C (pareado com mimetico-c)
#   4) Yo-Yo multiciclo (DUR=4680): benignas, mimetico 20x1, slowloris 2x4
#   2') grade real mimetico-r2 (MAX_REPLICAS=2), benignas mimetico-r ja feitas
#       servem de par so se o pool benigno nao passou de 2 replicas (ficou em 1).
# Retomavel. Lancar como root (regra NOPASSWD):
#   setsid sudo /usr/bin/bash .../coerencia/rodar_campanha_b.sh > ~/rodar_campanha_b.out 2>&1 < /dev/null &
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
export PYDASH_SOURCE_DIR="${PYDASH_SOURCE_DIR:-/home/mrkeepout/pydash}"
export PYDASH_MEDIA_DIR="${PYDASH_MEDIA_DIR:-/home/mrkeepout/dash-content}"
GRADE_R="${GRADE_R:-30:1:1.0 45:1:1.0 20:2:1.0 15:3:1.0}"
LOG="$DEMO/rodadas/rodar_campanha.log"
mkdir -p "$DEMO/rodadas"
say() { echo "$(date '+%d/%m %H:%M:%S') $*" | tee -a "$LOG"; }
V="$HERE/varredura_mimetico.sh"
# limpa rodada interrompida pelo travamento (override residual e containers)
rm -f "$DEMO/.edos_overrides.py"
docker ps -aq --filter name='^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$' | xargs -r docker rm -f >/dev/null 2>&1
free -g | tee -a "$LOG"

say "== B/3: slowloris espalhado, cenario C"
CENARIO=C ATAQUE=slowloris PREFIXO=slowesp-c PREFIXO_BEN=mimetico-c bash "$V" >> "$LOG" 2>&1
say "   fim (rc=$?)"
say "== B/4: Yo-Yo multiciclo (DUR=4680), cenario C"
CENARIO=C DUR=4680 PREFIXO=yoyo2c-c GRADE="20:1:1.0" bash "$V" >> "$LOG" 2>&1
CENARIO=C DUR=4680 ATAQUE=slowloris PREFIXO=yoyo2c-slow-c PREFIXO_BEN=yoyo2c-c \
  GRADE="2:4:1.0" bash "$V" >> "$LOG" 2>&1
say "   fim (rc=$?)"
say "== B/2: grade real com MAX_REPLICAS=2 ($GRADE_R)"
CENARIO=R N_CLIENTES=120 MAX_REPLICAS=2 GRADE="$GRADE_R" PREFIXO=mimetico-r2 \
  PREFIXO_BEN=mimetico-r bash "$V" >> "$LOG" 2>&1
say "== campanha B concluida (rc=$?)"

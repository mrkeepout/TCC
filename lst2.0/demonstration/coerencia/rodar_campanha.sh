#!/usr/bin/env bash
# Campanha completa do trabalho paralelo (decisao do Gabriel 15/12: "tudo, 1->2->3->4").
#   1+2) rodar_noite2.sh: pico legitimo C (40 clientes), tamanho real R
#        (W=150, 120 clientes, grade mimetica, trava de CPU) e pico real (160).
#   3)   slowloris ESPALHADO no cenario C, mesma grade do mimetico, pareado com
#        as benignas mimetico-c ja feitas (mesma config e seeds): 18 rodadas.
#   4)   Yo-Yo MULTICICLO (2 ciclos = 4680 s, ~78 min): 3 benignas, mimetico
#        20x1 (o canto que fura o D3) e slowloris 2x4 (o canto lucrativo do
#        artigo), seeds 1-3: 9 rodadas longas.
# Total estimado ~26 h. Retomavel: rodadas prontas sao puladas; se uma etapa
# falhar, a seguinte roda mesmo assim (rc fica no log).
# Lancar UMA vez como root:
#   sudo bash -c 'nohup setsid bash .../coerencia/rodar_campanha.sh > .../rodadas/rodar_campanha.out 2>&1 </dev/null &'
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
export PYDASH_SOURCE_DIR="${PYDASH_SOURCE_DIR:-/home/mrkeepout/pydash}"
export PYDASH_MEDIA_DIR="${PYDASH_MEDIA_DIR:-/home/mrkeepout/dash-content}"
LOG="$DEMO/rodadas/rodar_campanha.log"
mkdir -p "$DEMO/rodadas"
say() { echo "$(date '+%d/%m %H:%M:%S') $*" | tee -a "$LOG"; }
V="$HERE/varredura_mimetico.sh"

say "== campanha: etapas 1+2 (rodar_noite2.sh)"
bash "$HERE/rodar_noite2.sh" >> "$LOG" 2>&1
say "   fim 1+2 (rc=$?)"

say "== etapa 3: slowloris espalhado, cenario C"
CENARIO=C ATAQUE=slowloris PREFIXO=slowesp-c PREFIXO_BEN=mimetico-c bash "$V" >> "$LOG" 2>&1
say "   fim 3 (rc=$?)"

say "== etapa 4: Yo-Yo multiciclo (DUR=4680), cenario C"
CENARIO=C DUR=4680 PREFIXO=yoyo2c-c GRADE="20:1:1.0" bash "$V" >> "$LOG" 2>&1
say "   mimetico 20x1 (rc=$?)"
CENARIO=C DUR=4680 ATAQUE=slowloris PREFIXO=yoyo2c-slow-c PREFIXO_BEN=yoyo2c-c \
  GRADE="2:4:1.0" bash "$V" >> "$LOG" 2>&1
say "== campanha concluida (rc=$?)"

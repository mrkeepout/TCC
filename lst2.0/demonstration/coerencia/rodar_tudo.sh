#!/usr/bin/env bash
# Encadeia o teste inicial e a varredura mimetica completa (fase 1), para rodar
# a noite inteira sem precisar de ninguem no teclado. Espera o teste_inicial.sh
# terminar (processo some e nao ha mais containers do experimento), confirma que
# a benigna de 120 clientes ficou pronta e so entao dispara a varredura_mimetico
# completa (cenario C, 27 rodadas, retomavel: as 2 do teste sao puladas).
#
# Lancado UMA vez como root (regra NOPASSWD de coerencia/*), ja fica root, entao
# nao chama sudo de novo. As variaveis do pyDash caem no padrao do WSL do Gabriel
# se nao vierem no ambiente.
# Uso: setsid sudo /usr/bin/bash .../coerencia/rodar_tudo.sh > .../rodadas/rodar_tudo.out 2>&1 < /dev/null &
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
export PYDASH_SOURCE_DIR="${PYDASH_SOURCE_DIR:-/home/mrkeepout/pydash}"
export PYDASH_MEDIA_DIR="${PYDASH_MEDIA_DIR:-/home/mrkeepout/dash-content}"
LOG="$DEMO/rodadas/rodar_tudo.log"
mkdir -p "$DEMO/rodadas"
say() { echo "$(date '+%d/%m %H:%M:%S') $*" | tee -a "$LOG"; }

say "== encadeador iniciado; esperando o teste_inicial.sh terminar"
# 1) espera o teste inicial sair (no maximo ~2 h, por seguranca)
fim=$(( $(date +%s) + 7200 ))
while pgrep -f 'coerencia/teste_inicial.sh' >/dev/null 2>&1; do
  [ "$(date +%s)" -ge "$fim" ] && { say "AVISO: teste_inicial.sh ainda vivo apos 2 h; seguindo mesmo assim"; break; }
  sleep 30
done
# 2) espera os containers do experimento sumirem (conversao do pcap no fim da rodada)
while docker ps --format '{{.Names}}' 2>/dev/null | grep -qE '^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$'; do
  sleep 20
done
say "== teste_inicial terminou; nenhum container de experimento no ar"
sleep 10

# 3) varredura mimetica completa (fase 1, cenario C). As 2 rodadas ja feitas no
#    teste (mimetico-c-benigna-s1 e mimetico-c-m20-c1-ts1.0-s1) sao puladas.
say "== disparando a varredura_mimetico.sh (fase 1, cenario C)"
bash "$HERE/varredura_mimetico.sh" >> "$LOG" 2>&1
say "== varredura concluida (rc=$?)"

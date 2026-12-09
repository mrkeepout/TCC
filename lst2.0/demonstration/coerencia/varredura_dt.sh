#!/usr/bin/env bash
# Varredura Δt × j para a figura detecção × furtividade (decidida em 09/12:
# 7 valores de Δt (1-24 s, ver DTS) × 5 seeds + 5 benignas, 15 min cada, ~13 h de máquina).
#
# Δt = SLOW_INTERVAL (slowhttptest -i). A janela j do detector NÃO precisa de
# rodada: é calculada depois pelo detection/furtividade/montar_dados.py.
# Cada rodada é idêntica à S2 do smoke test, mudando só SEED e SLOW_INTERVAL;
# a benigna de mesma seed é o par do NCO/EAF daquela rodada.
#
# Retomável: rodada com edos_metrics.json pronto é pulada. Pode interromper
# (CTRL+C entre rodadas) e chamar de novo.
#
# Uso (WSL, root, depois do smoke test passar):
#   export PYDASH_SOURCE_DIR=... PYDASH_MEDIA_DIR=...
#   sudo -E bash lst2.0/demonstration/coerencia/varredura_dt.sh            # tudo
#   DTS="1 2 4" SEEDS="1 2" sudo -E bash .../varredura_dt.sh                # um pedaço
#   sudo -E bash .../varredura_dt.sh plano                                  # só lista
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-python3}"
OVR="$DEMO/.edos_overrides.py"
# Valores ao redor do timeout de cabeçalho do Apache (mod_reqtimeout padrão:
# header=20-40,MinRate=500), medido no smoke test: conexões do atacante morrem
# em ~21 s (mediana) a ~41 s (p90). Acima de 20 s o 2º envio nunca chega.
DTS="${DTS:-1 2 4 8 12 16 24}"
SEEDS="${SEEDS:-1 2 3 4 5}"
DUR="${DUR:-900}"
# Espaço livre mínimo (GB) antes de cada rodada. Abaixo disso a varredura PARA
# (sem disco o tshark corta a captura e a rodada sai incompleta sem erro).
MIN_LIVRE_GB="${MIN_LIVRE_GB:-15}"

pronta() { ls -1d "$DEMO"/rodadas/"$1"_*/edos_metrics.json >/dev/null 2>&1; }  # _invalidas/ fica fora
pasta()  { ls -1dt "$DEMO"/rodadas/"$1"_* 2>/dev/null | head -n1; }

override() {  # $1 nome  $2 seed  $3 atacantes  $4 dt
  cat > "$OVR" <<PY
EXPERIMENT_NAME = '$1'
SEED = $2
NUM_ATTACKERS = $3
ATTACK_MODE = 'yoyo'
SLOW_TEST = 'slowloris'
SLOW_INTERVAL = $4
PULSE_ON = 720
PULSE_OFF = 1620
FLEET = [
    {'profile': 'mixed',    'count': 2},
    {'profile': 'browsing', 'count': 1},
    {'profile': 'mailing',  'count': 1},
    {'profile': 'pydash',   'count': 1},
]
PYDASH_ENABLED = True
CLIENT_BW_MBIT = 120
EXPERIMENT_DURATION = $DUR
PY
}

livre_gb() { df -P -BG "$DEMO" | awk 'NR==2 {gsub("G","",$4); print $4}'; }

rodar() {  # $1 nome  $2 seed  $3 atacantes  $4 dt
  if pronta "$1"; then echo "-- $1 já feita, pulando"; return; fi
  if [ "$(livre_gb)" -lt "$MIN_LIVRE_GB" ]; then
    echo "PARADO: só $(livre_gb) GB livres (mínimo $MIN_LIVRE_GB). Libere espaço e rode de novo:"
    echo "        as rodadas prontas são puladas."
    exit 3
  fi
  [ -e "$OVR" ] && { echo "ERRO: $OVR já existe (GUI aberta?)"; exit 1; }
  override "$@"; trap 'rm -f "$OVR"' EXIT
  echo "== $1 ($(date '+%d/%m %H:%M'))"
  (cd "$DEMO" && "$PY" edos.py --gui-overrides) || true
  rm -f "$OVR"; trap - EXIT
  docker ps -aq --filter name='^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$' | xargs -r docker rm -f >/dev/null
  # Rodada que saiu incompleta (captura cortada, erro na montagem, disco cheio)
  # vai para rodadas/_invalidas/ e é refeita na próxima chamada.
  local d; d="$(pasta "$1")"
  if [ -n "$d" ] && { [ ! -f "$d/edos_metrics.json" ] || \
       grep -qE "CAPTURA INCOMPLETA|\[EDoS\] ERRO|No space left" "$d/logs/edos.log" 2>/dev/null; }; then
    mkdir -p "$DEMO/rodadas/_invalidas"; mv "$d" "$DEMO/rodadas/_invalidas/"
    echo "AVISO: $1 incompleta, movida para rodadas/_invalidas/ (será refeita)"
    if [ "$(livre_gb)" -lt "$MIN_LIVRE_GB" ]; then
      echo "PARADO: disco com $(livre_gb) GB livres."; exit 3
    fi
  fi
  echo "   $(livre_gb) GB livres; $(du -sh "$d" 2>/dev/null | cut -f1) usados por $1"
}

plano() {
  for s in $SEEDS; do echo "varredura-benigna-s$s"; done
  for s in $SEEDS; do for dt in $DTS; do echo "varredura-dt$dt-s$s"; done; done
}

if [ "${1:-}" = "plano" ]; then
  n=$(plano | wc -l); echo "$n rodadas de ${DUR}s (~$((n * (DUR + 300) / 3600)) h com conversão)"; plano; exit 0
fi

# 1) benignas primeiro (servem de par e de limiar)
for s in $SEEDS; do rodar "varredura-benigna-s$s" "$s" 0 3; done
# 2) ataques, seed por seed (interromper no meio deixa seeds completas)
for s in $SEEDS; do
  for dt in $DTS; do
    nome="varredura-dt$dt-s$s"
    rodar "$nome" "$s" 2 "$dt"
    b="$(pasta "varredura-benigna-s$s")"; a="$(pasta "$nome")"
    if [ -n "$b" ] && [ -n "$a" ] && [ ! -f "$a/edos_metrics_pareado.json" ]; then
      (cd "$DEMO" && "$PY" edos_metrics.py --run-dir "$a" --baseline "$b" \
          --out "$a/edos_metrics_pareado.json" >/dev/null) || echo "AVISO: métricas pareadas de $nome falharam"
    fi
  done
done
echo "== Varredura concluída. Próximo passo:"
echo "python3 detection/furtividade/montar_dados.py --benignas $DEMO/rodadas/varredura-benigna-s* \\"
echo "    --ataques $DEMO/rodadas/varredura-dt* --eixo SLOW_INTERVAL"

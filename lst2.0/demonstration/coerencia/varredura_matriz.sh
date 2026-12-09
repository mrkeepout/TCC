#!/usr/bin/env bash
# Matriz da campanha extensiva (a mesma do relatório do Jefferson) no testbed real:
#   N_clientes {5,10,20} × N_atacantes {1,2,4,8} × conexões/atacante {5,15,30}
#   + 1 benigna por N_clientes  = 39 rodadas por seed.
#
# Diferenças em relação ao run_extensive_campaign.py dele (para ser defensável):
# - custo vem do ASG/NLB real do testbed (edos_cost.csv), não de autoscaler
#   simulado; por isso a rodada dura DUR s (padrão 540): o scale-out real só
#   acontece depois de 3 períodos de 60 s acima do limiar;
# - mesmo SLOW_RATE=2 e SLOW_INTERVAL=5 que ele usou; ataque contínuo
#   (ATTACK_MODE sustained), como na campanha dele;
# - clientes no perfil misto do testbed, escalados mantendo a proporção da frota
#   do smoke test (1 pyDash + o resto em mixed:browsing:mailing ~ 2:1:1);
# - limiar do detector leave-one-run-out (feito depois, no montar_matriz.py):
#   precisa de >= 2 benignas por N_clientes, então rode >= 2 seeds, ou
#   BENIGNAS_EXTRA=1 para gravar uma 2ª benigna por N_clientes na mesma seed.
#
# Retomável: rodada com edos_metrics.json pronto é pulada.
#
# Uso (WSL, root):
#   sudo env PYDASH_SOURCE_DIR=... PYDASH_MEDIA_DIR=... bash .../varredura_matriz.sh plano
#   sudo env PYDASH_SOURCE_DIR=... PYDASH_MEDIA_DIR=... bash .../varredura_matriz.sh
#   CLIENTES="5" SEEDS="1" ...   # um pedaço
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-python3}"
OVR="$DEMO/.edos_overrides.py"
CLIENTES="${CLIENTES:-5 10 20}"
ATACANTES="${ATACANTES:-1 2 4 8}"
CONNS="${CONNS:-5 15 30}"
SEEDS="${SEEDS:-1}"
BENIGNAS_EXTRA="${BENIGNAS_EXTRA:-1}"
DUR="${DUR:-540}"
MIN_LIVRE_GB="${MIN_LIVRE_GB:-15}"

pronta() { ls -1d "$DEMO"/rodadas/"$1"_*/edos_metrics.json >/dev/null 2>&1; }
pasta()  { ls -1dt "$DEMO"/rodadas/"$1"_* 2>/dev/null | head -n1; }
livre_gb() { df -P -BG "$DEMO" | awk 'NR==2 {gsub("G","",$4); print $4}'; }

override() {  # $1 nome $2 seed $3 clientes $4 atacantes $5 conns
  # 1 pyDash + o resto ~2:1:1 (mixed:browsing:mailing), como a frota do smoke:
  # 5 -> 2/1/1, 10 -> 4/2/3, 20 -> 9/5/5
  local r=$(( $3 - 1 )); local mixed=$(( r / 2 )); local brow=$(( (r - mixed) / 2 ))
  local mail=$(( r - mixed - brow ))
  cat > "$OVR" <<PY
EXPERIMENT_NAME = '$1'
SEED = $2
NUM_ATTACKERS = $4
ATTACK_MODE = 'sustained'
SLOW_TEST = 'slowloris'
SLOW_CONNS = $5
SLOW_RATE = 2
SLOW_INTERVAL = 5
FLEET = [
    {'profile': 'mixed',    'count': $mixed},
    {'profile': 'browsing', 'count': $brow},
    {'profile': 'mailing',  'count': $mail},
    {'profile': 'pydash',   'count': 1},
]
PYDASH_ENABLED = True
CLIENT_BW_MBIT = 120
EXPERIMENT_DURATION = $DUR
PY
}

rodar() {  # $1 nome $2 seed $3 clientes $4 atacantes $5 conns
  if pronta "$1"; then echo "-- $1 já feita, pulando"; return; fi
  if [ "$(livre_gb)" -lt "$MIN_LIVRE_GB" ]; then
    echo "PARADO: só $(livre_gb) GB livres (mínimo $MIN_LIVRE_GB). Libere espaço e rode de novo."
    exit 3
  fi
  [ -e "$OVR" ] && { echo "ERRO: $OVR já existe (GUI aberta?)"; exit 1; }
  override "$@"; trap 'rm -f "$OVR"' EXIT
  echo "== $1 ($(date '+%d/%m %H:%M'))"
  (cd "$DEMO" && "$PY" edos.py --gui-overrides </dev/null) || true
  rm -f "$OVR"; trap - EXIT
  docker ps -aq --filter name='^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$' | xargs -r docker rm -f >/dev/null
  local d; d="$(pasta "$1")"
  if [ -n "$d" ] && { [ ! -f "$d/edos_metrics.json" ] || \
       grep -qE "CAPTURA INCOMPLETA|\[EDoS\] ERRO|No space left" "$d/logs/edos.log" 2>/dev/null; }; then
    mkdir -p "$DEMO/rodadas/_invalidas"; mv "$d" "$DEMO/rodadas/_invalidas/"
    echo "AVISO: $1 incompleta, movida para rodadas/_invalidas/ (será refeita)"
  fi
}

benignas() {  # $1 seed: nomes das benignas
  for c in $CLIENTES; do
    echo "matriz-c$c-a0-k0-s$1 $c"
    [ "$BENIGNAS_EXTRA" = 1 ] && echo "matriz-c$c-a0-k0-s$1b $c"
  done
  return 0
}

plano() {
  for s in $SEEDS; do
    benignas "$s" | cut -d' ' -f1
    for c in $CLIENTES; do for a in $ATACANTES; do for k in $CONNS; do
      echo "matriz-c$c-a$a-k$k-s$s"; done; done; done
  done
}

if [ "${1:-}" = "plano" ]; then
  n=$(plano | wc -l)
  echo "$n rodadas de ${DUR}s (~$((n * (DUR + 300) / 3600)) h com conversão)"; plano; exit 0
fi

for s in $SEEDS; do
  while read -r nome c; do
    sd="$s"; [[ "$nome" == *b ]] && sd=$((s + 100))   # 2ª benigna = outra seed
    rodar "$nome" "$sd" "$c" 0 0
  done < <(benignas "$s")
  for c in $CLIENTES; do
    b="$(pasta "matriz-c$c-a0-k0-s$s")"
    for a in $ATACANTES; do for k in $CONNS; do
      nome="matriz-c$c-a$a-k$k-s$s"
      rodar "$nome" "$s" "$c" "$a" "$k"
      x="$(pasta "$nome")"
      if [ -n "$b" ] && [ -n "$x" ] && [ ! -f "$x/edos_metrics_pareado.json" ]; then
        (cd "$DEMO" && "$PY" edos_metrics.py --run-dir "$x" --baseline "$b" \
            --out "$x/edos_metrics_pareado.json" >/dev/null </dev/null) \
          || echo "AVISO: métricas pareadas de $nome falharam"
      fi
    done; done
  done
done
echo "== Matriz concluída. Próximo passo (na raiz do repo):"
echo "cd detection/furtividade && python3 montar_matriz.py \\"
echo "    --benignas $DEMO/rodadas/matriz-c*-a0-* --ataques \$(ls -d $DEMO/rodadas/matriz-c*-a[1-9]*) \\"
echo "    --saida out/matriz_campanha.csv && python3 plot_vale_evasao.py out/matriz_campanha.csv"

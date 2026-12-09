#!/usr/bin/env bash
# Smoke test de coerência (antes das rodadas grandes).
#   S0: testes unitários (sem Docker)
#   S1: benigna 15 min com pyDash e 120 Mbit/s
#   S2: yo-yo curto 15 min, mesma seed/frota
#   depois: edos_metrics da S2 pareado com a S1 e checar_coerencia.py nas duas
#
# Uso (no WSL, na raiz do repo, branch com estas correções):
#   export PYDASH_SOURCE_DIR=/caminho/para/pydash
#   export PYDASH_MEDIA_DIR=/caminho/para/conteudo-dash
#   sudo -E bash lst2.0/demonstration/coerencia/rodar_smoke.sh          # S0+S1+S2
#   sudo -E bash lst2.0/demonstration/coerencia/rodar_smoke.sh s1       # só a S1
#   sudo -E bash lst2.0/demonstration/coerencia/rodar_smoke.sh checar   # só confere
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-python3}"
OVR="$DEMO/.edos_overrides.py"
ETAPA="${1:-tudo}"

latest() {  # pasta mais recente de rodadas/<prefixo>_*
  ls -1dt "$DEMO"/rodadas/"$1"_* 2>/dev/null | head -n1
}

s0() {
  echo "== S0: testes unitários"
  (cd "$DEMO" && "$PY" -m pytest -q test_edos_labeling.py test_edos_metrics.py \
      test_edos_autoscaler.py test_pydash_runner.py test_client_profiles.py)
  echo "== S0: estado do git"
  git -C "$DEMO" rev-parse --abbrev-ref HEAD
  git -C "$DEMO" rev-parse HEAD
  if [ -n "$(git -C "$DEMO" status --porcelain --untracked-files=no)" ]; then
    echo "ATENÇÃO: há alterações não commitadas; o manifesto vai marcar git_dirty=true"
  fi
  [ -n "${PYDASH_SOURCE_DIR:-}" ] && [ -n "${PYDASH_MEDIA_DIR:-}" ] || {
    echo "ERRO: exporte PYDASH_SOURCE_DIR e PYDASH_MEDIA_DIR (e rode com sudo -E)"; exit 1; }
  if [ -f "$DEMO/flows/benchmark.json" ]; then
    echo "Limiares do autoscaler: medidos (flows/benchmark.json)"
  else
    echo "ATENÇÃO: sem flows/benchmark.json; limiares do autoscaler = placeholders 50/10"
  fi
}

rodar() {  # $1 = arquivo de override
  [ -e "$OVR" ] && { echo "ERRO: $OVR já existe (GUI aberta?). Feche a GUI e apague-o."; exit 1; }
  cp "$HERE/$1" "$OVR"
  trap 'rm -f "$OVR"' EXIT
  echo "== Rodando $1 ($(date '+%H:%M'))"
  (cd "$DEMO" && "$PY" edos.py --gui-overrides) || true
  rm -f "$OVR"; trap - EXIT
  # garante que não sobrou nada da topologia antes da próxima rodada
  docker ps -aq --filter name='^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$' | xargs -r docker rm -f >/dev/null
}

checar() {
  S1="$(latest smoke-s1-benigna)"; S2="$(latest smoke-s2-yoyo)"
  [ -n "$S1" ] || { echo "ERRO: nenhuma rodada smoke-s1-benigna em rodadas/"; exit 1; }
  echo "== Métricas da S2 pareadas com a S1"
  if [ -n "$S2" ]; then
    (cd "$DEMO" && "$PY" edos_metrics.py --run-dir "$S2" --baseline "$S1" \
        --out "$S2/edos_metrics_pareado.json") || true
  fi
  echo "== Conferência"
  "$PY" "$HERE/checar_coerencia.py" --benigna "$S1" ${S2:+--ataque "$S2"} \
      --saida "$DEMO/rodadas/smoke_coerencia_$(date +%Y%m%d_%H%M%S).md"
}

case "$ETAPA" in
  s0) s0 ;;
  s1) rodar s1_benigna.py ;;
  s2) rodar s2_yoyo.py ;;
  checar) checar ;;
  tudo) s0; rodar s1_benigna.py; rodar s2_yoyo.py; checar ;;
  *) echo "etapa desconhecida: $ETAPA (s0|s1|s2|checar|tudo)"; exit 2 ;;
esac

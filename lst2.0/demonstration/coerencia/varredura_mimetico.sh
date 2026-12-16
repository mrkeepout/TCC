#!/usr/bin/env bash
# Varredura do ATACANTE MIMETICO (exploratoria; trabalho futuro do artigo).
#
# Pergunta: espalhando o ataque por M origens, cada uma com C sessoes que
# reusam o gerador benigno (SLOW_TEST='mimic', edos_attack/mimic_attacker.py),
# existe uma faixa em que o custo sobe (NCO > 0) e D1, D2 e D3 ficam abaixo do
# limiar? D3 cai por construcao quando C fica abaixo do p99 benigno de conexoes
# simultaneas por IP; D1/D2 so podem separar por volume, nao por forma.
#
# Cenario padrao = cenario C (folga pequena: W=7, N=20, limiar de
# flows/benchmark_w7.json), onde poucas conexoes extras ja escalam. CENARIO=A
# usa a replica padrao (W=150) e a frota de 5 clientes da varredura A.
#
# Grade: GRADE = lista "M:C:TS" (origens : sessoes por origem : think-scale).
# Projeto do atacante barato-e-distribuido (decidido com o Gabriel 15/12):
#   - minimizar IPs: encher cada origem ate ~o limite do D3 (p99 benigno de
#     conexoes/IP = 5 no cenario C), em vez de 1 sessao por IP;
#   - carga so o suficiente para cruzar o gatilho (passar vira DoS e a conta cai);
#   - cada sessao e um usuario benigno fiel (TS=1), sem degradar (defensavel).
# A grade padrao conta a historia em 3 partes, todas TS=1:
#   (a) borda do gatilho, 1 sessao/IP: 10, 20, 40 origens;
#   (b) empacotamento: ~20 sessoes com 1, 4 e 5 sessoes/IP (20x1, 5x4, 4x5) ->
#       mesma carga, menos IPs conforme sobe C, tudo <= limite do D3;
#   (c) borda do D3: 3x8 (8 sessoes/IP, acima do p99 5) -> o D3 volta a disparar.
# A analise (analise_mimetico.py) mede os DOIS custos: sobrecusto da vitima (NCO)
# e custo do atacante (banda dos IPs atacantes + conexao-hora) -> fator de
# amplificacao (EAF), alem de D1/D2/D3.
#
# Uso (WSL, root, mesmas variaveis do pyDash das outras varreduras):
#   sudo env PYDASH_SOURCE_DIR=... PYDASH_MEDIA_DIR=... bash varredura_mimetico.sh
#   bash varredura_mimetico.sh plano
#   GRADE="20:2:0.25 40:2:0.25" SEEDS="1" sudo env ... bash varredura_mimetico.sh
# Retomavel: rodada com edos_metrics.json pronto e pulada.
# Sem set -e: a varredura trata os erros na mao (|| echo, _invalidas, checagem
# de disco com exit 3). Com set -e, um comando auxiliar que retorna != 0 (um
# `ls | head` sem casar sob pipefail, p.ex.) derrubava a noite inteira.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
PY="${PYTHON:-python3}"
# Padroes do WSL do Gabriel, caso o lancamento nao passe as variaveis (a regra
# NOPASSWD casa `bash .../coerencia/*`, entao nao da pra usar `env` na frente).
export PYDASH_SOURCE_DIR="${PYDASH_SOURCE_DIR:-/home/mrkeepout/pydash}"
export PYDASH_MEDIA_DIR="${PYDASH_MEDIA_DIR:-/home/mrkeepout/dash-content}"
OVR="$DEMO/.edos_overrides.py"
CENARIO="${CENARIO:-C}"
GRADE="${GRADE-10:1:1.0 20:1:1.0 40:1:1.0 5:4:1.0 4:5:1.0 3:8:1.0}"
SEEDS="${SEEDS:-1 2 3}"
DUR="${DUR:-900}"
MIN_LIVRE_GB="${MIN_LIVRE_GB:-15}"
PREFIXO="${PREFIXO:-mimetico-$(echo "$CENARIO" | tr A-Z a-z)}"
# ATAQUE=slowloris troca o mimetico pelo slowloris (slowhttptest) na MESMA grade:
#   M origens x C conexoes lentas por origem (SLOW_CONNS=C); o token ts fica so
#   para manter o nome compativel com o agregador. Comparacao dos 3 cantos.
ATAQUE="${ATAQUE:-mimic}"
# PREFIXO_BEN: prefixo das benignas usadas no par do NCO (padrao = PREFIXO).
# Apontar para benignas ja feitas com a MESMA config/seed evita refaze-las,
# p.ex. ATAQUE=slowloris PREFIXO=slowesp-c PREFIXO_BEN=mimetico-c.
PREFIXO_BEN="${PREFIXO_BEN:-$PREFIXO}"
# N_CLIENTES muda o tamanho da frota legitima (C: padrao 20; R: padrao 120).
# Pico legitimo (flash crowd), so benignas com mais clientes:
#   N_CLIENTES=40 GRADE="" PREFIXO=pico-c-n40 bash varredura_mimetico.sh

cenario() {  # bloco de config do cenario (frota, replica, limiar)
  if [ "$CENARIO" = "C" ]; then
    local bj="$DEMO/flows/benchmark_w7.json"
    frota "${N_CLIENTES:-20}"
    echo "REPLICA_MAX_WORKERS = 7"
    if [ -f "$bj" ]; then
      "$PY" - "$bj" <<'PYEOF'
import json, sys
rec = json.load(open(sys.argv[1]))['recommended']
print(f"SCALE_UP_CONN = {int(rec['SCALE_UP_CONN'])}")
print(f"SCALE_DOWN_CONN = {int(rec['SCALE_DOWN_CONN'])}")
print(f"SCALE_THRESHOLDS_SOURCE = 'measured: {sys.argv[1]}'")
PYEOF
    else
      echo "AVISO: $bj nao existe (rode varredura_folga.sh bench com W=7)" >&2
    fi
  elif [ "$CENARIO" = "R" ]; then
    # Tamanho real (item 2): replica padrao (W=150, gatilho padrao 75 do
    # benchmark), N_CLIENTES legitimos (padrao 120), rede /23.
    frota "${N_CLIENTES:-120}"
  else
    cat <<PY
FLEET = [
    {'profile': 'mixed',    'count': 2},
    {'profile': 'browsing', 'count': 1},
    {'profile': 'mailing',  'count': 1},
    {'profile': 'pydash',   'count': 1},
]
PY
  fi
}

frota() {  # $1 = N clientes; mesma proporcao do cenario C (9/5/5/1 em 20) + 1 pyDash
  local n=$1 r mixed brow mail
  r=$(( n - 1 )); mixed=$(( (r * 9 + 9) / 19 )); brow=$(( (r - mixed) / 2 )); mail=$(( r - mixed - brow ))
  cat <<PY
FLEET = [
    {'profile': 'mixed',    'count': $mixed},
    {'profile': 'browsing', 'count': $brow},
    {'profile': 'mailing',  'count': $mail},
    {'profile': 'pydash',   'count': 1},
]
PY
}

override() {  # $1 nome  $2 seed  $3 origens  $4 sessoes/origem  $5 think-scale
  { cat <<PY
EXPERIMENT_NAME = '$1'
SEED = $2
NUM_ATTACKERS = $3
ATTACK_MODE = 'yoyo'
$(if [ "$ATAQUE" = slowloris ]; then
    printf "SLOW_TEST = 'slowloris'\nSLOW_CONNS = %s\n" "$4"
  else
    printf "SLOW_TEST = 'mimic'\nMIMIC_CONNS = %s\nMIMIC_PROFILE = 'mixed'\nMIMIC_THINK_SCALE = %s\n" "$4" "$5"
  fi)
PULSE_ON = 720
PULSE_OFF = 1620
PYDASH_ENABLED = True
CLIENT_BW_MBIT = 120
EXPERIMENT_DURATION = $DUR
PY
    [ -n "${MAX_REPLICAS:-}" ] && echo "MAX_REPLICAS = $MAX_REPLICAS"
    cenario; } > "$OVR"
}

pronta() { ls -1d "$DEMO"/rodadas/"$1"_*/edos_metrics.json >/dev/null 2>&1; }
pasta()  { ls -1dt "$DEMO"/rodadas/"$1"_* 2>/dev/null | head -n1; }
livre_gb() { df -P -BG "$DEMO" | awk 'NR==2 {gsub("G","",$4); print $4}'; }
# A pasta da rodada troca o ponto do think-scale por traco (EXPERIMENT_NAME
# 'ts1.0' vira a pasta 'ts1-0'). Geramos o nome JA com traco, senao pronta() e
# pasta() (que globam por este nome) nunca casam a pasta -> rodada refeita no
# resume e, pior, o passo de metricas pareadas (pasta "$nome" vazio) nao roda.
nome_atk() { echo "$PREFIXO-m$1-c$2-ts${3//./-}-s$4"; }  # m origens, c sessoes, ts, seed

rodar() {  # $1 nome  $2 seed  $3 origens  $4 c  $5 ts
  if pronta "$1"; then echo "-- $1 ja feita, pulando"; return; fi
  if [ "$(livre_gb)" -lt "$MIN_LIVRE_GB" ]; then
    echo "PARADO: so $(livre_gb) GB livres (minimo $MIN_LIVRE_GB)."; exit 3
  fi
  [ -e "$OVR" ] && { echo "ERRO: $OVR ja existe (GUI aberta?)"; exit 1; }
  override "$@"; trap 'rm -f "$OVR"' EXIT
  echo "== $1 ($(date '+%d/%m %H:%M'))"
  (cd "$DEMO" && "$PY" edos.py --gui-overrides) || true
  rm -f "$OVR"; trap - EXIT
  docker ps -aq --filter name='^(lb|br0|c1|cic|w[0-9]+|l[0-9]+|a[0-9]+)$' | xargs -r docker rm -f >/dev/null
  local d; d="$(pasta "$1")"
  if [ -n "$d" ] && { [ ! -f "$d/edos_metrics.json" ] || \
       grep -qE "CAPTURA INCOMPLETA|\[EDoS\] ERRO|No space left" "$d/logs/edos.log" 2>/dev/null; }; then
    mkdir -p "$DEMO/rodadas/_invalidas"; mv "$d" "$DEMO/rodadas/_invalidas/"
    echo "AVISO: $1 incompleta, movida para rodadas/_invalidas/ (sera refeita)"
  fi
}

plano() {
  for s in $SEEDS; do echo "$PREFIXO_BEN-benigna-s$s"; done
  for s in $SEEDS; do for g in $GRADE; do
    IFS=: read -r m c ts <<<"$g"; nome_atk "$m" "$c" "$ts" "$s"
  done; done
}

if [ "${1:-}" = "plano" ]; then
  n=$(plano | wc -l)
  echo "cenario $CENARIO: $n rodadas de ${DUR}s (~$((n * (DUR + 300) / 3600)) h com conversao)"
  maxm=0; for g in $GRADE; do m=${g%%:*}; [ "$m" -gt "$maxm" ] && maxm=$m; done
  echo "maior rodada: $maxm containers atacantes (limite .103-.254 = 152)"
  plano; exit 0
fi

for g in $GRADE; do m=${g%%:*}
  [ "$m" -le 152 ] || { echo "ERRO: $m origens > 152 (faixa .103-.254)"; exit 1; }
done
# 1) benignas (par do NCO e limiar LOO dos detectores)
for s in $SEEDS; do rodar "$PREFIXO_BEN-benigna-s$s" "$s" 0 1 1.0; done
# 2) ataques, seed por seed
for s in $SEEDS; do
  for g in $GRADE; do
    IFS=: read -r m c ts <<<"$g"; nome="$(nome_atk "$m" "$c" "$ts" "$s")"
    rodar "$nome" "$s" "$m" "$c" "$ts" < /dev/null
    b="$(pasta "$PREFIXO_BEN-benigna-s$s")"; a="$(pasta "$nome")"
    if [ -n "$b" ] && [ -n "$a" ] && [ ! -f "$a/edos_metrics_pareado.json" ]; then
      (cd "$DEMO" && "$PY" edos_metrics.py --run-dir "$a" --baseline "$b" \
          --out "$a/edos_metrics_pareado.json" >/dev/null </dev/null) || echo "AVISO: metricas pareadas de $nome falharam"
    fi
  done
done
echo "== Varredura mimetica concluida ($PREFIXO)."

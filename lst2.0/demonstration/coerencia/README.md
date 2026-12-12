# Smoke test de coerência (antes das rodadas grandes)

Objetivo: duas rodadas curtas, com o código das correções das auditorias, para
confirmar **na prática** que os números passaram a fazer sentido antes de gastar
horas de máquina nas rodadas de ~78 min. Nada aqui muda a superfície de ataque
nem o autoscaler: as rodadas usam o `edos_config.py` como está e só trocam
duração, frota e número de atacantes por um arquivo de override.

| Rodada | O que é | Duração |
|---|---|---|
| S0 | testes unitários + estado do git + variáveis do pyDash | ~1 min |
| S1 | benigna: 2 mixed + 1 browsing + 1 mailing + 1 pyDash, 120 Mbit/s, seed 1337 | 15 min |
| S2 | yo-yo Slowloris, 2 atacantes, mesma frota/seed/duração da S1 | 15 min |

Por que 15 min e não 10: o custo pareado (NCO/EAF) exige a mesma janela nas
duas rodadas, e a S2 precisa de um pulso inteiro (`PULSE_ON = 720 s`) para
mostrar o scale-out 1→2→3 com os tempos da AWS (3 datapoints de 60 s, cooldown
300 s, 150 s de health checks). O scale-in (15 datapoints + 300 s de dreno) não
cabe em 15 min; ele é conferido na 1ª rodada grande.

## Como rodar (WSL, como root)

```bash
cd /home/mrkeepout/TCC && git fetch && git checkout <branch com estas correções>
export PYDASH_SOURCE_DIR=/caminho/para/pydash
export PYDASH_MEDIA_DIR=/caminho/para/conteudo-dash
sudo -E bash lst2.0/demonstration/coerencia/rodar_smoke.sh        # S0 + S1 + S2 + conferência (~32 min)
```

Etapas separadas: `rodar_smoke.sh s0 | s1 | s2 | checar`. Feche a GUI antes
(ela usa o mesmo `.edos_overrides.py`). O script se recusa a rodar se esse
arquivo já existir.

No fim sai `rodadas/smoke_coerencia_<data>.md` com cada item marcado
OK / AVISO / FALHA. **Qualquer FALHA bloqueia as rodadas grandes.**

## O que é conferido (e por quê)

Tudo é recalculado do zero a partir dos arquivos da rodada, sem confiar no
`edos_metrics.json`, e depois comparado com ele.

**Achado 1: captura duplicada (dedup)**
- mediana de flags SYN por conexão TCP em `final_report_conn.csv` = **2**
  (SYN + SYN-ACK). Se der 4, cada pacote foi gravado duas vezes;
- `capture.duplicated_capture_suspected = false` no `edos_metrics.json`;
- todas as conexões têm o VIP numa ponta (saltos LB↔réplica descartados);
- os fluxos cobrem ≥ 95 % da duração (captura não morreu no meio).

**Achado 2: EAF somava a coluna errada**
- bytes do atacante recalculados por `Total Length of Fwd/Bwd Packet`, só
  fluxos com o VIP e que começam na janela aparada, **iguais** (±1 %) ao
  `attacker_bytes` do `edos_metrics`;
- o mesmo total pela coluna antiga (`Fwd Bytes/Bulk Avg`) é mostrado ao lado,
  para registrar a diferença;
- EAF pareado (S2 − S1) recalculado à mão = `paired.EAF_cost_per_MB`, e
  `paired.warnings` vazio (mesma seed, frota, duração, limiares, commit).

**Achado 3: lb.log não era coletado**
- `logs/lb_lb.log` existe e não tem `Too many open files`, `accept failed`
  nem `no backend in the pool`.

**Demais itens**
- artefatos: `pydash_l5/pydash_segments.csv` com linhas, um `qos_l*.csv` por
  cliente HTTP, `attack_events_a*.csv` por atacante, pcaps;
- manifesto: `git_dirty = false`, overrides aplicados, `CLIENT_BW_MBIT = 120`,
  buffer do pyDash 20 s, limiares do autoscaler **medidos** (aviso se ainda
  forem os placeholders 50/10: rode `edos_benchmark.py` antes da campanha);
- banda: `tc` aplicado em todos os clientes e vazão p99 do pyDash ≤ 120 Mbit/s;
- benigna: autoscaler **não** escala (senão o baseline do NCO fica
  contaminado), sucesso HTTP ≥ 99 %, nenhum segmento do pyDash com falha,
  buffer nunca passa de 20 s;
- ataque: escala até ≥ 2 réplicas; 1º scale-out 180–300 s após o 1º pulso;
  warming→active ≈ 150 s; pulso real ≈ `PULSE_ON`; fases tiradas dos
  `attack_events` (não do relógio teórico); slowhttptest sem saídas precoces.

## Testes do próprio checador

```bash
python3 -m pytest -q lst2.0/demonstration/coerencia/test_checar_coerencia.py
```

Monta um par S1/S2 sintético, roda o `edos_metrics` de verdade e confere que o
checador aprova o par coerente e reprova captura duplicada e lb.log ausente.

## Depois do smoke test: varredura Δt × j

Decidida em 09/12: 7 valores de Δt (`SLOW_INTERVAL` = 1, 2, 4, 8, 12, 16, 24 s, ao
redor do timeout de cabeçalho de 20 s do Apache medido no smoke test)
× 5 seeds + 5 benignas (seeds 1–5), 15 min cada, ~13 h de máquina. Cada rodada
é a S2 mudando só seed e Δt; a benigna de mesma seed é o par do NCO/EAF. A
janela j do detector não precisa de rodada (é calculada depois).

```bash
python3 detection/furtividade/medir_iat.py lst2.0/demonstration/rodadas/smoke-s1-benigna_* \
    lst2.0/demonstration/rodadas/smoke-s2-yoyo_*      # centra os Δt (IAT benigno, timeout do servidor)
sudo -E bash lst2.0/demonstration/coerencia/varredura_dt.sh plano   # lista as 40 rodadas
sudo -E bash lst2.0/demonstration/coerencia/varredura_dt.sh         # roda (retomável)
DTS="1 2 4 8 15 30 60" SEEDS="1 2" sudo -E bash .../varredura_dt.sh  # só um pedaço (ex.: 1ª noite)
```

### Resultado da varredura Δt (09/12) e varredura por nº de conexões

Com 2 atacantes × 200 conexões a detecção foi 100% em todo Δt e toda janela j
(seeds 1–3): o Apache derruba a conexão de cabeçalho em ~20 s
(`mod_reqtimeout` padrão), então Δt não muda o tráfego observado, e o volume
de conexões domina. O eixo de furtividade que importa é o nº de conexões.
`EIXO=conns` varre `SLOW_CONNS` com Δt fixo (`DT_FIXO`, padrão 3 s) e
reaproveita as benignas `varredura-benigna-s<seed>` já feitas:

```bash
EIXO=conns SEEDS="1 2 3" sudo -E bash lst2.0/demonstration/coerencia/varredura_dt.sh plano
EIXO=conns SEEDS="1 2 3" sudo -E bash lst2.0/demonstration/coerencia/varredura_dt.sh
python3 detection/furtividade/montar_dados.py \
    --benignas lst2.0/demonstration/rodadas/varredura-benigna-s* \
    --ataques lst2.0/demonstration/rodadas/varredura-c[0-9]* --eixo SLOW_CONNS
```

### Joelho detecção × dano: folga até o scale-out

O ataque só gera custo se mantiver, por 3 datapoints de 60 s, conexões acima da
**folga** H = limiar de scale-out − carga benigna. Na varredura padrão a carga
benigna é ~1,9 conexão por datapoint e o limiar é 75 (benchmark), então
H ≈ 73. A grade da varredura por conexões fica densa perto de H/2 por atacante:

```bash
EIXO=conns CONNS="10 20 30 40 50 75 100 200" SEEDS="1 2 3" sudo -E bash .../varredura_dt.sh
```

`varredura_folga.sh` monta o cenário de folga pequena (benigna perto do alvo,
como o target tracking deixa em produção): frota maior (`N_CLIENTES`) e réplica
menor (`REPLICA_MAX_WORKERS` = W no Apache, limiar medido de novo pelo
`edos_benchmark.py`, que grava `flows/benchmark_w<W>.json`). Etapas `medir`
(mede a carga benigna e sugere W), `bench` e `rodar`; rodadas
`folga-w<W>-n<N>-*`.

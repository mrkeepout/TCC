# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Visão geral

TCC (UnB) sobre ataques **EDoS** (*Economic Denial of Sustainability*) low-and-slow, construído sobre um fork do **LST 2.0** (testbed SDN em contêineres Docker). O testbed ganhou elasticidade (autoscaler) e medição de custo; o ataque (slowhttptest) força scale-up e o dano é medido em custo de nuvem, não em indisponibilidade. A documentação e os commits são em português; comentários de código são majoritariamente em inglês. Commits seguem o estilo `tipo(escopo): descrição` (ex.: `feat(pydash): ...`, `fix(autoscaler): ...`).

Três áreas de código:

- `lst2.0/demonstration/` — o experimento EDoS (orquestrador, autoscaler, LB, clientes, atacante, GUI). É onde está quase todo o trabalho.
- `detection/` — detector de anomalia offline sobre os CSVs gerados pelo testbed (treino só no benigno).
- `infraestrutura/ataques/slow_attacks.py` — Slowloris/RUDY didáticos e isolados (classe base `SlowAttack`), fora do testbed.

`lst2.0/src/` é o núcleo herdado do LST (Node/Host/Switch/Controller). **Atenção:** `demonstration/` tem suas próprias cópias de `node.py`, `switch.py`, `cicflowmeter.py`, `host.py` etc., e elas já divergem de `src/`. O `edos.py` importa as cópias de `demonstration/` — altere essas.

## Comandos

Tudo do experimento roda a partir de `lst2.0/demonstration/` e exige **root** (cria namespaces, veths, iptables e contêineres):

```bash
cd lst2.0/demonstration
sudo python3 edos_gui.py          # GUI Flask em :5000 (configura, roda, mostra resultados)
sudo python3 edos.py              # experimento direto, com os padrões de edos_config.py; CTRL+C uma vez = teardown + relatórios
sudo python3 edos_benchmark.py    # capacidade de 1 réplica -> flows/benchmark.json + SCALE_UP/DOWN_CONN sugeridos
python3 plot_edos.py              # pós-run: flows/edos_plot.png
python3 edos_metrics.py           # pós-run: flows/edos_metrics.json (NCO / EAF / W_yoyo + QoS + HRF)
```

Com pyDash, o `sudo` descarta variáveis de ambiente: use `sudo -E` ou `sudo PYDASH_SOURCE_DIR=... PYDASH_MEDIA_DIR=... python3 edos.py`.

Testes (offline, sem Docker/rede; pytest não está instalado por padrão — `pip install pytest`). Rodar de dentro de `lst2.0/demonstration/`, pois os imports são relativos a essa pasta:

```bash
cd lst2.0/demonstration
python3 -m pytest                                   # todos (test_*.py)
python3 -m pytest test_pydash_runner.py             # um arquivo
python3 -m pytest test_client_profiles.py -k mixed  # um teste específico
python3 test_client_profiles.py                     # também roda sem pytest
```

`lst2.0/test/test.py` é um script manual do LST original (sobe contêineres), não um teste unitário.

Detector:

```bash
python3 detection/edos_detect.py            # espera CSVs em detection/data/ (não versionados)
python3 detection/calibracao/calib.py       # scripts de calibração; rodam de qualquer pasta
```

Instalação das dependências do testbed: `cd lst2.0/src && sudo ./dependencies.sh` (Docker, OVS, pip).

## Arquitetura do experimento EDoS

Topologia numa única /24 (`192.168.100.0/24`) atrás do switch OVS `br0`, com controlador Ryu `c1`:

- `lb` (VIP `.10:80`) — `loadbalancer/lb.py`, proxy TCP round-robin que **relê o arquivo de backends a cada nova conexão**. O autoscaler escala só reescrevendo esse arquivo (`docker cp` de `loadbalancer/backends.txt`).
- `w1..wK` (`.21+`) — réplicas Apache (imagem `:web`).
- `l1..lM` (`.51–.99`) — clientes benignos; `a1..aN` (`.103–.254`) — atacantes. Esses intervalos (definidos em `edos_config.py`: `client_ip`, `attacker_ip`) **são o ground truth da rotulagem** em `edos_labeling.py` e são usados pelo detector e pelas métricas HRF. Mudar os IPs quebra o rótulo.

Fluxo de um run (`edos.py`): arquiva artefatos anteriores → cria bridge/controlador/LB → `Autoscaler` (thread em `edos_autoscaler.py`) provisiona a réplica inicial → health-check do VIP → captura (tshark/pcap rotacionado) → clientes e atacantes → no SIGINT/fim: encerra clientes, coleta `qos_l*.csv`/pyDash/HRF **antes** do teardown, converte pcap com CICFlowMeter, deduplica e rotula (`edos_labeling.py`), grava `run_manifest.json`.

Pontos não óbvios:

- **Código que roda dentro dos contêineres** é copiado no momento do run (`copyLocalToContainer` ou `docker cp`): `client_profiles.py` nos clientes, `edos_attack/edos_attacker.py` nos atacantes, `loadbalancer/lb.py` + `http_request_filtering.py` no LB. Não há rebuild de imagem; as imagens são as pré-construídas `alexandremitsurukaihara/lst2.0:*`. Exceção: `docker/pydash_client/Dockerfile` é construído sob demanda.
- **Configuração:** `edos_config.py` é a fonte única dos parâmetros. A GUI escreve `.edos_overrides.py` (gitignored) com os valores alterados, e `edos_config.py` faz `exec` desse arquivo no fim do import. Ao rodar `edos.py` direto, um override esquecido de um crash da GUI ainda é aplicado. A GUI roda com `use_reloader=False` justamente por escrever esse `.py`.
- **Escala por conexões, não CPU:** o autoscaler conta conexões estabelecidas no `lb` (`ss`), porque o slowloris não consome CPU. Ciclo de vida das réplicas: warming (cobrada, fora do pool) → active → draining. Invariantes corrigidos em bugs anteriores: réplicas em warmup contam como capacidade no scale-up; no scale-down cancela primeiro a réplica mais nova ainda aquecendo e **nunca drena a última ativa**.
- **Custo:** `PRICING_PROFILES` (AWS/Azure/GCP, cada número com fonte em `sources`) com compute + LCU do ALB + banda e quantum mínimo de cobrança. `COST_PER_REPLICA_SEC` é legado.
- **Modo yoyo:** `PULSE_ON ≥ WARMUP_SECONDS` e `PULSE_OFF ≥ SCALE_DOWN_TICKS·TICK + DRAIN_TIMEOUT`, senão degenera em `sustained`. O atacante relança o slowhttptest até o fim do ON, porque o `mod_reqtimeout` do Apache derruba as conexões lentas em ~20s.
- **Captura:** só a borda cliente↔LB entra no dataset (o hop LB↔réplica é descartado por dedup). O rótulo checa os dois extremos do fluxo porque a rotação do pcap corta conexões e o CICFlowMeter inverte Src/Dst. `checkCaptureCoverage` avisa se os fluxos cobrem menos de 95% do run.
- **Clientes benignos** (`client_profiles.py`): perfis `browsing`/`mailing`/`printing`/`mixed` num motor tipo SURGE (Template Method), declarados em `FLEET`; todos rodam com `--duration 0` e são encerrados juntos no teardown (encerramento escalonado gerava falsos alarmes no detector). `legit_client.py` é legado.
- **Opcionais, desligados por padrão:** `HRF_ENABLED` (observador shadow em `http_request_filtering.py`, embutido no `lb`; não bloqueia tráfego; a allowlist padrão coincide com a faixa benigna, logo as métricas HRF são limite superior otimista) e `PYDASH_ENABLED` (player DASH via `pydash_runner.py`, que aplica patches numa cópia temporária do checkout do pyDash e falha se as linhas esperadas não existirem).
- `cidds.py`, `cids.py`, `automation/`, `docker/*_server` são do cenário original CIDDS do LST, não do EDoS.

Saídas ficam em `lst2.0/demonstration/flows/` (gitignored): `edos_cost.csv` (linha do tempo por tick), `final_report.csv` (fluxos rotulados), `run_manifest.json`, `qos_l*.csv`, `hrf_events.jsonl`, `pydash_lN/`.

## Detector (`detection/`)

Treina **só em tráfego benigno**; nenhum dado de ataque entra no treino nem no limiar. Dois níveis: por fluxo (Mahalanobis com Ledoit-Wolf, corte χ² 99%, só fluxos com destino `VIP:80`) e por janela (contagem de requisições lentas `Bytes/s < 1000`; em `calibracao/`, janelas deslizantes com Mahalanobis de 5 features e limiar no p99 de benignas separadas). `load()` descarta fluxos com duração negativa (bug do CICFlowMeter, ~27%). Os últimos ~60s e os primeiros ~15s de cada rodada têm artefatos e devem ser cortados na análise.

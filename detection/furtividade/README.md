# Detecção × furtividade (figura do quadro, para o artigo)

Dois scripts:

| Script | Faz |
|---|---|
| `montar_dados.py` | lê as pastas `rodadas/` (benignas + ataques), roda o detector por janela e grava uma linha por pulso × detector × janela j |
| `medir_iat.py` | mede o intervalo entre conexões dos clientes legítimos e a vida das conexões do atacante (timeout efetivo do servidor), para centrar os valores de Δt |
| `plot_deteccao_furtividade.py` | desenha a figura: (a) P(detecção por pulso) com FPR fixa × furtividade, uma curva por j; (b) sobrecusto pareado (NCO) no mesmo eixo; (c) opcional, latência do 1º alarme × 1º scale-out |

```bash
python3 montar_dados.py --benignas ../../lst2.0/demonstration/rodadas/benigno-* \
    --ataques ../../lst2.0/demonstration/rodadas/yoyo-* --eixo SLOW_INTERVAL --fpr 0.01
python3 plot_deteccao_furtividade.py --dados out/furtividade/deteccao_furtividade.csv \
    --detector maha --rotulo-x "Intervalo entre envios Δt (s)" --latencia
python3 plot_deteccao_furtividade.py --demo --latencia   # só o layout, carimbado "DADOS SIMULADOS"
```

## O que as branches do Jefferson fazem (lido em 09/12)

`exp-stealth-surface` (`evaluate_real_grid.py`, `generate_stealth_surface.py`) e
`jeffvfa/extensive-campaign` (`evaluate_extensive_campaign.py`):

- **Detecção**: Mahalanobis (Ledoit-Wolf) sobre 4 features por janela de j s,
  passo 2 s: log nº de fluxos, log nº de fluxos lentos (Flow Bytes/s < 1000),
  fração lenta, log da mediana da duração. Uma janela é "de ataque" se tem
  ≥ 1 fluxo de IP de atacante. Taxa de detecção = janelas de ataque acima do
  limiar / janelas de ataque.
- **Limiar**: percentil 95 das janelas benignas **do próprio treino** (FPR
  nominal de 5 %, in-sample). Em `evaluate_real_grid.py` o treino usa os fluxos
  benignos das mesmas rodadas que depois são testadas.
- **Furtividade**: não há uma métrica única. Na superfície, o eixo é Δt (o
  `SLOW_INTERVAL`, intervalo entre envios do slowhttptest, testado em 1, 3, 6,
  12 s) × j. Na campanha extensiva, é nº de atacantes × conexões por atacante,
  e "evasão" = 100 − detecção; `stealth_score_j10` = NCO × evasão.
- **Tempo real**: **não**. É análise offline sobre o `final_report.csv` do
  CICFlowMeter, que só emite um fluxo quando ele termina; as janelas são
  montadas pela hora de **início** do fluxo, já sabendo a duração e os bytes.
  Uma conexão Slowloris aberta por minutos é "vista" no instante em que abriu.
- **Atenção**: `generate_stealth_surface.py` desenha uma superfície a partir de
  uma **fórmula** (vale gaussiano centrado em Δt = 5 s), não de dados; só 5
  pontos são medidos. As rodadas têm 65–70 s, atacantes em .71–.79 (faixa
  antiga; hoje é .103+), autoscaler antigo (cooldown 10 s) e captura
  duplicada. Os números não são reaproveitáveis; o desenho experimental é.

## O que muda aqui

- entrada é o `final_report_conn.csv` (sem duplicação, uma linha por conexão);
- detector igual ao de `detection/calibracao/calib.py` (1D e Mahalanobis, 5
  features, inclui nº de origens), treinado só em benignas;
- limiar no percentil (1 − FPR) de benignas **fora do treino** (leave-one-run-out);
  FPR alvo padrão 1 %, e a FPR medida aparece na figura;
- unidade = **trecho de 60 s** dentro do pulso (`--unidade segmento`, padrão;
  só janelas inteiramente dentro do trecho, então j ≤ 60 s) ou o pulso inteiro
  (`--unidade pulso`); IC de 95 % de Wilson sobre trechos × seeds. A FPR é
  medida nas benignas com trechos do mesmo tamanho;
- `--modo causal` (padrão): a conexão só entra na janela quando termina, que é
  quando um detector real a conheceria. `--modo retrospectivo` reproduz o
  critério da branch do Jefferson, para comparar;
- latência do 1º alarme comparada com o 1º scale-out (o argumento "a réplica já
  foi paga quando o alarme toca").

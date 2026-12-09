#!/usr/bin/env python3
"""Conferência de coerência das rodadas de smoke test (S1 benigna, S2 yo-yo).

Não roda nada no Docker: só lê as pastas rodadas/<nome>_<data>/ e confere, com
números recalculados aqui de forma independente, se os achados das auditorias
estão corrigidos na prática:

  1. dedup: a captura não duplica pacotes (mediana de SYN por conexão TCP = 2);
  2. EAF: os bytes do atacante vêm de 'Total Length of Fwd/Bwd Packet' (e não
     de 'Fwd Bytes/Bulk Avg') e batem com o edos_metrics.json da própria rodada;
  3. coleta: logs/lb_lb.log, pydash_segments.csv, final_report_conn.csv,
     attack_events_a*.csv existem e têm conteúdo;
  e mais: banda de 120 Mbit/s respeitada, autoscaler parado na benigna e
  escalando no pulso, fases reais do ataque, QoS/QoE da benigna limpos.

Cada item sai como OK / AVISO / FALHA, no terminal e num .md.
Só biblioteca padrão (roda no mesmo Python do edos.py).

Uso:
  python3 checar_coerencia.py --benigna rodadas/smoke-s1-benigna_... \
      [--ataque rodadas/smoke-s2-yoyo_...] [--saida relatorio.md]
"""
import argparse
import csv
import glob
import json
import os
import statistics
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

try:
    import edos_labeling as lab
except Exception:          # o checador continua sem o módulo, só perde 1 item
    lab = None

VIP = '192.168.100.10'
CIC_TS = '%d/%m/%Y %I:%M:%S %p'


# ----------------------------------------------------------------- utilidades
class Relatorio:
    def __init__(self):
        self.linhas = []
        self.cont = {'OK': 0, 'AVISO': 0, 'FALHA': 0}

    def secao(self, titulo):
        self.linhas.append(f"\n### {titulo}\n")
        print(f"\n== {titulo}")

    def item(self, status, texto):
        self.cont[status] += 1
        marca = {'OK': '✅', 'AVISO': '⚠️', 'FALHA': '❌'}[status]
        self.linhas.append(f"- {marca} **{status}** {texto}")
        print(f"  [{status:5}] {texto}")

    def check(self, cond, ok_txt, falha_txt, nivel='FALHA'):
        self.item('OK' if cond else nivel, ok_txt if cond else falha_txt)
        return cond


def ler_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def ler_csv(path):
    try:
        with open(path, newline='') as f:
            r = csv.reader(f)
            header = [h.strip() for h in next(r)]
            rows = [row for row in r if row and not row[0].startswith('Flow ID')]
        return header, rows
    except (OSError, StopIteration):
        return None, []


def col(header, *nomes):
    norm = [''.join(c for c in h.lower() if c.isalnum()) for h in header]
    for n in nomes:
        k = ''.join(c for c in n.lower() if c.isalnum())
        if k in norm:
            return norm.index(k)
    return None


def num(x, default=None):
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


def octeto(ip):
    try:
        return int(str(ip).strip().rsplit('.', 1)[-1])
    except ValueError:
        return -1


def cic_epoch(txt):
    if lab is not None:
        return lab.cic_timestamp_to_epoch(txt)
    try:
        return datetime.strptime(txt.strip(), CIC_TS).replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def nao_vazio(path):
    return os.path.isfile(path) and os.path.getsize(path) > 0


# ------------------------------------------------------------- uma rodada só
def conferir_rodada(rep, d, ataque):
    nome = os.path.basename(d.rstrip('/'))
    man = ler_json(os.path.join(d, 'run_manifest.json')) or {}
    cfg = man.get('config', {})
    met = ler_json(os.path.join(d, 'edos_metrics.json')) or {}

    # ---- A. artefatos
    rep.secao(f"{nome}: artefatos da rodada")
    for arq in ('run_manifest.json', 'edos_cost.csv', 'final_report.csv',
                'final_report_conn.csv', 'edos_metrics.json', 'logs/edos.log'):
        rep.check(nao_vazio(os.path.join(d, arq)), f"{arq} presente",
                  f"{arq} ausente ou vazio")
    rep.check(nao_vazio(os.path.join(d, 'logs', 'lb_lb.log')),
              "logs/lb_lb.log coletado (log do balanceador)",
              "logs/lb_lb.log ausente: a coleta do lb.log não funcionou")
    pcaps = glob.glob(os.path.join(d, 'pcap', '*.pcap'))
    rep.check(len(pcaps) > 0, f"{len(pcaps)} pcap(s) em pcap/", "nenhum pcap em pcap/")

    fleet = man.get('fleet_expanded') or []
    n_pydash = sum(1 for p in fleet if p == 'pydash')
    n_http = len(fleet) - n_pydash
    qos = glob.glob(os.path.join(d, 'qos_l*.csv'))
    rep.check(len(qos) == n_http, f"{len(qos)} qos_l*.csv = clientes HTTP da frota ({n_http})",
              f"{len(qos)} qos_l*.csv, mas a frota tem {n_http} clientes HTTP")
    segs = glob.glob(os.path.join(d, 'pydash_l*', 'pydash_segments.csv'))
    seg_rows = []
    for s in segs:
        h, rows = ler_csv(s)
        if h:
            seg_rows += [dict(zip(h, r)) for r in rows]
    if n_pydash:
        rep.check(len(segs) == n_pydash and len(seg_rows) > 0,
                  f"pydash_segments.csv de {len(segs)} player(s), {len(seg_rows)} segmentos",
                  f"pydash_segments.csv: {len(segs)} arquivo(s) para {n_pydash} player(s), "
                  f"{len(seg_rows)} segmentos")
    else:
        rep.item('AVISO', "frota sem pyDash: QoE do vídeo não será conferida")

    # ---- B. manifesto
    rep.secao(f"{nome}: manifesto (o que produziu a rodada)")
    rep.check(not man.get('git_dirty', True),
              f"código limpo no commit {str(man.get('git_sha'))[:8]}",
              f"git_dirty=true no commit {str(man.get('git_sha'))[:8]}: a rodada não "
              "é reproduzível pelo SHA", nivel='AVISO')
    applied = set(cfg.get('OVERRIDES_APPLIED') or [])
    rep.check('EXPERIMENT_NAME' in applied,
              f"overrides do smoke aplicados ({len(applied)} chaves)",
              "o arquivo de override do smoke NÃO foi aplicado (rodou sem --gui-overrides?)")
    rep.check(cfg.get('CLIENT_BW_MBIT') == 120, "CLIENT_BW_MBIT = 120",
              f"CLIENT_BW_MBIT = {cfg.get('CLIENT_BW_MBIT')}")
    rep.check(cfg.get('PYDASH_MAX_BUFFER_S') == 20, "buffer máximo do pyDash = 20 s",
              f"PYDASH_MAX_BUFFER_S = {cfg.get('PYDASH_MAX_BUFFER_S')}", nivel='AVISO')
    src = str(cfg.get('SCALE_THRESHOLDS_SOURCE', ''))
    rep.check(src.startswith('measured'),
              f"limiares do autoscaler medidos ({cfg.get('SCALE_UP_CONN')}/{cfg.get('SCALE_DOWN_CONN')})",
              f"limiares do autoscaler = {src or '?'} "
              f"({cfg.get('SCALE_UP_CONN')}/{cfg.get('SCALE_DOWN_CONN')}); rode o edos_benchmark.py "
              "antes das rodadas grandes", nivel='AVISO')

    # ---- C. captura / dedup
    rep.secao(f"{nome}: captura e dedup")
    ch, crow = ler_csv(os.path.join(d, 'final_report_conn.csv'))
    if ch:
        i_syn, i_proto = col(ch, 'SYN Flag Count'), col(ch, 'Protocol')
        syn = [num(r[i_syn]) for r in crow
               if i_syn is not None and i_proto is not None and r[i_proto].strip() == '6'
               and num(r[i_syn]) is not None]
        med = statistics.median(syn) if syn else None
        rep.check(med is not None and med <= 2,
                  f"mediana de SYN por conexão TCP = {med} (sem duplicação)",
                  f"mediana de SYN por conexão TCP = {med}: 4 indica pacote gravado 2x")
        i_cli, i_srv = col(ch, 'Client IP'), col(ch, 'Server IP')
        # protocolo 0 = quadro não-IP que o CICFlowMeter registra com IPs lixo
        fora = [r for r in crow if VIP not in (r[i_cli].strip(), r[i_srv].strip())
                and (i_proto is None or r[i_proto].strip() != '0')]
        rep.check(not fora, f"{len(crow)} conexões, todas com o VIP {VIP}",
                  f"{len(fora)} conexões sem o VIP (saltos LB↔réplica deviam ser descartados)",
                  nivel='AVISO')
    cap = met.get('capture') or {}
    if cap:
        rep.check(not cap.get('duplicated_capture_suspected'),
                  "edos_metrics: duplicated_capture_suspected = false",
                  "edos_metrics suspeita de captura duplicada")

    fh, frows = ler_csv(os.path.join(d, 'final_report.csv'))
    if fh:
        i_ts, i_lab, i_src = col(fh, 'Timestamp'), col(fh, 'Label'), col(fh, 'Src IP')
        ts = [cic_epoch(r[i_ts]) for r in frows if i_ts is not None and len(r) > i_ts]
        ts = [t for t in ts if t is not None]
        dur = float(cfg.get('EXPERIMENT_DURATION') or man.get('duration') or 0)
        span = (max(ts) - min(ts)) if ts else 0
        rep.check(dur and span >= 0.95 * dur, f"fluxos cobrem {span:.0f}s de {dur:.0f}s",
                  f"fluxos cobrem só {span:.0f}s de {dur:.0f}s (captura incompleta)")
        labels = {}
        atk_src = set()
        for r in frows:
            if i_lab is None or len(r) <= i_lab:
                continue
            lb = r[i_lab].strip().lower()
            labels[lb] = labels.get(lb, 0) + 1
            if lb == 'attack' and i_src is not None:
                atk_src.add(r[i_src].strip())
        if ataque:
            rep.check(labels.get('attack', 0) > 0, f"rótulos: {labels}",
                      f"nenhum fluxo rotulado 'attack' ({labels})")
        else:
            rep.check(labels.get('attack', 0) == 0, f"rótulos: {labels}",
                      f"rodada benigna com {labels.get('attack')} fluxos 'attack'")
        rep.check(labels.get('unknown', 0) <= 0.01 * max(1, len(frows)),
                  f"{labels.get('unknown', 0)} fluxos sem rótulo (≤1%)",
                  f"{labels.get('unknown', 0)} fluxos sem rótulo (>1%)", nivel='AVISO')

    # ---- D. banda do cliente
    rep.secao(f"{nome}: banda de 120 Mbit/s")
    log = ''
    try:
        with open(os.path.join(d, 'logs', 'edos.log'), errors='replace') as f:
            log = f.read()
    except OSError:
        pass
    n_tc = log.count('limitada a 120 Mbit/s')
    rep.check(n_tc == len(fleet), f"tc aplicado nos {n_tc} clientes (edos.log)",
              f"tc aplicado em {n_tc} de {len(fleet)} clientes (edos.log)")
    # O tbf deixa passar uma rajada de `burst` bytes à velocidade da ponte
    # antes de limitar (edos.py: burst = 10 ms de tráfego, >= 32 kB). Num
    # segmento de b bytes, a vazão aparente pode chegar a b/((b-burst)/taxa),
    # acima de 120 Mbit/s sem o limite ter falhado. Por isso o critério é a
    # mediana (≤ 120 + 5%) e a fração de segmentos acima desse teto com rajada.
    taxa = float(cfg.get('CLIENT_BW_MBIT') or 120) * 1e6
    burst = max(taxa / 8 / 100, 32000)
    seg_ok = [s for s in seg_rows if s.get('status', 'ok') == 'ok'
              and num(s.get('throughput_bps')) and num(s.get('bytes'))]
    if seg_ok:
        thr = sorted(num(s['throughput_bps']) / 1e6 for s in seg_ok)
        med = thr[len(thr) // 2]
        p99 = thr[min(len(thr) - 1, int(0.99 * len(thr)))]
        acima = 0
        for s in seg_ok:
            b = num(s['bytes'])
            teto = (b * 8 / ((b - burst) * 8 / taxa) / 1e6) if b > burst else float('inf')
            if num(s['throughput_bps']) / 1e6 > teto * 1.05:
                acima += 1
        rep.check(med <= taxa / 1e6 * 1.05 and acima <= 0.01 * len(seg_ok),
                  f"vazão do pyDash: mediana {med:.1f} Mbit/s, p99 {p99:.1f} "
                  f"(p99 acima de {taxa / 1e6:.0f} é a rajada de {burst / 1e3:.0f} kB do tbf; "
                  f"{acima} segmentos acima do teto com rajada)",
                  f"vazão do pyDash: mediana {med:.1f} Mbit/s, p99 {p99:.1f}, {acima} "
                  "segmentos acima do teto com rajada: limite não pegou")

    # ---- E. custo e autoscaler
    rep.secao(f"{nome}: custo e autoscaler")
    cost_h, cost_rows = ler_csv(os.path.join(d, 'edos_cost.csv'))
    if cost_h:
        C = [dict(zip(cost_h, r)) for r in cost_rows]
        cum = [num(c.get('cumulative_cost'), 0) for c in C]
        rep.check(all(b >= a - 1e-12 for a, b in zip(cum, cum[1:])),
                  "cumulative_cost não decresce", "cumulative_cost decresce em algum tick")
        soma = sum(num(C[-1].get(k), 0) for k in ('vm_cost', 'lcu_cost', 'bw_cost'))
        rep.check(abs(soma - cum[-1]) <= 1e-6 + 1e-3 * cum[-1],
                  f"vm+lcu+bw = total ({cum[-1]:.6f} $)",
                  f"vm+lcu+bw = {soma:.6f} ≠ total {cum[-1]:.6f}", nivel='AVISO')
        billed = [num(c.get('billed') or c.get('active_replicas'), 0) for c in C]
        t = [num(c.get('timestamp'), 0) for c in C]
        if not ataque:
            rep.check(max(billed) <= (cfg.get('MIN_REPLICAS') or 1),
                      f"benigna não escalou (máx. {max(billed):.0f} réplica)",
                      f"benigna escalou até {max(billed):.0f} réplicas: limiares baixos demais, "
                      "o baseline do NCO fica contaminado")
        else:
            rep.check(max(billed) >= 2, f"ataque escalou até {max(billed):.0f} réplicas",
                      "ataque não fez o autoscaler escalar")
            warm = [ti for ti, c in zip(t, C) if num(c.get('warming'), 0) > 0]
            on = _pulsos(d)
            if warm and on:
                atraso = warm[0] - on[0][0]
                # 3 datapoints de 60 s; o 1º pode já contar como "alto" se o
                # pulso cobre a maior parte dele (média do período), então o
                # mínimo é ~2 períodos e meio.
                lo = cfg.get('SCALE_OUT_EVAL_PERIODS', 3) * cfg.get('METRIC_PERIOD_S', 60)
                lo_min = lo - cfg.get('METRIC_PERIOD_S', 60)
                rep.check(lo_min <= atraso <= lo + 2 * cfg.get('METRIC_PERIOD_S', 60),
                          f"1º scale-out {atraso:.0f}s após o 1º pulso "
                          f"(esperado {lo_min}-{lo + 120}s: 3 datapoints de 60 s)",
                          f"1º scale-out {atraso:.0f}s após o 1º pulso (esperado {lo_min}-{lo + 120}s)",
                          nivel='AVISO')
                ativo = [ti for ti, c in zip(t, C)
                         if ti > warm[0] and num(c.get('active'), 0) >= 2]
                if ativo:
                    hc = cfg.get('HC_HEALTHY_THRESHOLD', 5) * cfg.get('HC_INTERVAL_S', 30)
                    dt = ativo[0] - warm[0]
                    # 1º health check logo no registro: HC_HEALTHY_THRESHOLD
                    # sucessos levam (n-1)..n intervalos, mais 1 tick.
                    lo_hc = (cfg.get('HC_HEALTHY_THRESHOLD', 5) - 1) * cfg.get('HC_INTERVAL_S', 30)
                    rep.check(lo_hc - 10 <= dt <= hc + cfg.get('HC_INTERVAL_S', 30) + 15,
                              f"warming→active em {dt:.0f}s ({lo_hc}-{hc}s de health checks)",
                              f"warming→active em {dt:.0f}s (esperado {lo_hc}-{hc}s)", nivel='AVISO')

    # ---- F. fases reais do ataque
    if ataque:
        rep.secao(f"{nome}: fases do ataque (attack_events)")
        n_atk = int(cfg.get('NUM_ATTACKERS') or 0)
        evs = glob.glob(os.path.join(d, 'attack_events_a*.csv'))
        rep.check(len(evs) == n_atk, f"attack_events de {len(evs)}/{n_atk} atacantes",
                  f"attack_events de {len(evs)}/{n_atk} atacantes")
        ph = met.get('phases') or {}
        rep.check(ph.get('source') == 'attack_events',
                  "edos_metrics usou as fases reais (attack_events)",
                  f"edos_metrics usou fases de '{ph.get('source')}' (não as reais)")
        on = _pulsos(d)
        if on:
            dur_on = on[0][1] - on[0][0] if on[0][1] else None
            esperado = cfg.get('PULSE_ON')
            if dur_on is not None:
                rep.check(abs(dur_on - esperado) <= 10, f"1º pulso durou {dur_on:.0f}s (PULSE_ON={esperado})",
                          f"1º pulso durou {dur_on:.0f}s, PULSE_ON={esperado}", nivel='AVISO')
        ex = ph.get('slowhttptest_early_exits')
        rep.check(not ex, f"slowhttptest sem saídas precoces (relançamentos: {ph.get('slowhttptest_launches')})",
                  f"{ex} saídas precoces do slowhttptest, relançado {ph.get('slowhttptest_launches')}x "
                  "(o servidor fecha as conexões; veja a duração delas no medir_iat.py)",
                  nivel='AVISO')

    # ---- G. lb.log
    rep.secao(f"{nome}: balanceador (lb_lb.log)")
    try:
        with open(os.path.join(d, 'logs', 'lb_lb.log'), errors='replace') as f:
            lbl = f.read().splitlines()
    except OSError:
        lbl = []
    ruins = [ln for ln in lbl if any(k in ln for k in ('Too many open files', 'Errno 24',
                                                       'accept failed', 'no backend in the pool'))]
    rep.check(not ruins, f"{len(lbl)} linhas, sem erro de descritor/accept/pool vazio",
              f"{len(ruins)} linhas de erro no LB, ex.: {ruins[0][:120] if ruins else ''}")

    # ---- H. QoS / QoE
    rep.secao(f"{nome}: QoS e QoE")
    q = met.get('qos') or {}
    sr = q.get('success_rate')
    if ataque:
        rep.item('OK' if sr is not None else 'AVISO',
                 f"sucesso HTTP {sr}, p95 {((q.get('latency_ms') or {}).get('p95'))} ms "
                 f"(ON {q.get('success_rate_attack_on')} / OFF {q.get('success_rate_attack_off')})")
    else:
        rep.check(sr is not None and sr >= 0.99, f"sucesso HTTP benigno = {sr}",
                  f"sucesso HTTP benigno = {sr} (< 0,99: há erro sem ataque)")
        if seg_rows:
            falhas = sum(1 for s in seg_rows if s.get('status', 'ok') != 'ok')
            rep.check(falhas == 0, "pyDash sem segmento com falha na benigna",
                      f"pyDash com {falhas} segmentos com falha na benigna")
            buf = [num(s.get('buffer_s')) for s in seg_rows if num(s.get('buffer_s')) is not None]
            if buf:
                rep.check(max(buf) <= 20 + 2, f"buffer máximo observado {max(buf):.1f}s (≤ 20 s + 1 segmento)",
                          f"buffer chegou a {max(buf):.1f}s (> 20 s: limite não aplicado)")
    if q.get('warning'):
        rep.item('AVISO', f"edos_metrics: {q['warning']}")
    return met, cfg


def _pulsos(d):
    """[(início_on, fim_on), ...] a partir dos attack_events (epoch)."""
    evs = []
    for p in glob.glob(os.path.join(d, 'attack_events_a*.csv')):
        h, rows = ler_csv(p)
        if not h:
            continue
        ie, iv = col(h, 'epoch'), col(h, 'event')
        evs += [(num(r[ie]), r[iv].strip()) for r in rows if num(r[ie]) is not None]
    evs.sort()
    out, cur = [], None
    for t, e in evs:
        if e == 'pulse_on' and cur is None:
            cur = t
        elif e in ('pulse_off', 'stop') and cur is not None:
            out.append((cur, t))
            cur = None
    if cur is not None:
        out.append((cur, None))
    return out


# ------------------------------------------------------------ EAF recalculado
def conferir_eaf(rep, d, met, cfg):
    """Recalcula os bytes do atacante do zero e compara com o edos_metrics."""
    rep.secao(f"{os.path.basename(d.rstrip('/'))}: EAF recalculado")
    fh, frows = ler_csv(os.path.join(d, 'final_report.csv'))
    if not fh:
        rep.item('FALHA', "sem final_report.csv")
        return
    i_lab, i_src, i_dst, i_ts = (col(fh, 'Label'), col(fh, 'Src IP'), col(fh, 'Dst IP'),
                                 col(fh, 'Timestamp'))
    i_f = col(fh, 'Total Length of Fwd Packet', 'TotLen Fwd Pkts')
    i_b = col(fh, 'Total Length of Bwd Packet', 'TotLen Bwd Pkts')
    i_bulk = col(fh, 'Fwd Bytes/Bulk Avg', 'Fwd Byts/b Avg')
    win = met.get('window') or {}
    w0, w1 = win.get('start_epoch'), win.get('end_epoch')
    off = (met.get('capture') or {}).get('flow_clock_offset_s') or 0.0
    certo = errado = 0.0
    for r in frows:
        if len(r) <= max(i_lab, i_f, i_b) or r[i_lab].strip().lower() != 'attack':
            continue
        if VIP not in (r[i_src].strip(), r[i_dst].strip()):
            continue
        t = cic_epoch(r[i_ts])
        if t is None or w0 is None or not (w0 < t - off <= w1):
            continue
        certo += num(r[i_f], 0) + num(r[i_b], 0)
        if i_bulk is not None:
            errado += num(r[i_bulk], 0)
    m_bytes = met.get('attacker_bytes')
    rep.check(m_bytes is not None and abs(certo - m_bytes) <= 0.01 * max(certo, 1),
              f"bytes do atacante na janela: {certo / 1e6:.3f} MB (recalculado) = "
              f"{(m_bytes or 0) / 1e6:.3f} MB (edos_metrics)",
              f"bytes do atacante: recalculado {certo / 1e6:.3f} MB ≠ edos_metrics "
              f"{(m_bytes or 0) / 1e6 if m_bytes else None} MB")
    if i_bulk is not None:
        rep.item('OK', f"para comparação, a coluna antiga 'Fwd Bytes/Bulk Avg' daria "
                       f"{errado / 1e6:.3f} MB (razão {certo / errado:.1f}x)" if errado else
                       "a coluna antiga 'Fwd Bytes/Bulk Avg' soma 0 nesta rodada")
    p = met.get('paired')
    if p:
        rep.check(p.get('paired') and not p.get('warnings'),
                  f"custo pareado com a benigna: NCO = {_pct(p.get('NCO'))}, "
                  f"EAF = {_fmt(p.get('EAF_cost_per_MB'))} $/MB",
                  f"pareamento com avisos: {p.get('warnings')}")
        extra = (p.get('extra') or {}).get('total')
        if extra is not None and certo > 0:
            eaf = extra / certo * 1e6
            rep.check(abs(eaf - (p.get('EAF_cost_per_MB') or 0)) <= 0.01 * abs(eaf) + 1e-12,
                      f"EAF recalculado = {eaf:.6f} $/MB (bate)",
                      f"EAF recalculado = {eaf:.6f} $/MB ≠ {p.get('EAF_cost_per_MB')}")
    else:
        rep.item('AVISO', "edos_metrics sem baseline pareado: NCO/EAF são só a referência "
                          "do piso de 1 réplica. Use o edos_metrics_pareado.json.")


def _pct(x):
    return f"{100 * x:+.1f}%" if isinstance(x, (int, float)) else str(x)


def _fmt(x):
    return f"{x:.6f}" if isinstance(x, (int, float)) else str(x)


# ----------------------------------------------------------------- S1 vs S2
def conferir_par(rep, s1, s2):
    rep.secao("Par S1 × S2 (pré-requisitos do custo pareado)")
    m1 = (ler_json(os.path.join(s1, 'run_manifest.json')) or {})
    m2 = (ler_json(os.path.join(s2, 'run_manifest.json')) or {})
    c1, c2 = m1.get('config', {}), m2.get('config', {})
    for k in ('SEED', 'FLEET', 'EXPERIMENT_DURATION', 'CLIENT_BW_MBIT', 'PRICING_CLOUD',
              'SCALE_UP_CONN', 'SCALE_DOWN_CONN', 'PYDASH_MAX_BUFFER_S'):
        rep.check(c1.get(k) == c2.get(k), f"{k} igual nas duas",
                  f"{k} difere: S1={c1.get(k)} S2={c2.get(k)}")
    rep.check(m1.get('git_sha') == m2.get('git_sha'), "mesmo commit",
              f"commits diferentes: {str(m1.get('git_sha'))[:8]} × {str(m2.get('git_sha'))[:8]}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--benigna', required=True, help='pasta da rodada S1')
    ap.add_argument('--ataque', help='pasta da rodada S2')
    ap.add_argument('--saida', help='grava o relatório em Markdown aqui')
    a = ap.parse_args(argv)

    rep = Relatorio()
    conferir_rodada(rep, a.benigna, ataque=False)
    if a.ataque:
        met, cfg = conferir_rodada(rep, a.ataque, ataque=True)
        par = ler_json(os.path.join(a.ataque, 'edos_metrics_pareado.json'))
        conferir_eaf(rep, a.ataque, par or met, cfg)
        conferir_par(rep, a.benigna, a.ataque)

    resumo = (f"**{rep.cont['OK']} OK, {rep.cont['AVISO']} avisos, "
              f"{rep.cont['FALHA']} falhas**")
    print(f"\n{resumo.replace('**', '')}")
    if a.saida:
        with open(a.saida, 'w') as f:
            f.write(f"# Smoke test de coerência\n\nS1: `{a.benigna}`  \nS2: `{a.ataque}`\n\n"
                    f"{resumo}\n" + "\n".join(rep.linhas) + "\n")
        print(f"Relatório: {a.saida}")
    return 1 if rep.cont['FALHA'] else 0


if __name__ == '__main__':
    sys.exit(main())

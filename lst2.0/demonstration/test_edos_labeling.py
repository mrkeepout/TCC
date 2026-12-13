#!/usr/bin/env python3
# Offline tests for edos_labeling: IP-range consistency with edos_config,
# labelling, and the connection consolidation (audit D1).
#
# Run: python3 -m pytest test_edos_labeling.py   (or: python3 test_edos_labeling.py)

import csv
import os
import shutil
import sys
import tempfile

import edos_labeling as lab

HEADER = ['Flow ID', 'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol',
          'Timestamp', 'Flow Duration', 'Total Fwd Packet', 'Total Bwd packets',
          'Total Length of Fwd Packet', 'Total Length of Bwd Packet',
          'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count', 'Label']

C = '192.168.100.51'     # client l1
A = '192.168.100.103'    # attacker a1
LB = '192.168.100.10'


def frag(src, sport, dst, dport, ts, dur, fpk, bpk, fby, bby, fin, syn, label):
    return ['x', src, str(sport), dst, str(dport), '6', ts, str(dur), str(fpk),
            str(bpk), str(fby), str(bby), str(fin), str(syn), '0', label]


def test_octet_ranges_match_edos_config():
    import edos_config as cfg
    slots = cfg.WEB_IP_SLOTS
    assert lab.BACKEND_OCTETS == range(21, 51)
    assert lab.BACKEND_OCTETS == range(21, 21 + slots)
    assert lab._last_octet(cfg.web_ip(1)) == lab.BACKEND_OCTETS.start
    assert lab._last_octet(cfg.web_ip(slots)) == lab.BACKEND_OCTETS.stop - 1
    assert lab._last_octet(cfg.client_ip(1)) == lab.CLIENT_OCTETS.start
    assert lab._last_octet(cfg.attacker_ip(1)) == lab.ATTACKER_OCTETS.start
    assert lab._last_octet(cfg.lb_vip) == lab.LB_OCTET
    assert lab.classify(cfg.web_ip(10)) == 'backend'   # .30: leaked in old runs


def test_second_client_block_on_the_23():
    import edos_config as cfg
    assert cfg.mask == 23
    assert cfg.client_ip(cfg.CLIENTS_BLOCK1) == '192.168.100.99'
    assert cfg.client_ip(cfg.CLIENTS_BLOCK1 + 1) == '192.168.101.1'
    assert cfg.client_ip(cfg.MAX_CLIENTS) == '192.168.101.254'
    for bad in (0, cfg.MAX_CLIENTS + 1):
        try:
            cfg.client_ip(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f'client_ip({bad}) should fail')
    ips = [cfg.client_ip(i) for i in range(1, cfg.MAX_CLIENTS + 1)]
    assert len(set(ips)) == len(ips)
    others = {cfg.lb_vip, cfg.br_ip, cfg.gateway, cfg.controller_ip}
    others |= {cfg.web_ip(i) for i in range(1, cfg.WEB_IP_SLOTS + 1)}
    others |= {cfg.attacker_ip(i) for i in range(1, 153)}
    assert not others & set(ips)
    assert all(lab.classify(ip) == 'client' for ip in ips)
    # Last octet alone would make these LB / backend / attacker: they are clients.
    for ip in ('192.168.101.10', '192.168.101.30', '192.168.101.103'):
        assert lab.classify(ip) == 'client', ip
        assert not lab.is_lb(ip)
        assert not lab.is_internal_hop(LB, ip)
    assert lab.label_for('192.168.101.103', LB) == 'benign'
    # Addresses outside the testbed are 'other', whatever their last octet.
    assert lab.classify('91.189.91.81') == 'other'
    assert lab.classify('10.0.0.10') == 'other'


def test_label_is_flip_robust():
    assert lab.label_for(A, LB) == 'attack'
    assert lab.label_for(LB, A) == 'attack'
    assert lab.label_for(LB, C) == 'benign'
    assert lab.is_internal_hop(LB, '192.168.100.30')


def test_cic_timestamp_is_utc():
    # 21:41:00 at -03:00 on 6 Dec is written by CICFlowMeter as 00:41 on 7 Dec.
    ep = lab.cic_timestamp_to_epoch('07/12/2026 12:41:00 AM')
    assert ep == 1796604060.0, ep
    assert lab.cic_timestamp_to_epoch('07/12/2026 12:41:00 AM', 3600) == ep - 3600
    assert lab.cic_timestamp_to_epoch('garbage') is None


def test_consolidation_merges_fragments():
    rows = [
        # main flow client->LB, 25 s
        frag(C, 40000, LB, 80, '07/12/2026 12:41:00 AM', 25_000_000, 10, 8, 500, 9000, 1, 2, 'benign'),
        # inverted fragment, negative duration
        frag(LB, 80, C, 40000, '07/12/2026 12:41:25 AM', -1986, 1, 2, 0, 91, 1, 0, 'benign'),
        # 1-packet FIN fragment after the timeout
        frag(LB, 80, C, 40000, '07/12/2026 12:41:26 AM', 0, 1, 0, 0, 0, 1, 0, 'benign'),
        # duplicate SYN one second later: same connection
        frag(C, 40000, LB, 80, '07/12/2026 12:41:01 AM', 10, 1, 0, 0, 0, 0, 2, 'benign'),
        # port reuse 5 minutes later: new connection
        frag(C, 40000, LB, 80, '07/12/2026 12:46:30 AM', 1_000_000, 3, 3, 100, 200, 1, 2, 'benign'),
        # attack connection, flipped
        frag(LB, 80, A, 50000, '07/12/2026 12:42:00 AM', 5_000_000, 2, 4, 10, 40, 0, 2, 'attack'),
        # internal hop leaked by an old run: dropped
        frag(LB, 47602, '192.168.100.30', 80, '07/12/2026 12:42:00 AM', 10, 1, 1, 1, 1, 0, 0, 'unknown'),
    ]
    hdr, out, st = lab.consolidate_rows(HEADER, rows)
    assert hdr == lab.CONN_HEADER
    assert st['rows_in'] == 7 and st['dropped_internal'] == 1
    assert st['negative_duration_rows_in'] == 1
    assert st['connections'] == 3 and st['port_reuse_splits'] == 1, st
    assert st['negative_duration_conns_out'] == 0
    assert st['labels_out'] == {'benign': 2, 'attack': 1}
    conns = [dict(zip(hdr, r)) for r in out]
    first = conns[0]
    assert first['Client IP'] == C and first['Server IP'] == LB
    assert first['Fragments'] == '4' and first['Negative Duration Fragments'] == '1'
    # Oriented sums: inverted/FIN fragments' fwd = server->client.
    assert first['Fwd Packets (client->server)'] == str(10 + 2 + 0 + 1)
    assert first['Bwd Packets (server->client)'] == str(8 + 1 + 1 + 0)
    assert first['Bwd Bytes (server->client)'] == str(9000 + 0 + 0 + 0)
    assert first['Fwd Bytes (client->server)'] == str(500 + 91)
    assert int(first['Duration (us)']) == 26_000_000   # 12:41:00 -> 12:41:26
    assert first['Start Time (UTC)'] == '2026-12-07 00:41:00'
    att = [c for c in conns if c['Label'] == 'attack'][0]
    assert att['Client IP'] == A and att['Fwd Packets (client->server)'] == '4'
    assert int(att['Duration (us)']) == 5_000_000


def test_consolidate_file_keeps_original():
    d = tempfile.mkdtemp()
    try:
        src = os.path.join(d, 'final_report.csv')
        with open(src, 'w', newline='') as f:
            w = csv.writer(f, lineterminator='\n')
            w.writerow(HEADER)
            w.writerow(frag(C, 1, LB, 80, '07/12/2026 12:41:00 AM', 5, 1, 1, 1, 1, 0, 2, 'benign'))
        before = open(src).read()
        st = lab.consolidate_file(src)
        assert open(src).read() == before
        assert st['out_path'].endswith('final_report_conn.csv')
        with open(st['out_path']) as f:
            assert len(f.read().splitlines()) == 2
    finally:
        shutil.rmtree(d)


def test_process_rows_unchanged():
    header = ','.join(HEADER)
    lines = [','.join(frag(C, 1, LB, 80, 't', 1, 1, 1, 1, 1, 0, 0, '')),
             ','.join(frag(LB, 2, '192.168.100.50', 80, 't', 1, 1, 1, 1, 1, 0, 0, ''))]
    h, kept, st = lab.process_rows(header, lines)
    assert st['kept'] == 1 and st['dropped_internal'] == 1 and st['benign'] == 1


if __name__ == '__main__':
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith('test_') and callable(fn):
            try:
                fn()
                print(f"ok   {name}")
            except Exception as ex:
                failed += 1
                import traceback
                traceback.print_exc()
                print(f"FAIL {name}: {ex!r}")
    sys.exit(1 if failed else 0)

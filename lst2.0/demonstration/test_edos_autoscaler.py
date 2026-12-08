#!/usr/bin/env python3
# Unit tests for the autoscaler model (cost, alarms, lifecycle) and for the
# LB pool reader. No Docker needed: replicas, the LB and the clock are faked.
# Run with:  python3 test_edos_autoscaler.py   (pytest also works)

import importlib.util
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import edos_config as cfg  # noqa: E402
import edos_autoscaler as asc  # noqa: E402

NLB = cfg.PRICING_PROFILES['aws']
ALB = cfg.PRICING_PROFILES['aws_alb']


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class FakeNode:
    def __init__(self, name):
        self.name = name
        self.deleted = False

    def delete(self):
        self.deleted = True


class FakeAutoscaler(asc.Autoscaler):
    def __init__(self, clock, probe_ok=True):
        super().__init__(bridge=None, lb_name='lb', log=self._collect, clock=clock)
        self.logs = []
        self.pools = []
        self.probe_ok = probe_ok
        self._sync_health_checks = True

    def _collect(self, msg):
        self.logs.append(msg)

    def _launch_node(self, name, ip):
        return FakeNode(name)

    def _push_backends(self, lines):
        self.pools.append(list(lines))

    def _probe(self, ip):
        return self.probe_ok


def simulate(a, clock, start, end, conns, backend_conns=None, step=5):
    # Drive the decision path tick by tick (what Autoscaler.tick does, minus
    # the Docker reads and the CSV).
    t = start
    while t < end:
        clock.t = t
        a._advance_lifecycle(backend_conns)
        a._observe(t, conns(t) if callable(conns) else conns)
        t += step
    return t


class CostModel(unittest.TestCase):
    def test_nlcu_takes_highest_dimension(self):
        self.assertAlmostEqual(asc.lb_capacity_units(NLB, 1000, 10, 0), 10 / 800)
        self.assertAlmostEqual(asc.lb_capacity_units(NLB, 200000, 0, 0), 2.0)
        one_gb_per_h = 1e9 / 3600
        self.assertAlmostEqual(asc.lb_capacity_units(NLB, 0, 0, one_gb_per_h), 1.0)

    def test_alb_lcu_dims(self):
        self.assertAlmostEqual(asc.lb_capacity_units(ALB, 3000, 0, 0), 1.0)
        self.assertAlmostEqual(asc.lb_capacity_units(ALB, 0, 50, 0), 2.0)

    def test_bandwidth_only_on_bytes_out(self):
        vm, lcu, bw, proc, nlcu = asc.interval_cost(NLB, 5.0, 2, 0, 0, 5e9, 0)
        self.assertEqual(bw, 0.0)
        vm, lcu, bw, proc, nlcu = asc.interval_cost(NLB, 5.0, 2, 0, 0, 0, 1e9)
        self.assertAlmostEqual(bw, NLB['p_bw_per_gb'])
        self.assertAlmostEqual(vm, 2 * NLB['p_vm_per_sec'] * 5.0)

    def test_processed_bytes_count_both_directions(self):
        # 0.5 GB in + 0.5 GB out over one hour = 1 GB/h = 1 NLCU.
        _, lcu, _, _, nlcu = asc.interval_cost(NLB, 3600.0, 0, 0, 0, 0.5e9, 0.5e9)
        self.assertAlmostEqual(nlcu, 1.0)
        self.assertAlmostEqual(lcu, 0.006)

    def test_gcp_per_gb_processing(self):
        gcp = cfg.PRICING_PROFILES['gcp']
        _, lcu, _, proc, nlcu = asc.interval_cost(gcp, 5.0, 1, 500, 10, 2**30, 0)
        self.assertEqual(lcu, 0.0)
        self.assertEqual(nlcu, 0.0)
        self.assertAlmostEqual(proc, 0.008)


class Alarms(unittest.TestCase):
    def test_period_average_and_consecutive_datapoints(self):
        agg = asc.PeriodAggregator(60, 0)
        alarm = asc.ThresholdAlarm(10, True, 3)
        fired_at = None
        for t in range(0, 400, 5):
            for dp in agg.add(t, v=20):
                alarm.push(dp['v'])
                if alarm.in_alarm and fired_at is None:
                    fired_at = t
        self.assertEqual(fired_at, 180)

    def test_missing_datapoint_breaks_the_streak(self):
        agg = asc.PeriodAggregator(60, 0)
        alarm = asc.ThresholdAlarm(10, False, 2)
        for dp in agg.add(0, v=1) + agg.add(130, v=1):
            alarm.push(dp['v'] if dp else None)
        self.assertFalse(alarm.in_alarm)  # second period had no sample


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.a = FakeAutoscaler(self.clock)
        self.a.provision_initial()

    def test_scale_out_after_three_datapoints_then_health_checks(self):
        high = (cfg.SCALE_UP_CONN + 1) * 1
        simulate(self.a, self.clock, 0, 180, high)
        self.assertEqual(len(self.a._replicas), cfg.MIN_REPLICAS)
        simulate(self.a, self.clock, 180, 185, high)
        w, act, d = self.a._counts()
        self.assertEqual((w, act), (1, 1))
        new = self.a._replicas[-1]
        self.assertEqual(new.start, 180)
        # 5 consecutive checks every 30 s from registration (first check on
        # the next tick, t=185): the 5th succeeds at t=305, not before.
        simulate(self.a, self.clock, 185, 305, high)
        self.assertEqual(new.state, asc.WARMING)
        simulate(self.a, self.clock, 305, 310, high)
        self.assertEqual(new.state, asc.ACTIVE)
        self.assertIn(f"{new.ip}:{cfg.TARGET_PORT}", self.a.pools[-1])

    def test_cooldown_blocks_second_scale_out(self):
        high = cfg.SCALE_UP_CONN * 10
        simulate(self.a, self.clock, 0, 185, high)
        self.assertEqual(self.a.scale_up_events, 2)   # initial + 1
        simulate(self.a, self.clock, 185, 480, high)
        self.assertEqual(self.a.scale_up_events, 2)
        simulate(self.a, self.clock, 480, 485, high)
        self.assertEqual(self.a.scale_up_events, 3)

    def test_failed_health_checks_keep_replica_out(self):
        self.a.probe_ok = False
        simulate(self.a, self.clock, 0, 400, cfg.SCALE_UP_CONN * 10)
        self.assertTrue(all(r.state != asc.ACTIVE for r in self.a._replicas[1:]))

    @mock.patch.object(cfg, 'TERMINATION_POLICY', 'NewestInstance')
    def test_scale_in_waits_for_15_datapoints_and_drains_full_delay(self):
        high = cfg.SCALE_UP_CONN * 10
        simulate(self.a, self.clock, 0, 320, high)       # w2 launched at 180, active at 300
        w2 = self.a._replicas[-1]
        self.assertEqual(w2.state, asc.ACTIVE)
        # Load drops at t=320. Datapoint [300,360) still mixes samples; the
        # 15 low datapoints are [360..1260) -> scale-in evaluated at t=1260.
        held = {f"{w2.ip}:{cfg.TARGET_PORT}": 4}
        t = simulate(self.a, self.clock, 320, 1260, 0, held)
        self.assertEqual(w2.state, asc.ACTIVE)
        t = simulate(self.a, self.clock, t, t + 5, 0, held)
        self.assertEqual(w2.state, asc.DRAINING)
        self.assertNotIn(f"{w2.ip}:{cfg.TARGET_PORT}", self.a.pools[-1])
        drain_start = w2.state_since
        # Full deregistration delay even with zero connections (NLB default).
        t = simulate(self.a, self.clock, t, drain_start + cfg.DRAIN_TIMEOUT_SECONDS, 0,
                     {f"{w2.ip}:{cfg.TARGET_PORT}": 0})
        self.assertIn(w2, self.a._replicas)
        simulate(self.a, self.clock, t, t + 10, 0, held)
        self.assertNotIn(w2, self.a._replicas)
        self.assertTrue(w2.node.deleted)
        self.assertEqual(self.a.cut_conns_total, 4)

    def test_default_termination_policy_picks_closest_to_billing_hour(self):
        # AWS Default policy, one AZ: closest to the next billing hour = the
        # replica with the largest (age mod 3600) -- w1 in a run under 1 h.
        high = cfg.SCALE_UP_CONN * 10
        simulate(self.a, self.clock, 0, 320, high)
        w1 = self.a._replicas[0]
        self.assertIs(self.a._pick_for_termination(self.clock()), w1)

    def test_early_drain_flag_is_alb_like(self):
        old = getattr(cfg, 'DRAIN_EARLY_ON_ZERO_CONNS', False)
        cfg.DRAIN_EARLY_ON_ZERO_CONNS = True
        try:
            r = self.a._replicas[0]
            self.a._provision()
            extra = self.a._replicas[-1]
            extra.state = asc.DRAINING
            extra.state_since = 0
            self.clock.t = 10
            self.a._advance_lifecycle({})
            self.assertNotIn(extra, self.a._replicas)
            self.assertIn(r, self.a._replicas)
        finally:
            cfg.DRAIN_EARLY_ON_ZERO_CONNS = old

    def test_draining_not_counted_toward_max(self):
        for _ in range(cfg.MAX_REPLICAS - 1):
            self.a._provision()
        for r in self.a._replicas:
            r.state = asc.ACTIVE
        self.a._replicas[-1].state = asc.DRAINING
        self.a._up_alarm.history.extend([True] * 3)
        self.a._evaluate(1000)
        w, act, d = self.a._counts()
        self.assertEqual(w + act, cfg.MAX_REPLICAS)       # desired capacity at MAX
        self.assertEqual(w + act + d, cfg.MAX_REPLICAS + 1)  # billed above MAX

    def test_newest_instance_terminated_and_never_below_min(self):
        self.a._provision()
        newest = self.a._replicas[-1]
        self.clock.t = 100        # registered (WARMUP 0) -> goes through draining
        self.a._decommission()
        self.assertEqual(newest.state, asc.DRAINING)
        self.assertEqual(self.a._replicas[0].state, asc.ACTIVE)
        self.a._down_alarm.history.extend([True] * self.a._down_alarm.history.maxlen)
        self.a._evaluate(10000)
        self.assertEqual(self.a._replicas[0].state, asc.ACTIVE)   # MIN kept

    def test_quantum_minimum_billing(self):
        self.a._provision()
        r = self.a._replicas[-1]
        r.end = r.start + 20
        before = self.a.vm_cost
        self.a._bill_quantum_shortfall(r)
        self.assertAlmostEqual(self.a.vm_cost - before, 40 * cfg.PRICING['p_vm_per_sec'])


class HostStats(unittest.TestCase):
    def test_proc_parsing(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, 'stat'), 'w') as f:
                f.write("cpu  100 0 100 800 0 0 0 0 0 0\n")
            with open(os.path.join(d, 'meminfo'), 'w') as f:
                f.write("MemTotal:  1000 kB\nMemFree: 100 kB\nMemAvailable:  250 kB\n")
            s = asc.HostSampler(d)
            self.assertIsNone(s.cpu_pct())
            with open(os.path.join(d, 'stat'), 'w') as f:
                f.write("cpu  150 0 150 900 0 0 0 0 0 0\n")
            self.assertAlmostEqual(s.cpu_pct(), 50.0)
            self.assertAlmostEqual(s.mem_pct(), 75.0)

    def test_csv_header_schema(self):
        cols = asc.COST_CSV_HEADER.strip().split(',')
        self.assertEqual(cols, [
            'timestamp', 'active_replicas', 'active_conns', 'cumulative_cost',
            'warming', 'active', 'draining', 'new_conns_per_s', 'bytes_per_s',
            'vm_cost', 'lcu_cost', 'bw_cost',
            'bytes_in_per_s', 'bytes_out_per_s', 'nlcu', 'billed',
            'host_cpu_pct', 'host_mem_pct', 'cut_conns'])


@unittest.skipUnless(importlib.util.find_spec('resource'), "lb.py needs a POSIX host")
class LbPool(unittest.TestCase):
    def setUp(self):
        here = os.path.dirname(os.path.abspath(__file__))
        spec = importlib.util.spec_from_file_location(
            'lb_under_test', os.path.join(here, 'loadbalancer', 'lb.py'))
        self.lb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.lb)
        self.lb.log = lambda msg: None

    def test_keeps_last_good_pool(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'backends.txt')
            with open(p, 'w') as f:
                f.write("192.168.100.21:80\n# comment\n192.168.100.22:80\n")
            good = self.lb.read_backends(p)
            self.assertEqual(good, [('192.168.100.21', 80), ('192.168.100.22', 80)])
            open(p, 'w').close()                      # empty file
            self.assertEqual(self.lb.read_backends(p), good)
            os.remove(p)                              # missing file
            self.assertEqual(self.lb.read_backends(p), good)
            with open(p, 'w') as f:
                f.write("192.168.100.21:8x\n")        # unparsable -> last good
            self.assertEqual(self.lb.read_backends(p), good)

    def test_backend_counter(self):
        self.lb._backend_delta(('10.0.0.1', 80), +1)
        self.lb._backend_delta(('10.0.0.1', 80), +1)
        self.lb._backend_delta(('10.0.0.1', 80), -1)
        self.assertEqual(self.lb.BACKEND_CONNS, {'10.0.0.1:80': 1})
        self.lb._backend_delta(('10.0.0.1', 80), -1)
        self.assertEqual(self.lb.BACKEND_CONNS, {})


if __name__ == '__main__':
    unittest.main(verbosity=2)

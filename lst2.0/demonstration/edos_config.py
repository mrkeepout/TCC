# Copyright (C) 2022 Alexandre Mitsuru Kaihara
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.


# Brief: Central configuration for the EDoS (Economic Denial of Sustainability)
# experiment topology. All tunables live here so the experiment can be reshaped
# without touching the orchestration logic.

import os

# --- Docker images (reuse the pre-built LST 2.0 images, no new build needed) ---
repository = 'alexandremitsurukaihara/lst2.0'
webserver = repository + ':web'          # scalable backend (Apache on :80)
linuxclient = repository + ':linuxclient'  # load balancer, attackers and clients
pydashclient = repository + ':pydashclient'

# --- Network layout: everything lives on a single /23 behind br0 ---
# 192.168.100.0/23 = 192.168.100.0-192.168.101.255, one L2 segment. The first
# /24 keeps the original layout (LB, replicas, first 49 clients, control plane,
# attackers); the second /24 (192.168.101.1-.254) only holds extra benign
# clients (l50 onward), so a fleet of up to MAX_CLIENTS fits without touching
# any other block. Every host gets the /23 mask, so both halves are on-link.
subnet = '192.168.100.'
subnet_clients2 = '192.168.101.'
mask = 23
br_ip = subnet + '100'          # bridge address inside the switch container
gateway = subnet + '101'        # host-side veth: default gateway + Internet exit
controller_ip = subnet + '102'
controller_port = 6653

lb_vip = subnet + '10'          # single virtual IP that clients/attackers hit


# Web replicas occupy .21 .. .50 (slot 1 -> .21), the whole block below the
# benign clients (.51+). The autoscaler names replicas w1, w2, ... forever, but
# reuses these IP slots, cycling through them, so a long run never spills into
# the client range (w31 used to land on .51 = l1's address).
WEB_IP_SLOTS = 30


def web_ip(i: int) -> str:
    # i is an IP slot in 1..WEB_IP_SLOTS (w1 -> .21)
    if not 1 <= i <= WEB_IP_SLOTS:
        raise ValueError(f"web IP slot {i} outside 1..{WEB_IP_SLOTS}")
    return subnet + str(20 + i)


CLIENTS_BLOCK1 = 49                    # l1..l49 on 192.168.100.51-.99
MAX_CLIENTS = CLIENTS_BLOCK1 + 254     # + l50..l303 on 192.168.101.1-.254


def client_ip(i: int) -> str:
    # Legitimate clients: l1..l49 on 192.168.100.51-.99 (the block ends before
    # .100 = bridge/gateway/controller), then l50.. on 192.168.101.1-.254.
    if 1 <= i <= CLIENTS_BLOCK1:
        return subnet + str(50 + i)
    if CLIENTS_BLOCK1 < i <= MAX_CLIENTS:
        return subnet_clients2 + str(i - CLIENTS_BLOCK1)
    raise ValueError(f"client {i} outside 1..{MAX_CLIENTS}")


def attacker_ip(i: int) -> str:
    # Attackers occupy .103 .. .254 (a1 -> .103); up to ~152 attackers, no
    # artificial cap. Moved above the control plane (.100-.102) so the benign
    # client block below could grow without colliding with the attacker range.
    return subnet + str(102 + i)


# --- Reproducibility ---
# Single seed for the whole run, propagated to the benign clients (and later the
# attack) so a run can be regenerated. Each client mixes this with its id, so the
# fleet is deterministic yet its members are not identical.
SEED = 1337

# --- Benign fleet (configurable: how many, and which type) ---
# Declarative fleet: each entry picks a client PROFILE and how many of it to run.
# createClients() expands this into individual client containers (client_ip) and
# launches client_profiles.py with the chosen profile. Grow the list without
# touching the orchestration code. Profiles: browsing | mailing | printing
# | mixed (HTTP in client_profiles.py) | pydash (local DASH player).
# 'mixed' is a single client that intercalates all three activities, like a real
# user who browses, checks mail and prints in the same working session.
FLEET = [
    {'profile': 'mixed',    'count': 2},   # usuário real: as 3 atividades juntas
    {'profile': 'browsing', 'count': 1},   # SURGE: human-like page views
    {'profile': 'mailing',  'count': 1},    # inbox fetch bursts + send w/ attachment
    # pyDash (streaming DASH adaptativo) is OFF by default. To enable it, add
    #     {'profile': 'pydash', 'count': 1},
    # to this list, set PYDASH_ENABLED = True and export PYDASH_SOURCE_DIR and
    # PYDASH_MEDIA_DIR (see below). With PYDASH_ENABLED = False any 'pydash'
    # entry is skipped by expandFleet().
]

# pyDash is DISABLED by default. When enabled it requires a local pyDash
# checkout (PYDASH_SOURCE_DIR, with main.py and dash_client.json) and a local
# DASH asset directory (PYDASH_MEDIA_DIR: manifest plus referenced segments).
# The media directory is mounted read-only into each web replica, so replicas
# share one host-side copy. Both paths come from environment variables so no
# machine-specific path lives in the repository, e.g.
#     export PYDASH_SOURCE_DIR=/caminho/para/pydash
#     export PYDASH_MEDIA_DIR=/caminho/para/conteudo-dash
PYDASH_ENABLED = False
PYDASH_SOURCE_DIR = os.environ.get('PYDASH_SOURCE_DIR', '')
PYDASH_MEDIA_DIR = os.environ.get('PYDASH_MEDIA_DIR', '')
PYDASH_MPD_FILE = 'BigBuckBunny_1s_simple_2014_05_09.mpd'
PYDASH_MEDIA_URL_PATH = 'dash/1sec'
PYDASH_BUILD_IMAGE = True
# ABR (R2A) algorithm the player uses, by pyDash class name: R2A_AverageThroughput
# (adapts quality to the measured throughput) | R2AFixed (always the top
# quality) | R2ARandom. Any R2A class added to the checkout's r2a/ also works.
PYDASH_R2A_ALGORITHM = 'R2A_AverageThroughput'
# pyDash ships its own network emulation: it sleeps after each download, cycling
# every 5 s through bandwidths taken from the MPD (top, middle and lowest
# bitrate). With it on, stalls come from that synthetic profile and not from the
# attack, so it is OFF by default and the testbed network is the only limit.
PYDASH_TRAFFIC_SHAPING = False
# The Big Buck Bunny MPD above lasts ~9 min 55 s. pyDash only writes its own QoE
# summary when the video ends, so set EXPERIMENT_DURATION >= ~660 s to watch it
# to the end; a shorter run still yields a partial summary (completed=false).

# --- Client access link (Phase 1 of the audit) ---
# Without a limit every player downloads at ~230 Mbps over the local bridge and
# its buffer never drains, so the attack never reaches the QoE. Each benign
# client gets a symmetric token-bucket limit on its link to the switch, applied
# with tc on both veth ends (download = switch side, upload = client side).
# 120 Mbps is about the global median fixed broadband download measured by the
# Ookla Speedtest Global Index in 2026 (109-130 Mbps between Mar and Aug/2026).
# 0 disables the limit. Attackers are NOT limited: their slow attacks need
# almost no bandwidth, so the limit would not change them.
CLIENT_BW_MBIT = 120
CLIENT_BW_SOURCE = 'Ookla Speedtest Global Index 2026, fixed broadband global median (~120 Mbps)'

# --- pyDash player behaviour (Phase 1 of the audit) ---
# Maximum buffer the player keeps ahead, in seconds of video. pyDash ships 60 s,
# which absorbs any attack shorter than a minute; 20 s is in the range of real
# players (dash.js keeps 12 s stable / 30 s at top quality; hls.js 30 s).
PYDASH_MAX_BUFFER_S = 20
# The video lasts ~596 s; the player restarts it until the run ends, so the end
# of the run is never left without a player.
PYDASH_LOOP = True
# A failed segment request is retried before the player gives up, like a real
# player; each failure is still recorded as a QoE event.
PYDASH_RETRIES = 2
PYDASH_RETRY_WAIT_S = 1.0

# --- Metrics (Phase 1 of the audit) ---
# Seconds trimmed from the start and the end of a run before computing cost and
# QoS, the same edges already trimmed by the detector (ramp-up and teardown).
METRICS_TRIM_START_S = 15
METRICS_TRIM_END_S = 60

# Fallback: if FLEET is empty, fall back to NUM_CLIENTS homogeneous 'browsing'
# clients so the old behaviour (a plain client count) still works.
NUM_CLIENTS = 2
NUM_ATTACKERS = 2

# --- Autoscaler (elasticity + billing) ---
# Reference model: an Amazon EC2 Auto Scaling group behind an AWS Network Load
# Balancer (TCP listener). Every default below is the documented default of
# those services (source in the comment and in AUTOSCALER_SOURCES); a value that
# deviates from it is declared as an experimental factor.
# MIN/MAX are the group's size limits (set by the operator, no cloud default).
# MAX_REPLICAS limits the DESIRED capacity = warming + active instances; an
# instance in Terminating (draining) is detached from the group, so it is still
# billed but does not count (see MAX_COUNTS_DRAINING). That is why the billed
# count can exceed MAX_REPLICAS for up to DRAIN_TIMEOUT_SECONDS after a scale-in
# followed by a scale-out.
MIN_REPLICAS = 1
MAX_REPLICAS = 3
MAX_COUNTS_DRAINING = False
# Load signal = active connections on the LB VIP, normalized per replica.
# GROUND TRUTH: these thresholds should come from a replica's MEASURED capacity,
# not a guess. Run `sudo python3 edos_benchmark.py`: it sweeps a single
# replica's concurrency, finds its saturation knee and writes
# flows/benchmark.json; when that file exists the thresholds are loaded from it
# below (SCALE_THRESHOLDS_SOURCE says which source was used).
SCALE_UP_CONN = 50      # if conns/replica exceeds this -> scale up (placeholder)
SCALE_DOWN_CONN = 10    # if conns/replica drops below this -> scale down (placeholder)
SCALE_THRESHOLDS_SOURCE = 'defaults (no flows/benchmark.json found)'


def _load_benchmark_thresholds():
    import json as _json
    import os as _os2
    path = _os2.path.join(_os2.path.dirname(_os2.path.abspath(__file__)),
                          'flows', 'benchmark.json')
    try:
        with open(path) as fh:
            rec = _json.load(fh).get('recommended') or {}
        up, down = int(rec['SCALE_UP_CONN']), int(rec['SCALE_DOWN_CONN'])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    if up > 0 and 0 < down < up:
        return up, down, f'measured: {path}'
    return None


_bench = _load_benchmark_thresholds()
if _bench:
    SCALE_UP_CONN, SCALE_DOWN_CONN, SCALE_THRESHOLDS_SOURCE = _bench
del _bench

# Sampling interval of the load signal and of the cost integration. It is NOT
# the decision interval: samples are averaged into METRIC_PERIOD_S datapoints
# (like the CloudWatch Average statistic over a period) and the alarms below
# decide once per datapoint. 5 s gives 12 samples per datapoint and bills each
# interval with its real duration.
TICK_SECONDS = 5
# Scaling "alarms" (simple scaling policies, +1/-1 instance each):
#   scale out when SCALE_OUT_EVAL_PERIODS consecutive datapoints are above
#   SCALE_UP_CONN; scale in when the datapoints of SCALE_DOWN_STABILIZATION_S
#   (= SCALE_IN_EVAL_PERIODS periods) are all below SCALE_DOWN_CONN.
# METRIC_PERIOD_S = 60: EC2 detailed monitoring publishes 1-minute metrics and
#   target tracking evaluates metrics at 1-minute granularity
#   (https://docs.aws.amazon.com/autoscaling/application/userguide/target-tracking-scaling-policy-overview.html);
#   alarms are evaluated every minute over a sliding window
#   (https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-evaluation.html).
# 3 / 15 datapoints: the high/low alarms AWS target tracking creates (3 x 60 s
#   to scale out, 15 x 60 s to scale in). Not stated in the AWS user guides;
#   reported by AWS re:Post answers
#   (https://repost.aws/questions/QUT4xru2SdTSqtoNyt1XV3VA).
METRIC_PERIOD_S = 60
SCALE_OUT_EVAL_PERIODS = 3
SCALE_IN_EVAL_PERIODS = 15
SCALE_DOWN_STABILIZATION_S = SCALE_IN_EVAL_PERIODS * METRIC_PERIOD_S   # 900 s
# EC2 Auto Scaling default cooldown, used by simple scaling policies: 300 s
# (https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-scaling-cooldowns.html).
COOLDOWN_SECONDS = 300
# Which instance a scale-in terminates. Default = AWS's default termination
# policy: with one AZ and one launch template it falls to "closest to the next
# billing hour", ties at random (seeded). The packet capture is on the LB's
# switch port only, so terminating the initial replica (w1) is harmless.
# 'NewestInstance' / 'OldestInstance' are AWS predefined policies, usable as
# declared experimental factors.
# https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-termination-policies.html
TERMINATION_POLICY = 'Default'
# Scale-up counts the replicas still WARMING as capacity already on the way, so a
# single overload does not order a new replica every cooldown while the previous
# one warms up (AWS counts warming instances in the desired capacity for the next
# scale-out). False = naive behaviour, kept only for comparison experiments.
AUTOSCALER_COUNT_WARMING = True
COST_PER_REPLICA_SEC = 0.0001  # legacy constant, kept for reference only; the
#                                real cost now comes from PRICING below.

# --- Autoscaler realism (Phase 2) -------------------------------------------
# Lifecycle of a new replica: launched (billed from here) -> boots for
# WARMUP_SECONDS -> registered in the target group -> NLB active health checks
# every HC_INTERVAL_S; after HC_HEALTHY_THRESHOLD consecutive successes it enters
# the pool. NLB target group defaults: TCP health check, interval 30 s, healthy
# threshold 5, TCP timeout 10 s
# (https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html).
# The health checks are real TCP connects run from the LB container.
# WARMUP_SECONDS is an extra boot delay on top of the container's real boot. AWS
# documents no default VM boot time, so it is an experimental factor and 0 by
# default (the real container boot is what the health checks see).
WARMUP_SECONDS = 0
HC_INTERVAL_S = 30
HC_HEALTHY_THRESHOLD = 5
HC_TIMEOUT_S = 10
# On scale-in the replica is deregistered: no new connections, open ones keep
# flowing for the NLB deregistration delay (deregistration_delay.timeout_seconds,
# default 300 s), then it is deleted and the connections still open are cut and
# counted (cut_conns in edos_cost.csv). It is billed until deleted
# (https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html).
DRAIN_TIMEOUT_SECONDS = 300
# The NLB docs do not end deregistration early when a target has no connections;
# that is the ALB behaviour. True = ALB-like early completion (experimental).
DRAIN_EARLY_ON_ZERO_CONNS = False

AUTOSCALER_SOURCES = {
    'METRIC_PERIOD_S': 'https://docs.aws.amazon.com/autoscaling/application/userguide/target-tracking-scaling-policy-overview.html',
    'alarm_evaluation': 'https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-evaluation.html',
    'SCALE_OUT/IN_EVAL_PERIODS': 'AWS re:Post (target tracking high alarm 3x60 s, low alarm 15x60 s): https://repost.aws/questions/QUT4xru2SdTSqtoNyt1XV3VA',
    'COOLDOWN_SECONDS': 'https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-scaling-cooldowns.html',
    'health_checks': 'https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html',
    'DRAIN_TIMEOUT_SECONDS': 'https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html',
    'MAX_COUNTS_DRAINING': 'https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-lifecycle.html',
    'TERMINATION_POLICY': 'https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-termination-policies.html',
    'billing': 'https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-lifecycle.html (billed from launch)',
}

# --- Cost model: pluggable pricing profile (AWS reference) ------------------
# Total cost over the run is
#
#   C = Σ_k p_vm · R_billed(t_k) · Δt                                   (compute)
#     + Σ_k p_lcu · max(C_conn/conn_dim, R_new/newconn_dim, G_h/gb_dim) · Δt  (LB units)
#     + Σ_k p_proc · (B_in + B_out)(t_k)                     (per-GB LB processing)
#     + p_bw · Σ_k B_out(t_k)                              (data transfer OUT only)
#
# where R_billed counts every ALIVE replica (warming + active + draining), G_h is
# the processed GB/h (both directions) and B_out the bytes sent to the clients
# (inbound data transfer is free). A replica that lives less than
# billing_quantum_sec is still charged the full quantum -- which is what makes a
# yo-yo (rapid up/down) economically distinct from a sustained attack.
# In edos_cost.csv, lcu_cost = LB units + per-GB processing, bw_cost = egress.
#
# Profiles: 'aws' (NLB, the reference), 'aws_alb', 'azure', 'gcp'. The GUI lets
# you pick one (loads its defaults) and still edit any value. The active profile
# is PRICING; PRICING_CLOUD names which one it came from.
#
# Modelling notes:
#  * AWS NLB bills NLCU = max(active TCP conns/100,000, new TCP conns/s/800,
#    processed GB/h / 1); ALB bills LCU = max(active/3000, new/s/25, GB/h / 1)
#    (rule evaluations not modelled). Azure Application Gateway v2 bills a
#    capacity unit with similar dimensions. GCP Cloud Load Balancing has NO
#    connection-based unit: it bills forwarding rules + data processed per GB.
#  * The fixed hourly LB charge (NLB/ALB $0.0225/h, App Gateway ~$0.246/h, GCP
#    fwd rule ~$0.025/h) is a constant paid with or without attack, so it
#    cancels out of the EDoS overhead (NCO/EAF) and is intentionally omitted.
#  * billing_quantum_sec is the compute minimum-billing increment: AWS EC2 and
#    GCE bill per-second with a 60s minimum; Azure VMs bill per-second with no
#    such minimum (quantum ~1s), which notably softens the yo-yo compute penalty.
PRICING_PROFILES = {
    'aws': {
        'cloud': 'AWS us-east-1 (EC2 + Network Load Balancer)',
        'p_vm_per_sec': 0.0416 / 3600,   # EC2 t3.medium on-demand, $0.0416/h
        'p_lcu_per_sec': 0.006 / 3600,   # NLB, $0.006 per NLCU-hour
        'lcu_active_conn_dim': 100000.0,  # NLCU (TCP): 100,000 active connections
        'lcu_new_conn_dim': 800.0,       # NLCU (TCP): 800 new connections/s
        'lcu_processed_gb_per_h_dim': 1.0,  # NLCU (TCP): 1 GB processed per hour
        'p_processed_per_gb': 0.0,       # processed bytes are an NLCU dimension
        'p_bw_per_gb': 0.09,             # EC2 data transfer OUT to Internet, ~$0.09/GB
        'billing_quantum_sec': 60.0,     # EC2 per-second billing, 60s minimum
        'sources': {
            'p_vm_per_sec': 'AWS EC2 t3.medium on-demand us-east-1 ($0.0416/h)',
            'p_lcu_per_sec': 'https://aws.amazon.com/elasticloadbalancing/pricing/ (NLB $0.006 per NLCU-hour, us-east-1)',
            'lcu_dims': 'https://aws.amazon.com/elasticloadbalancing/pricing/ (NLCU TCP: 800 new conn/s, 100,000 active conn sampled per minute, 1 GB processed/h; highest dimension billed)',
            'p_bw_per_gb': 'AWS EC2 data transfer OUT to Internet (~$0.09/GB); inbound free',
            'billing_quantum_sec': 'AWS EC2 per-second billing, 60s minimum',
            'note': 'NLB hourly charge ($0.0225/h) omitted as an attack-independent constant',
        },
    },
    'aws_alb': {
        'cloud': 'AWS us-east-1 (EC2 + Application Load Balancer)',
        'p_vm_per_sec': 0.0416 / 3600,   # EC2 t3.medium on-demand, $0.0416/h
        'p_lcu_per_sec': 0.008 / 3600,   # ALB, $0.008 per LCU-hour
        'lcu_active_conn_dim': 3000.0,   # ALB LCU: 3000 active connections
        'lcu_new_conn_dim': 25.0,        # ALB LCU: 25 new connections/s
        'lcu_processed_gb_per_h_dim': 1.0,  # ALB LCU: 1 GB processed/h (EC2 targets)
        'p_processed_per_gb': 0.0,
        'p_bw_per_gb': 0.09,             # EC2 data transfer OUT, ~$0.09/GB
        'billing_quantum_sec': 60.0,     # EC2 per-second billing, 60s minimum
        'sources': {
            'p_vm_per_sec': 'AWS EC2 t3.medium on-demand us-east-1 ($0.0416/h)',
            'p_lcu_per_sec': 'https://aws.amazon.com/elasticloadbalancing/pricing/ (ALB $0.008 per LCU-hour)',
            'lcu_dims': 'https://aws.amazon.com/elasticloadbalancing/pricing/ (ALB LCU: 25 new conn/s, 3000 active conn, 1 GB/h; rule evaluations not modelled)',
            'p_bw_per_gb': 'AWS EC2 data transfer OUT (~$0.09/GB); inbound free',
            'billing_quantum_sec': 'AWS EC2 per-second billing, 60s minimum',
            'note': 'ALB hourly charge ($0.0225/h) omitted as an attack-independent constant',
        },
    },
    'azure': {
        'cloud': 'Azure East US',
        'p_vm_per_sec': 0.0416 / 3600,   # VM B2s (2 vCPU/4GB) Linux, $0.0416/h
        'p_lcu_per_sec': 0.008 / 3600,   # App Gateway Standard_V2, $0.008/CU-hour
        'lcu_active_conn_dim': 2500.0,   # App Gateway CU: 2500 persistent connections
        'lcu_new_conn_dim': 50.0,        # Standard_V2: 50 new conn/s per compute unit
        # CU throughput dimension 2.22 Mbps = 2.22e6/8 B/s x 3600 s = 0.999 GB/h.
        'lcu_processed_gb_per_h_dim': 2.22e6 / 8 * 3600 / 1e9,
        'p_processed_per_gb': 0.0,
        'p_bw_per_gb': 0.087,            # Azure egress, ~$0.087/GB (ingress free)
        'billing_quantum_sec': 1.0,      # Azure VM per-second billing, no 60s minimum
        'sources': {
            'p_vm_per_sec': 'Azure VM Standard_B2s Linux East US (~$0.0416/h)',
            'p_lcu_per_sec': 'Azure Application Gateway Standard_V2 ($0.008/CU-hour)',
            'lcu_dims': 'App Gateway v2 CU: 2500 persistent conn, 50 new conn/s, 2.22 Mbps',
            'p_bw_per_gb': 'Azure bandwidth egress (~$0.087/GB); ingress free',
            'billing_quantum_sec': 'Azure VM per-second billing (no 60s minimum)',
            'note': 'Fixed gateway charge (~$0.246/h) omitted as an attack-independent constant; '
                    'values carried over from the previous profile, not re-verified',
        },
    },
    'gcp': {
        'cloud': 'GCP us-central1',
        'p_vm_per_sec': 0.0335 / 3600,   # e2-medium on-demand, ~$0.0335/h
        'p_lcu_per_sec': 0.0,            # GCP LB has NO connection-based unit
        'lcu_active_conn_dim': 0.0,      # inert (no connection unit)
        'lcu_new_conn_dim': 0.0,         # inert (no connection unit)
        'lcu_processed_gb_per_h_dim': 0.0,
        'p_processed_per_gb': 0.008 * 1e9 / 2**30,  # LB data processed, $0.008/GiB
        'p_bw_per_gb': 0.12,             # GCP internet egress (~$0.12/GB)
        'billing_quantum_sec': 60.0,     # GCE per-second billing, 1-minute minimum
        'sources': {
            'p_vm_per_sec': 'GCP Compute Engine e2-medium us-central1 (~$0.0335/h)',
            'p_lcu_per_sec': 'GCP Cloud LB has no connection unit -> 0',
            'p_processed_per_gb': 'GCP Cloud LB data processed ($0.008/GiB), carried over from the previous profile, not re-verified',
            'p_bw_per_gb': 'GCP internet egress (~$0.12/GB); ingress free',
            'billing_quantum_sec': 'GCE per-second billing, 1-minute minimum',
            'note': 'Forwarding-rule charge (~$0.025/h) omitted as an attack-independent constant',
        },
    },
}

# Active profile (the GUI can switch this and edit any value).
PRICING_CLOUD = 'aws'
import copy as _copy
PRICING = _copy.deepcopy(PRICING_PROFILES[PRICING_CLOUD])
del _copy

# --- Attack model (slowhttptest driven) ---
# ATTACK_MODE: "sustained" keeps the service pinned at MAX; "yoyo" pulses the
# load to force repeated scale-up/scale-down cycles (classic EDoS).
ATTACK_MODE = 'yoyo'  # sustained | yoyo
SLOW_TEST = 'slowloris'   # slowloris | slowpost | slowread | mimic
SLOW_CONNS = 200          # slowhttptest -c : concurrent connections per attacker
SLOW_RATE = 50            # slowhttptest -r : connections opened per second
SLOW_INTERVAL = 3        # slowhttptest -i : seconds between follow-up data
# yoyo pulse timing MUST respect the replica lifecycle, or the service never
# actually scales back down between pulses and the "yoyo" degenerates into a
# "sustained" run (capacity only grows). With S = MAX_REPLICAS - MIN_REPLICAS
# scaling steps per pulse:
#   PULSE_ON  >= (SCALE_OUT_EVAL_PERIODS + 1) * METRIC_PERIOD_S   scale-out alarm
#                                                    (+1 period: unaligned window)
#              + (S - 1) * COOLDOWN_SECONDS           one more step per cooldown
#              + WARMUP_SECONDS + HC_HEALTHY_THRESHOLD * HC_INTERVAL_S
#                                                    boot + health checks (last replica)
#              = 240 + 300 + 0 + 150 = 690 s  -> 720 s
#   PULSE_OFF >= (SCALE_IN_EVAL_PERIODS + 1) * METRIC_PERIOD_S    scale-in alarm
#              + (S - 1) * COOLDOWN_SECONDS + DRAIN_TIMEOUT_SECONDS
#              = 960 + 300 + 300 = 1560 s  -> 1620 s (one tick of slack per step)
# The cycle is long (36 min) because the AWS defaults are: 3-of-3 one-minute
# datapoints to scale out, 15-of-15 to scale in, 300 s cooldown and 300 s
# deregistration delay.
PULSE_ON = 720            # yoyo: seconds attacking

# --- Atacante MIMETICO (SLOW_TEST = 'mimic'; exploratorio) -------------------
# Cada atacante (uma origem, um IP) roda MIMIC_CONNS sessoes concorrentes do
# gerador benigno (client_profiles.py, perfil MIMIC_PROFILE), sem slowhttptest.
# MIMIC_THINK_SCALE multiplica todos os think-times: 1.0 = identico ao benigno;
# < 1 segura conexao por mais tempo (mais carga por origem, menos furtivo).
# NUM_ATTACKERS vira o numero de ORIGENS (ate ~152: .103-.254).
MIMIC_CONNS = 2
MIMIC_PROFILE = 'mixed'
MIMIC_THINK_SCALE = 1.0
PULSE_OFF = 1620          # yoyo: seconds idle

# Slow Read (-X) shaping: a small advertised window + slow read cadence keeps the
# server-side connections established for the whole run (otherwise slowread
# finishes reading quickly and the connections close). Ignored by other tests.
SLOW_READ_INTERVAL = 5    # slowhttptest -n : seconds between read operations
SLOW_READ_WIN_LO = 512    # slowhttptest -w : lower bound of advertised window (bytes)
SLOW_READ_WIN_HI = 1024   # slowhttptest -y : upper bound of advertised window (bytes)
SLOW_READ_BYTES = 32      # slowhttptest -z : bytes read from the buffer per read()

TARGET_VIP = lb_vip
TARGET_PORT = 80

# --- Capture / dataset ---
# tshark rotates the pcap every PCAP_ROTATE_SECONDS. A larger value cuts fewer
# long slow connections at a rotation boundary (fewer SYN-less halves for
# CICFlowMeter to mis-direction), complementing the flip-robust labelling.
PCAP_ROTATE_SECONDS = 300

# --- Health check (abort early instead of capturing an empty run) ---
HEALTHCHECK_RETRIES = 12
HEALTHCHECK_INTERVAL = 3   # seconds between attempts

# --- Capacity benchmark (edos_benchmark.py) ---
# Sweeps simultaneous-connection levels against ONE replica to find its
# saturation knee, giving the autoscaler thresholds a measured basis.
BENCH_LEVELS = [10, 25, 50, 75, 100, 125, 150, 200, 250, 300]
BENCH_DURATION = 8           # seconds of load per level
BENCH_SLO_SUCCESS = 0.99     # min success rate for a level to count as "healthy"
BENCH_SLO_P95_MS = 500       # max p95 latency (ms) for a level to count as "healthy"
BENCH_STOP_AFTER_FAILS = 2   # stop the sweep after this many consecutive failing levels
# Derive thresholds from the measured knee: scale up at TARGET_UTIL of capacity,
# scale down below DOWN_UTIL (hysteresis). These replace the arbitrary defaults.
SCALE_TARGET_UTIL = 0.75
SCALE_DOWN_UTIL = 0.25

# --- Replica size (Apache worker ceiling) ---
# 0 = the image default (Ubuntu apache2, mpm_event: MaxRequestWorkers 150).
# N > 0 = a smaller instance: every replica (and the benchmark replica) gets
# MaxRequestWorkers = N. The Apache docs size MaxRequestWorkers by the RAM
# available ("divide [the average process size] into your total available
# memory"), so a smaller N stands for a smaller instance type:
# https://httpd.apache.org/docs/2.4/misc/perf-tuning.html
# Used to put the benign load close to the scale-out target, as target tracking
# does in production ("the actual metric value should be at or just below the
# target value"): https://docs.aws.amazon.com/autoscaling/ec2/userguide/as-scaling-target-tracking.html
# Re-run edos_benchmark.py with the same N: it then writes
# flows/benchmark_w<N>.json, and the thresholds come from there.
REPLICA_MAX_WORKERS = 0


def apache_capacity_cmd(n):
    """Shell command (for docker exec) that caps the replica's Apache at n
    workers and restarts it. ThreadLimit/ServerLimit only change on a full
    restart, hence `restart` and not `graceful`."""
    n = int(n)
    conf = (
        "<IfModule mpm_event_module>\\n"
        f"  ServerLimit 1\\n  StartServers 1\\n  ThreadLimit {n}\\n"
        f"  ThreadsPerChild {n}\\n  MinSpareThreads 1\\n"
        f"  MaxSpareThreads {n}\\n  MaxRequestWorkers {n}\\n"
        "</IfModule>\\n"
        "<IfModule mpm_worker_module>\\n"
        f"  ServerLimit 1\\n  StartServers 1\\n  ThreadLimit {n}\\n"
        f"  ThreadsPerChild {n}\\n  MinSpareThreads 1\\n"
        f"  MaxSpareThreads {n}\\n  MaxRequestWorkers {n}\\n"
        "</IfModule>\\n"
        "<IfModule mpm_prefork_module>\\n"
        f"  StartServers 1\\n  MinSpareServers 1\\n  MaxSpareServers {n}\\n"
        f"  ServerLimit {n}\\n  MaxRequestWorkers {n}\\n"
        "</IfModule>\\n")
    return ("bash -c \"printf '" + conf + "' > "
            "/etc/apache2/conf-enabled/zz-capacidade.conf && "
            "service apache2 restart >/dev/null 2>&1\"")

# --- Output: uma pasta por rodada ---
# Cada rodada grava tudo (capturas, final_report.csv, edos_cost.csv, qos_l*.csv,
# pyDash, manifesto, métricas, gráfico e logs) em
# RESULTS_DIR/<EXPERIMENT_NAME>_<AAAAMMDD_HHMMSS>/ (ver edos_rodadas.py).
EXPERIMENT_NAME = ''      # vazio = nome automático, ex.: yoyo-slowloris-2atk-seed1337
RESULTS_DIR = 'rodadas'   # relativo a lst2.0/demonstration
RUN_DIR = ''              # preenchido pela GUI; vazio = o edos.py cria a pasta
# Caminhos dentro da pasta da rodada (o edos.py troca pelo caminho completo ao iniciar).
COST_CSV = 'edos_cost.csv'
RUN_MANIFEST = 'run_manifest.json'

# --- Experiment duration (0 = unlimited, stop with CTRL+C) ---
# Default spans 2 full yoyo cycles (2 x (PULSE_ON+PULSE_OFF) = 2 x 2340 s =
# 4680 s, ~78 min), so a default run shows a repeated scale-out/scale-in.
# 3 cycles = 7020 s.
EXPERIMENT_DURATION = 4680

# --- Runtime overrides (used by edos_gui.py) ---
# The GUI writes a temporary .edos_overrides.py with the form values and starts
# edos.py / edos_benchmark.py with --gui-overrides. Only then are the overrides
# applied: a file left behind by a crashed GUI used to change the next run
# started by hand (that is how pyDash shaping varied between runs).
# OVERRIDES_APPLIED lists the keys that came from the file (saved in the
# run manifest).
import os as _os
import sys as _sys
OVERRIDES_APPLIED = []
_override_path = _os.path.join(
    _os.path.dirname(_os.path.abspath(__file__)), '.edos_overrides.py')
if _os.path.isfile(_override_path):
    if '--gui-overrides' in _sys.argv:
        _ns = {}
        with open(_override_path) as _f:
            exec(compile(_f.read(), _override_path, 'exec'), globals(), _ns)
        globals().update(_ns)
        OVERRIDES_APPLIED = sorted(k for k in _ns if not k.startswith('_'))
        del _f, _ns
    else:
        print(f"[edos_config] AVISO: {_override_path} ignorado (sobra de uma "
              "rodada da GUI); usando os valores do edos_config.py.",
              file=_sys.stderr)
del _override_path, _os, _sys

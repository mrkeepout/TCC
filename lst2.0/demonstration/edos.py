#!/usr/bin/env python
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

# Brief: EDoS (Economic Denial of Sustainability) experiment orchestrator.
# Builds an elastic cloud service (load balancer + autoscaled web pool behind an
# SDN switch), runs benign clients and slowhttptest-driven attackers, and meters
# the cost the attack inflates. Mirrors the structure of cidds.py. Press CTRL+C
# once to tear everything down and emit the flow + cost reports.

import json
import signal
import shlex
import subprocess
import sys
import tempfile
import time
from glob import glob
from os import cpu_count
from pathlib import Path
from urllib.parse import quote

from host import Host
from switch import Switch
from controller import Controller
from cicflowmeter import CICFlowMeter
from pydash_runner import check_r2a_algorithm, stage_pydash_source

import edos_config as cfg
import edos_labeling
import edos_rodadas
from edos_autoscaler import Autoscaler

nodes = {}
autoscaler = None
RUN_START = time.time()
PYDASH_CLIENTS = set()
# Pasta desta rodada (RESULTS_DIR/<nome>_<AAAAMMDD_HHMMSS>); definida em setupRunDir().
RUN_DIR = None
RUN_LOG = None


def printTerm(string: str) -> None:
    print(string, flush=True)
    if RUN_LOG is not None:
        try:
            with open(RUN_LOG, 'a', encoding='utf-8') as f:
                f.write(f"{time.strftime('%H:%M:%S')} {string}\n")
        except OSError:
            pass


def setupRunDir() -> None:
    # Cada rodada tem a sua pasta: nada de uma rodada anterior (qos_l*.csv,
    # pcaps, pyDash) entra nas métricas desta. A GUI já cria a pasta e passa
    # RUN_DIR; rodando o edos.py direto, ela é criada aqui.
    global RUN_DIR, RUN_LOG
    if getattr(cfg, 'RUN_DIR', ''):
        RUN_DIR = Path(cfg.RUN_DIR).expanduser().resolve()
        RUN_DIR.mkdir(parents=True, exist_ok=True)
    else:
        values = {k: getattr(cfg, k) for k in (
            'EXPERIMENT_NAME', 'RESULTS_DIR', 'ATTACK_MODE', 'SLOW_TEST',
            'NUM_ATTACKERS', 'SEED') if hasattr(cfg, k)}
        RUN_DIR = edos_rodadas.new_run_dir(values, RUN_START).resolve()
    (RUN_DIR / 'pcap').mkdir(exist_ok=True)
    (RUN_DIR / 'logs').mkdir(exist_ok=True)
    cfg.RUN_DIR = str(RUN_DIR)
    cfg.COST_CSV = str(RUN_DIR / 'edos_cost.csv')
    cfg.RUN_MANIFEST = str(RUN_DIR / 'run_manifest.json')
    RUN_LOG = RUN_DIR / 'logs' / 'edos.log'
    printTerm(f"[EDoS] Pasta da rodada: {RUN_DIR}")


# --- Topology building blocks --------------------------------------------
def createBridge(name: str) -> None:
    printTerm(f"[EDoS] Criando o switch {name}")
    # As capturas vão direto para a pasta da rodada.
    nodes[name] = Switch(name, str(RUN_DIR / 'pcap'), '/home/pcap')
    nodes[name].run('mkdir /home/pcap > /dev/null 2>&1')
    nodes[name].instantiate()
    printTerm("[EDoS]   subindo o container")
    nodes[name].setIp(cfg.br_ip, cfg.mask)
    printTerm(f"[EDoS]   IP {cfg.br_ip}")
    nodes[name].connectToInternet(cfg.gateway, cfg.mask)
    printTerm("[EDoS]   ligando à internet pelo host")


def createController(name: str, bridgeName: str) -> None:
    printTerm(f"[EDoS] Criando o controlador {name}")
    nodes[name] = Controller(name)
    nodes[name].instantiate()
    nodes[name].connect(nodes[bridgeName])
    nodes[name].setIp(cfg.controller_ip, cfg.mask, nodes[bridgeName])
    nodes[name].initController(cfg.controller_ip, cfg.controller_port)
    nodes[bridgeName].setController(cfg.controller_ip, cfg.controller_port)
    printTerm(f"[EDoS]   controlador Ryu no ar em "
              f"{cfg.controller_ip}:{cfg.controller_port}")


def attachHost(node: Host, ip: str) -> None:
    # Single /24 behind the bridge: connect, address, default gateway (Internet).
    node.connect(nodes['br0'])
    node.setIp(ip, cfg.mask, nodes['br0'])
    node.setDefaultGateway(cfg.gateway, nodes['br0'])


def createLoadBalancer() -> None:
    printTerm(f"[EDoS] Criando o balanceador de carga lb ({cfg.lb_vip})")
    nodes['lb'] = Host('lb')
    nodes['lb'].instantiate(cfg.linuxclient)
    attachHost(nodes['lb'], cfg.lb_vip)
    subprocess.run(
        ["docker", "cp", "loadbalancer/lb.py", "lb:/home/lb.py"],
        check=True, capture_output=True, text=True)


def startLoadBalancer() -> None:
    printTerm("[EDoS]   iniciando o proxy round-robin no VIP")
    args = [
        "python3", "/home/lb.py", cfg.lb_vip, str(cfg.TARGET_PORT),
        "/home/backends.txt",
    ]
    command = shlex.join(args) + " > /home/lb.log 2>&1 &"
    result = nodes['lb'].run("bash -c " + shlex.quote(command))
    if result.returncode:
        raise RuntimeError(
            "Não foi possível iniciar o load balancer: "
            + result.stderr.decode("utf-8", "replace"))


def expandFleet() -> list:
    # Flatten the declarative FLEET ({profile, count}, ...) into one profile name
    # per client container. Fall back to NUM_CLIENTS homogeneous 'browsing'
    # clients if FLEET is empty, preserving the old "just a client count" usage.
    fleet = getattr(cfg, 'FLEET', None)
    if not fleet:
        return ['browsing'] * cfg.NUM_CLIENTS
    profiles = []
    for entry in fleet:
        profile = entry['profile']
        if profile == 'pydash' and not getattr(cfg, 'PYDASH_ENABLED', False):
            continue
        profiles.extend([profile] * int(entry.get('count', 1)))
    return profiles


def preparePydash() -> None:
    if not getattr(cfg, 'PYDASH_ENABLED', False):
        return
    if cfg.TARGET_PORT != 80:
        raise ValueError(
            "The local pyDash ConnectionHandler uses HTTP port 80; "
            "set TARGET_PORT=80 for the pyDash profile")
    if not cfg.PYDASH_SOURCE_DIR or not cfg.PYDASH_MEDIA_DIR:
        raise ValueError(
            "PYDASH_ENABLED=True requires PYDASH_SOURCE_DIR and PYDASH_MEDIA_DIR "
            "(export them as environment variables or set them in the GUI)")
    source = Path(cfg.PYDASH_SOURCE_DIR).expanduser().resolve()
    media = Path(cfg.PYDASH_MEDIA_DIR).expanduser().resolve()
    mpd = Path(cfg.PYDASH_MPD_FILE)
    if not (source / "main.py").is_file() or not (source / "dash_client.json").is_file():
        raise FileNotFoundError(
            f"PYDASH_SOURCE_DIR must contain main.py and dash_client.json: {source}")
    if not media.is_dir():
        raise FileNotFoundError(
            f"Set PYDASH_MEDIA_DIR to a local DASH asset directory: {media}")
    if mpd.is_absolute() or ".." in mpd.parts or not (media / mpd).is_file():
        raise FileNotFoundError(
            f"PYDASH_MPD_FILE must name an MPD file inside {media}: {mpd}")
    media_url_path = Path(cfg.PYDASH_MEDIA_URL_PATH)
    if media_url_path.is_absolute() or ".." in media_url_path.parts:
        raise ValueError("PYDASH_MEDIA_URL_PATH must be a relative URL path")
    # Fail before building the topology, not when the first client starts.
    check_r2a_algorithm(
        source, getattr(cfg, 'PYDASH_R2A_ALGORITHM', 'R2A_AverageThroughput'))

    check = subprocess.run(
        ["docker", "image", "inspect", cfg.pydashclient],
        capture_output=True, text=True)
    if check.returncode == 0:
        return
    if not getattr(cfg, 'PYDASH_BUILD_IMAGE', False):
        raise RuntimeError(
            f"Docker image {cfg.pydashclient} is missing; build "
            "lst2.0/docker/pydash_client or enable PYDASH_BUILD_IMAGE")
    context = Path(__file__).resolve().parent.parent / "docker" / "pydash_client"
    printTerm(f"[EDoS] Construindo a imagem do pyDash {cfg.pydashclient}")
    subprocess.run(
        ["docker", "build", "--tag", cfg.pydashclient, str(context)],
        check=True)


def createPydashClient(node: Host, client_id: int) -> None:
    source = Path(cfg.PYDASH_SOURCE_DIR).expanduser().resolve()
    media_url_path = cfg.PYDASH_MEDIA_URL_PATH.strip("/")
    mpd_path = quote(Path(cfg.PYDASH_MPD_FILE).as_posix(), safe="/")
    mpd_url = f"http://{cfg.TARGET_VIP}/{media_url_path}/{mpd_path}"

    with tempfile.TemporaryDirectory(prefix="lst-pydash-") as staging:
        staged = Path(staging) / "pydash"
        stage_pydash_source(
            source, staged, mpd_url=mpd_url,
            r2a_algorithm=getattr(
                cfg, 'PYDASH_R2A_ALGORITHM', 'R2A_AverageThroughput'),
            traffic_shaping=getattr(cfg, 'PYDASH_TRAFFIC_SHAPING', False))
        subprocess.run(
            ["docker", "cp", str(staged) + "/.", f"{node.getNodeName()}:/home/pydash"],
            check=True, capture_output=True, text=True)

    subprocess.run(
        ["docker", "cp", "pydash_runner.py",
         f"{node.getNodeName()}:/home/pydash_runner.py"],
        check=True, capture_output=True, text=True)
    subprocess.run(
        ["docker", "exec", node.getNodeName(), "mkdir", "-p",
         "/home/pydash/results"],
        check=True, capture_output=True, text=True)

    command = shlex.join([
        "python3", "/home/pydash_runner.py",
        "--source", "/home/pydash",
        "--log", "/home/pydash.log",
        "--events", "/home/pydash_events.csv",
        "--summary", "/home/pydash_qoe.json",
        "--segments", "/home/pydash_segments.csv",
        "--max-buffer-s", str(getattr(cfg, 'PYDASH_MAX_BUFFER_S', 20)),
        "--loop" if getattr(cfg, 'PYDASH_LOOP', True) else "--no-loop",
        "--retries", str(getattr(cfg, 'PYDASH_RETRIES', 2)),
        "--retry-wait-s", str(getattr(cfg, 'PYDASH_RETRY_WAIT_S', 1.0)),
        # Safety net only: the teardown's SIGTERM is the real stop; the player
        # starts before signal.alarm, so the same deadline would end it early.
        "--duration", str(cfg.EXPERIMENT_DURATION + 60
                          if cfg.EXPERIMENT_DURATION > 0 else 0),
    ]) + " > /home/pydash_runner.log 2>&1 &"
    result = node.run("bash -c " + shlex.quote(command))
    if result.returncode:
        raise RuntimeError(
            f"Could not start pyDash client {node.getNodeName()}: "
            + result.stderr.decode("utf-8", "replace"))
    PYDASH_CLIENTS.add(node.getNodeName())


def shapeClientLink(name: str) -> None:
    # Limit a benign client's access link to CLIENT_BW_MBIT (token bucket), in
    # both directions: the switch-side veth end shapes what the client
    # downloads, the client-side end what it uploads. LST names the veth end in
    # node X's namespace towards node Y as X+Y (br0l1 / l1br0).
    rate = getattr(cfg, 'CLIENT_BW_MBIT', 0)
    if not rate:
        return
    # ~10 ms of traffic at the line rate, never below 32 kB (tbf needs a burst
    # of at least rate/HZ).
    burst = max(int(rate * 1e6 / 8 / 100), 32000)
    for netns, dev in (('br0', f'br0{name}'), (name, f'{name}br0')):
        cmd = (f"ip netns exec {netns} tc qdisc replace dev {dev} root tbf "
               f"rate {rate}mbit burst {burst} latency 50ms")
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if r.returncode:
            # A silently unshaped client would invalidate the QoE comparison.
            raise RuntimeError(
                f"Não foi possível limitar a banda de {name} em {dev}: "
                f"{r.stderr.strip()}")
    printTerm(f"[EDoS]   banda de {name} limitada a {rate} Mbit/s")


def createClients() -> None:
    profiles = expandFleet()
    seed = getattr(cfg, 'SEED', 0)
    # Clients run with --duration 0 (until killed) instead of EXPERIMENT_DURATION.
    # Each client counted its deadline from its own start, and clients start one
    # after another, so the benign load dropped off in a staircase over the last
    # ~40 s of the run and the window detector raised false alarms there. The
    # teardown now ends every client at the same instant; QoS rows are written
    # line-buffered, so nothing recorded before teardown is lost.
    for i, profile in enumerate(profiles, start=1):
        name = f"l{i}"
        printTerm(f"[EDoS] Criando o cliente legítimo {name} (perfil {profile})")
        nodes[name] = Host(name)
        image = cfg.pydashclient if profile == 'pydash' else cfg.linuxclient
        nodes[name].instantiate(image)
        attachHost(nodes[name], cfg.client_ip(i))
        shapeClientLink(name)
        if profile == 'pydash':
            createPydashClient(nodes[name], i)
        else:
            nodes[name].copyLocalToContainer(
                'client_profiles.py', '/home/client_profiles.py')
            nodes[name].run(
                f"bash -c 'python3 /home/client_profiles.py "
                f"--profile {profile} --target {cfg.TARGET_VIP} "
                f"--port {cfg.TARGET_PORT} --seed {seed} --client-id {i} "
                f"--duration 0 --qos-csv /home/client_qos.csv "
                f"> /home/client.log 2>&1 &'")


def createAttackers() -> None:
    for i in range(1, cfg.NUM_ATTACKERS + 1):
        name = f"a{i}"
        printTerm(f"[EDoS] Criando o atacante {name} (modo {cfg.ATTACK_MODE})")
        nodes[name] = Host(name)
        nodes[name].instantiate(cfg.linuxclient)
        attachHost(nodes[name], cfg.attacker_ip(i))
        if cfg.SLOW_TEST == 'mimic':
            # Atacante mimético: sessões do gerador benigno (client_profiles.py)
            # saindo desta origem. Ver edos_attack/mimic_attacker.py.
            nodes[name].copyLocalToContainer('client_profiles.py',
                                             '/home/client_profiles.py')
            nodes[name].copyLocalToContainer('edos_attack/mimic_attacker.py',
                                             '/home/mimic_attacker.py')
            nodes[name].run(
                f"bash -c 'python3 /home/mimic_attacker.py --name {name} "
                f"--mode {cfg.ATTACK_MODE} --target {cfg.TARGET_VIP} "
                f"--port {cfg.TARGET_PORT} --conns {cfg.MIMIC_CONNS} "
                f"--profile {cfg.MIMIC_PROFILE} "
                f"--think-scale {cfg.MIMIC_THINK_SCALE} "
                f"--pulse-on {cfg.PULSE_ON} --pulse-off {cfg.PULSE_OFF} "
                f"--duration {cfg.EXPERIMENT_DURATION} --seed {cfg.SEED} "
                f"--origin-id {i} > /home/attacker.log 2>&1 &'")
            continue
        nodes[name].copyLocalToContainer('edos_attack/edos_attacker.py',
                                         '/home/edos_attacker.py')
        nodes[name].run(
            f"bash -c 'python3 /home/edos_attacker.py --name {name} "
            f"--mode {cfg.ATTACK_MODE} --target {cfg.TARGET_VIP} "
            f"--port {cfg.TARGET_PORT} --test {cfg.SLOW_TEST} "
            f"--conns {cfg.SLOW_CONNS} --rate {cfg.SLOW_RATE} "
            f"--interval {cfg.SLOW_INTERVAL} --pulse-on {cfg.PULSE_ON} "
            f"--pulse-off {cfg.PULSE_OFF} --duration {cfg.EXPERIMENT_DURATION} "
            f"--read-interval {cfg.SLOW_READ_INTERVAL} "
            f"--read-win-lo {cfg.SLOW_READ_WIN_LO} "
            f"--read-win-hi {cfg.SLOW_READ_WIN_HI} "
            f"--read-bytes {cfg.SLOW_READ_BYTES} > /home/attacker.log 2>&1 &'")


# --- Pre-flight: health check + run manifest ------------------------------
def healthCheck() -> None:
    # Confirm the VIP actually serves before we start capturing/attacking, so a
    # topology that didn't come up aborts early instead of producing a silently
    # empty run. Drives the LB container itself, which proxies to the pool.
    retries = getattr(cfg, 'HEALTHCHECK_RETRIES', 12)
    interval = getattr(cfg, 'HEALTHCHECK_INTERVAL', 3)
    url = f"http://{cfg.TARGET_VIP}:{cfg.TARGET_PORT}/"
    printTerm(f"[EDoS] Esperando o serviço responder em {url}...")
    for attempt in range(1, retries + 1):
        r = subprocess.run(f"docker exec lb wget -q -T 4 -O - {url}",
                           shell=True, capture_output=True)
        if r.returncode == 0:
            printTerm(f"[EDoS]   serviço respondendo (tentativa {attempt})")
            return
        time.sleep(interval)
    raise Exception(
        f"VIP {url} did not serve after {retries} attempts -- aborting "
        f"(topology/load balancer/replica did not come up)")


def checkPydashMedia() -> None:
    if not getattr(cfg, 'PYDASH_ENABLED', False):
        return
    media_url_path = cfg.PYDASH_MEDIA_URL_PATH.strip("/")
    mpd_path = quote(Path(cfg.PYDASH_MPD_FILE).as_posix(), safe="/")
    url = (f"http://{cfg.TARGET_VIP}:{cfg.TARGET_PORT}/"
           f"{media_url_path}/{mpd_path}")
    result = subprocess.run(
        ["docker", "exec", "lb", "wget", "-q", "-T", "8", "-O", "/dev/null", url],
        capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(
            f"pyDash MPD is not reachable through the VIP ({url}): "
            f"{result.stderr.strip()}")


def writeManifest() -> None:
    # A dataset must be regenerable: record exactly what produced this run (git
    # SHA, seed, effective config, fleet, timing) so a later split-by-run can be
    # reconstructed. Any JSON-serializable public config value is captured.
    def effective_config():
        out = {}
        for k in dir(cfg):
            if k.startswith('_'):
                continue
            v = getattr(cfg, k)
            if callable(v) or type(v).__name__ == 'module':
                continue
            try:
                json.dumps(v)
                out[k] = v
            except TypeError:
                pass
        return out

    sha = subprocess.run("git rev-parse HEAD", shell=True,
                         capture_output=True).stdout.decode('utf8', 'ignore').strip()
    # Only tracked files say whether the code differs from git_sha; untracked
    # notes in the checkout made every run look dirty.
    dirty = subprocess.run("git status --porcelain --untracked-files=no", shell=True,
                           capture_output=True).stdout.decode('utf8', 'ignore').strip()
    manifest = {
        'git_sha': sha or 'unknown',
        'git_dirty': bool(dirty),
        'timestamp_iso': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'timestamp_epoch': int(RUN_START),
        'seed': getattr(cfg, 'SEED', 0),
        'duration': getattr(cfg, 'EXPERIMENT_DURATION', 0),
        'fleet_expanded': expandFleet(),
        'config': effective_config(),
    }
    with open(cfg.RUN_MANIFEST, 'w') as f:
        json.dump(manifest, f, indent=2)
    printTerm(f"[EDoS] Configuração da rodada salva em {cfg.RUN_MANIFEST} "
              f"(git {(sha or 'desconhecido')[:8]}"
              f"{' com alterações não commitadas' if dirty else ''}, "
              f"seed {getattr(cfg, 'SEED', 0)})")


# --- Teardown / reporting -------------------------------------------------
def stopPydashClient(name: str, timeout: float = 15.0) -> None:
    # The runner writes pydash_qoe.json only when the player stops. If the run
    # ends before the video does, ask it to stop (SIGTERM) so it still writes
    # a partial summary, and wait for that file before copying it out.
    subprocess.run(
        ["docker", "exec", name, "pkill", "-TERM", "-f", "/home/pydash_runner.py"],
        capture_output=True, text=True)
    deadline = time.time() + timeout
    while time.time() < deadline:
        done = subprocess.run(
            ["docker", "exec", name, "test", "-f", "/home/pydash_qoe.json"],
            capture_output=True)
        if done.returncode == 0:
            return
        time.sleep(0.5)
    printTerm(f"[EDoS] AVISO: o pyDash em {name} não gravou o resumo de QoE "
              f"em {timeout:.0f}s")


def isClientName(name: str) -> bool:
    # Benign clients are l1, l2, ... The load balancer is 'lb', which also starts
    # with 'l': testing startswith('l') made the log collection ask 'lb' for a
    # client.log and never copy lb.log.
    return name.startswith('l') and name[1:].isdigit()


def collectClientQoS():
    # Pull each benign client's per-request QoS log OUT of its container before
    # the container is destroyed -- otherwise the data (latency/success of the
    # legitimate user, i.e. the attack's collateral damage) dies with it.
    for name, node in nodes.items():
        if not isClientName(name):
            continue
        if name in PYDASH_CLIENTS:
            stopPydashClient(name)
            destination = RUN_DIR / f'pydash_{name}'
            destination.mkdir(parents=True, exist_ok=True)
            for remote_name in (
                "pydash.log", "pydash_runner.log",
                "pydash_events.csv", "pydash_qoe.json", "pydash_segments.csv",
            ):
                result = subprocess.run(
                    ["docker", "cp", f"{name}:/home/{remote_name}",
                     str(destination / remote_name)],
                    capture_output=True, text=True)
                if result.returncode:
                    printTerm(
                        f"[EDoS] AVISO: {remote_name} não veio de {name}: "
                        f"{result.stderr.strip()}")
            results_dir = destination / "results"
            results_dir.mkdir(exist_ok=True)
            result = subprocess.run(
                ["docker", "cp", f"{name}:/home/pydash/results/.",
                 str(results_dir)],
                capture_output=True, text=True)
            if result.returncode:
                printTerm(
                    f"[EDoS] AVISO: gráficos do pyDash indisponíveis para "
                    f"{name}: {result.stderr.strip()}")
            continue
        try:
            node.copyContainerToLocal('/home/client_qos.csv',
                                      str(RUN_DIR / f'qos_{name}.csv'))
        except Exception:
            pass  # a client that never wrote a QoS file just has nothing to copy


def collectContainerLogs():
    # Logs de dentro dos containers (balanceador, clientes, atacantes) somem
    # com eles; copia para logs/ da rodada antes de apagar.
    wanted = {'lb': ['lb.log']}
    for name in nodes:
        if name.startswith('a'):
            # slowhttptest.log says why each run ended (needed to explain the
            # gaps between relaunches inside an ON pulse).
            wanted[name] = ['attacker.log', 'slowhttptest.log']
        elif isClientName(name) and name not in PYDASH_CLIENTS:
            wanted[name] = ['client.log']
    for name, files in wanted.items():
        if name not in nodes:
            continue
        if name.startswith('a'):
            # SIGTERM lets the attacker write its 'stop' event before the copy.
            subprocess.run(["docker", "exec", name, "pkill", "-TERM", "-f",
                            "edos_attacker.py|mimic_attacker.py"],
                           capture_output=True)
            time.sleep(1)
            # Real pulse times (edos_metrics.py splits ON/OFF with them).
            subprocess.run(["docker", "cp", f"{name}:/home/attack_events.csv",
                            str(RUN_DIR / f'attack_events_{name}.csv')],
                           capture_output=True, text=True)
        for remote_name in files:
            local = RUN_DIR / 'logs' / f'{name}_{remote_name}'
            subprocess.run(["docker", "cp", f"{name}:/home/{remote_name}", str(local)],
                           capture_output=True, text=True)


def unmakeChanges():
    collectClientQoS()
    collectContainerLogs()
    printTerm("[EDoS] Apagando os containers")
    if autoscaler is not None:
        autoscaler.delete_replicas()
    for _, node in nodes.items():
        node.delete()


def startCapture() -> None:
    # Capture ONLY the switch port of the load balancer (br0lb). Sniffing every
    # port recorded each packet twice (on the sender's and on the receiver's
    # port), which doubled packet/byte counts and split connections into
    # fragments. Every client/attacker <-> VIP packet and every LB <-> replica
    # hop crosses this port exactly once; Internet traffic (e.g. apt-get in the
    # containers) does not, so it no longer enters the dataset.
    port = 'br0lb'
    rotate = getattr(cfg, 'PCAP_ROTATE_SECONDS', 60)
    subprocess.run(
        f"docker exec br0 tshark -i {port} -b duration:{rotate} "
        f"-w home/pcap/dump.pcap > /dev/null 2>&1 &", shell=True)
    printTerm(f"[EDoS] Captura de pacotes na porta {port} do switch")


def convertPcap():
    if RUN_DIR is None:
        return
    # A pasta pcap/ da rodada só tem as capturas desta rodada.
    pcaps = sorted(p.name for p in (RUN_DIR / 'pcap').glob('*.pcap'))
    printTerm(f"[EDoS] Convertendo {len(pcaps)} arquivos pcap em fluxos com o CICFlowMeter")
    if len(pcaps) == 0:
        return
    containerPath = '/home/rodada'
    cic = CICFlowMeter('cic', str(RUN_DIR), containerPath)
    cic.instantiate()
    cic.analyzeMany([f'{containerPath}/pcap/{p}' for p in pcaps], containerPath,
                    getattr(cfg, 'CIC_JOBS', min(4, cpu_count() or 1)))
    cic.delete()

    # Only CICFlowMeter's output (named after the dump*.pcap files), not
    # edos_cost.csv or qos_l*.csv.
    csvs = sorted(glob(str(RUN_DIR / 'dump*.csv')))
    # De-duplicate the proxy's double-count (#1) and label by IP range (#2),
    # per-file so each file's own header locates the Src/Dst/Label columns.
    canonical_header = ''
    all_rows = []
    totals = {'kept': 0, 'dropped_internal': 0, 'attack': 0, 'benign': 0,
              'unknown': 0, 'malformed': 0}
    for c in csvs:
        with open(c, 'r') as f:
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
        if not lines:
            continue
        header, rows, stats = edos_labeling.process_rows(lines[0], lines[1:])
        canonical_header = header
        all_rows.extend(rows)
        for k in totals:
            totals[k] += stats.get(k, 0)
    for c in csvs:
        Path(c).unlink(missing_ok=True)
    with open(RUN_DIR / 'final_report.csv', 'w') as f:
        f.write(canonical_header + '\n' + '\n'.join(all_rows) + '\n')
    checkCaptureCoverage(canonical_header, all_rows)
    # CICFlowMeter splits one TCP connection into several rows (main flow,
    # reversed fragment, FIN after its timeout); final_report_conn.csv has one
    # row per connection. final_report.csv is kept as produced.
    try:
        cstats = edos_labeling.consolidate_file(str(RUN_DIR / 'final_report.csv'))
        printTerm(f"[EDoS] Dataset por conexão (final_report_conn.csv): {cstats}")
    except Exception as ex:
        printTerm(f"[EDoS] AVISO: não foi possível consolidar o dataset: {ex}")
    printTerm(
        f"[EDoS] Dataset: {totals['kept']} fluxos mantidos "
        f"({totals['attack']} de ataque, {totals['benign']} legítimos, "
        f"{totals['unknown']} sem rótulo); "
        f"{totals['dropped_internal']} duplicados entre saltos internos descartados; "
        f"{totals['malformed']} malformados")


def checkCaptureCoverage(header, rows, min_fraction=0.95):
    # Sanity check: the flows must span (almost) the whole run. A capture that
    # dies mid-run (e.g. tshark losing one of its sniffed interfaces) used to
    # go unnoticed and silently truncate the dataset.
    from datetime import datetime
    duration = getattr(cfg, 'EXPERIMENT_DURATION', 0)
    try:
        idx = [c.strip() for c in header.split(',')].index('Timestamp')
        ts = []
        for row in rows:
            try:
                ts.append(datetime.strptime(row.split(',')[idx].strip(),
                                            '%d/%m/%Y %I:%M:%S %p'))
            except (ValueError, IndexError):
                pass
        span = (max(ts) - min(ts)).total_seconds() if ts else 0
    except ValueError:
        printTerm("[EDoS] AVISO: não deu para conferir se a captura cobriu a rodada inteira")
        return
    if duration > 0 and span < min_fraction * duration:
        printTerm(f"[EDoS] AVISO: CAPTURA INCOMPLETA. Os fluxos cobrem só "
                  f"{span:.0f}s de uma rodada de {duration}s. NÃO use esta rodada.")
    else:
        printTerm(f"[EDoS] Captura completa: os fluxos cobrem {span:.0f}s")


def analyzeRun():
    # Gráfico e métricas derivadas da rodada, gravados na própria pasta. Falhas
    # aqui não podem atrapalhar o desmonte: os dados brutos já estão salvos.
    if RUN_DIR is None or not (RUN_DIR / 'edos_cost.csv').exists():
        printTerm("[EDoS] Sem edos_cost.csv nesta rodada; métricas não calculadas")
        return
    here = Path(__file__).resolve().parent
    steps = [
        ("Gerando o gráfico (plot_edos.py)", "plot_edos.py"),
        ("Calculando as métricas derivadas (NCO / EAF / W_yoyo / QoS)", "edos_metrics.py"),
    ]
    for message, script in steps:
        printTerm(f"[EDoS] {message}...")
        try:
            r = subprocess.run(
                [sys.executable, str(here / script), "--run-dir", str(RUN_DIR)],
                capture_output=True, text=True, cwd=str(here), timeout=600)
        except Exception as ex:
            printTerm(f"[EDoS] AVISO: {script} falhou: {ex}")
            continue
        for line in (r.stdout or '').splitlines():
            printTerm(line)
        if r.returncode:
            printTerm(f"[EDoS] AVISO: {script} terminou com erro "
                      f"(código {r.returncode}): {(r.stderr or '').strip()[-500:]}")


def finishRun():
    unmakeChanges()
    convertPcap()
    analyzeRun()
    if RUN_DIR is not None:
        printTerm(f"[EDoS] Resultados da rodada em {RUN_DIR}")


def signal_handler(sig, frame):
    # Ignore repeated stop requests so a second CTRL+C/click doesn't start a second teardown
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(s, signal.SIG_IGN)
    printTerm('\n[EDoS] Encerrando o experimento e desmontando a topologia...')
    if autoscaler is not None:
        autoscaler.stop()
        printTerm(autoscaler.summary())
    finishRun()
    sys.exit(0)


signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)
signal.signal(signal.SIGALRM, signal_handler)

try:
    printTerm("LST 2.0 EDoS testbed  Copyright (C) 2022\n\n"
              "\tThis program comes with ABSOLUTELY NO WARRANTY.\n\n")
    setupRunDir()
    preparePydash()

    createBridge('br0')
    createController('c1', 'br0')
    createLoadBalancer()

    # Elastic autoscaler: provisions the initial pool and keeps it in sync.
    autoscaler = Autoscaler(nodes['br0'], 'lb', printTerm)
    autoscaler.provision_initial()
    startLoadBalancer()

    # Pre-flight: don't measure anything until the service actually serves, and
    # record how this run was produced (seed, config, git SHA) for reproducibility.
    healthCheck()
    checkPydashMedia()
    writeManifest()

    createClients()
    createAttackers()

    startCapture()
    autoscaler.start()
except Exception as ex:
    printTerm(f"[EDoS] ERRO: {ex}")
    finishRun()
    raise Exception(str(ex))

_duration = getattr(cfg, 'EXPERIMENT_DURATION', 0)
if _duration > 0:
    # The GUI's countdown (templates/index.html) is armed by these two lines.
    printTerm(f'[EDoS] Experimento rodando por {_duration}s. CTRL+C para parar antes.')
    signal.alarm(_duration)
else:
    printTerm('[EDoS] Experimento rodando sem tempo definido. CTRL+C para encerrar.')
signal.pause()

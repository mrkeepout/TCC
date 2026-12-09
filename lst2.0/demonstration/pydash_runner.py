#!/usr/bin/env python3
"""Run the pyDash player and extract playback QoE telemetry.

This module has three parts:

* stage_pydash_source() runs on the HOST (imported by edos.py). It copies a
  pyDash checkout, points it at the testbed VIP, picks the ABR (R2A) algorithm
  and applies the small source patches the testbed relies on.
* main() runs INSIDE the client container. It starts the staged player as a
  child process, keeps its log, turns the player's lines into an events CSV
  and a per-segment CSV, and writes a QoE summary when the player ends -- or
  when the testbed stops it (SIGTERM) or the optional deadline passes, so a
  run that ends before the video does still yields a (partial) summary.
* The child (main(['--child', ...])) is the player process itself. It hooks
  pyDash at runtime (the checkout is never edited for this) so that it
  behaves like a real player during an attack:
    - the maximum buffer is configurable (default 20 s instead of 60 s);
    - a failed segment request is retried instead of calling exit(-1), and
      the player keeps trying the same segment while its buffer drains, so an
      outage shows up as rebuffering time and not as a dead client;
    - when the video ends it starts again from segment 1 (loop), so the whole
      run has a player and not only the first ~596 s;
    - every downloaded or failed segment is reported to the parent, which
      writes it to the per-segment CSV (SEGMENT_COLUMNS).

The pause events parsed by main() exist only because stage_pydash_source()
patches them into the player, which is why everything lives in one module.
"""

import argparse
import csv
import http.client
import json
import os
import re
import runpy
import shutil
import signal
import statistics
import subprocess
import sys
import threading
import time
import types
from pathlib import Path


EVENTS = (
    ("buffer_size", re.compile(r"Execution Time ([\d.]+) > buffer size: (\d+)")),
    ("throughput_bps", re.compile(
        r"Execution Time ([\d.]+) > measured throughput: ([\d.eE+-]+)")),
    ("quality_index", re.compile(
        r"Execution Time ([\d.]+) > selected QI: (\d+)")),
    ("pause_ended_seconds", re.compile(
        r"Execution Time ([\d.]+) > pause ended: ([\d.eE+-]+)")),
)
PAUSE_STARTED = re.compile(r"Execution Time ([\d.]+) > pause started")
EXECUTION_TIME = re.compile(r"Execution Time ([\d.]+)")
STARTUP_DONE = re.compile(
    r"Execution Time ([\d.]+) buffering process is concluded")
# Printed by pyDash's Player.finalization(), i.e. only when the video ended
# and looping is off.
PLAYER_SUMMARY = (
    ("pauses_number", re.compile(r"Pauses number: (\d+)")),
    ("average_pause_seconds", re.compile(r"Average Time Pauses: ([\d.]+)")),
    ("average_quality_index", re.compile(r"Average QI: ([\d.]+)")),
)
# Structured records the child prints for the parent: "LST2 <kind> <json>".
RECORD_PREFIX = "LST2"
RECORD = re.compile(RECORD_PREFIX + r" (\w+) (\{.*\})")

# Per-segment log consumed by the metrics code: one row per segment that was
# downloaded (status ok) and one row per round of attempts that all failed
# (status failed). epoch is the wall clock when the download finished (or the
# round's last attempt failed); buffer_s is the buffer level, in seconds of
# video, right after that; attempts counts the requests behind the row (for
# an ok row, the failed ones before it included); download_s runs from the
# first request to the last byte, retries and waits included, i.e. the delay
# the viewer waited for that segment. Failed rows have bytes 0 and
# throughput_bps 0.
SEGMENT_COLUMNS = ("epoch", "loop", "segment", "quality_bps", "bytes",
                   "download_s", "throughput_bps", "buffer_s", "attempts",
                   "status")

# Maximum buffer the player keeps ahead, in seconds of video. pyDash ships
# 60 s (dash_client.json max_buffer_size), which absorbs any attack shorter
# than a minute without a single stall. Real players keep far less: dash.js
# targets 12 s (stableBufferTime) and 30 s at the top quality
# (bufferTimeAtTopQuality); hls.js maxBufferLength is 30 s. 20 s sits inside
# that 12-30 s range.
DEFAULT_MAX_BUFFER_S = 20
DEFAULT_RETRIES = 2
DEFAULT_RETRY_WAIT_S = 1.0
# Per-attempt socket timeout (connect and every read). pyDash has none, so a
# connection held open by an overloaded server froze the player forever. 10 s
# matches hls.js' default time-to-first-byte limit (maxTimeToFirstByteMs).
DEFAULT_REQUEST_TIMEOUT_S = 10.0
# Besides 5xx, responses that mean "try again" rather than "no such segment".
RETRY_STATUSES = frozenset((408, 429))

STAGING_IGNORE = shutil.ignore_patterns(
    ".git", "venv", "__pycache__", "*.pyc", "results")

# (file, original, replacement). Each original must occur exactly once in the
# checkout, otherwise the pyDash version is not the one these patches target
# and staging fails instead of silently running an unpatched player.
URL_PATCH = (
    "player/player.py",
    "segment_request.add_path_name('/'.join(url_tokens[:len(url_tokens) - 1]))",
    "segment_request.add_path_name('/' + '/'.join(url_tokens[3:-1]))",
)
# pyDash only reports pauses at the very end of the video. These two prints
# expose each pause as it happens, with pyDash's own definition (a playback
# tick that finds the buffer empty starts a pause; the next tick that plays
# ends it), so a run interrupted mid-video can still be summarised.
PAUSE_PATCHES = (
    (
        "player/player.py",
        "self.pauses_number += 1",
        "self.pauses_number += 1; "
        "print(f'Execution Time {current_time} > pause started')",
    ),
    (
        "player/player.py",
        "self.playback_pauses.add(current_time, pause_time)",
        "self.playback_pauses.add(current_time, pause_time); "
        "print(f'Execution Time {current_time} > pause ended: {pause_time}')",
    ),
)
# pyDash emulates a network by sleeping after each download, cycling every few
# seconds through bandwidths taken from the MPD itself (top, middle and lowest
# bitrate). Inside the testbed that emulation would hide the real effect of the
# attack, so by default it is switched off and the testbed network is the only
# limit.
SHAPING_OFF_MARKER = "LST2.0: pyDash traffic shaping disabled"
SHAPING_OFF_PATCH = (
    "connection/connection_handler.py",
    "if package_size == 0:",
    "if True:  # " + SHAPING_OFF_MARKER + ", "
    "the testbed network is the only limit",
)


def check_r2a_algorithm(source, name):
    """pyDash loads r2a.<name.lower()> and takes the class <name> from it."""
    module = Path(source) / "r2a" / f"{name.lower()}.py"
    if not module.is_file():
        raise ValueError(
            f"R2A algorithm {name!r} not found: pyDash would import {module}")
    if not re.search(rf"^class {re.escape(name)}\(", module.read_text(
            encoding="utf-8"), re.MULTILINE):
        raise ValueError(f"{module} does not define class {name}")


def stage_pydash_source(source, destination, *, mpd_url, r2a_algorithm,
                        traffic_shaping=False):
    """Copy a pyDash checkout to destination, configured and patched.

    pyDash's synthetic traffic shaping is switched off unless
    traffic_shaping is exactly True.
    """
    source = Path(source)
    destination = Path(destination)
    check_r2a_algorithm(source, r2a_algorithm)
    shutil.copytree(source, destination, ignore=STAGING_IGNORE)

    patches = [URL_PATCH, *PAUSE_PATCHES]
    if traffic_shaping is not True:
        patches.append(SHAPING_OFF_PATCH)
    for relative, original, replacement in patches:
        path = destination / relative
        text = path.read_text(encoding="utf-8")
        if text.count(original) != 1:
            raise RuntimeError(
                f"Unsupported pyDash version: expected exactly one "
                f"{original!r} in {relative}")
        path.write_text(text.replace(original, replacement, 1),
                        encoding="utf-8")

    with open(source / "dash_client.json", encoding="utf-8") as config_file:
        dash_config = json.load(config_file)
    dash_config["url_mpd"] = mpd_url
    dash_config["r2a_algorithm"] = r2a_algorithm
    (destination / "dash_client.json").write_text(
        json.dumps(dash_config, indent=2) + "\n", encoding="utf-8")


def traffic_shaping_enabled(source):
    """True/False from the staged connection handler, None if unknown."""
    handler = Path(source) / "connection" / "connection_handler.py"
    try:
        return SHAPING_OFF_MARKER not in handler.read_text(encoding="utf-8")
    except OSError:
        return None


# --- Child: the player process ---------------------------------------------
class RetryableStatus(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status = status


def retryable_status(status):
    return status >= 500 or status in RETRY_STATUSES


def describe_error(error):
    if isinstance(error, RetryableStatus):
        return str(error)
    text = str(error)
    return f"{type(error).__name__}: {text}" if text else type(error).__name__


class FetchResult:
    def __init__(self, status, body, attempts, download_s, epoch):
        self.status = status
        self.body = body
        self.attempts = attempts
        self.download_s = download_s
        self.epoch = epoch


def fetch_with_retry(host, port, path, *, retries, wait_s, timeout_s,
                     on_attempt_failed, on_round_failed,
                     connection_factory=http.client.HTTPConnection,
                     sleep=time.sleep, clock=time.perf_counter):
    """GET path until it succeeds, like a player that never gives up.

    A round is 1 + retries attempts, wait_s apart. Every failed attempt
    (connection error, reset, timeout, HTTP 5xx/408/429) calls
    on_attempt_failed; when a whole round fails on_round_failed is called --
    that is a failed segment -- and, after another wait, a new round starts on
    the same request. Only the testbed (SIGTERM) ends a request that never
    succeeds; meanwhile the player drains its buffer and stalls.
    """
    started = clock()
    round_started = started
    attempts = 0
    round_attempts = 0
    while True:
        attempts += 1
        round_attempts += 1
        attempt_started = clock()
        try:
            connection = connection_factory(host, port, timeout=timeout_s)
            try:
                connection.request("GET", path)
                response = connection.getresponse()
                body = response.read()
                status = response.status
            finally:
                connection.close()
            if retryable_status(status):
                raise RetryableStatus(status)
            return FetchResult(status, body, attempts, clock() - started,
                               time.time())
        except (OSError, http.client.HTTPException, RetryableStatus) as error:
            now = clock()
            on_attempt_failed(attempt=attempts, error=describe_error(error),
                              elapsed_s=now - attempt_started)
            if round_attempts > retries:
                on_round_failed(attempts=round_attempts,
                                elapsed_s=now - round_started)
                round_attempts = 0
            sleep(wait_s)
            if round_attempts == 0:
                round_started = clock()


class _BufferedResponse:
    def __init__(self, result):
        self.status = result.status
        self._body = result.body

    def read(self):
        return self._body


class PlayerState:
    """What the hooks share inside the player process."""

    def __init__(self, options, timer_factory=None, out=None,
                 fetch=fetch_with_retry):
        self.options = options
        self.timer_factory = timer_factory
        self.out = out or sys.stdout
        self.fetch_function = fetch
        self.lock = threading.Lock()
        self.loop = 1
        self.segments_in_loop = 0
        # Segments buffered before the current loop: pyDash checks that a
        # segment id was not buffered yet against the whole buffer history.
        self.offset_segments = 0
        self.player = None
        self.request = None  # (segment, quality_bps) being fetched
        self.last_download = None

    def now(self):
        if self.timer_factory is None:
            return None
        return self.timer_factory().get_current_time()

    def buffer_s(self):
        player = self.player
        if player is None:
            return None
        return player.get_amount_of_video_to_play()

    def emit(self, kind, **fields):
        record = {"t": self.now(), "epoch": time.time(), "loop": self.loop}
        record.update(fields)
        line = f"{RECORD_PREFIX} {kind} {json.dumps(record, sort_keys=True)}\n"
        # One write per record: the playback thread prints too.
        with self.lock:
            self.out.write(line)
            self.out.flush()

    def fetch(self, host, port, path):
        # pyDash always connects to port 80 and keeps "host:port" as the host
        # name; honour an explicit port in the MPD URL.
        if host.count(":") == 1:
            host, explicit_port = host.split(":")
            port = int(explicit_port)
        request = self.request
        segment, quality = request if request else (None, None)
        kind = "segment" if request else "mpd"

        def attempt_failed(attempt, error, elapsed_s):
            self.emit("attempt_failed", request=kind, segment=segment,
                      quality_bps=quality, attempt=attempt, error=error,
                      elapsed_s=elapsed_s, path=path)

        def round_failed(attempts, elapsed_s):
            if kind == "segment":
                self.emit("segment_failed", segment=segment,
                          quality_bps=quality, attempts=attempts,
                          download_s=elapsed_s, buffer_s=self.buffer_s())

        result = self.fetch_function(
            host, port, path,
            retries=self.options.retries,
            wait_s=self.options.retry_wait_s,
            timeout_s=self.options.request_timeout_s or None,
            on_attempt_failed=attempt_failed,
            on_round_failed=round_failed)
        self.last_download = result
        return result

    def connection_class(self):
        state = self

        class RetryingConnection:
            """Stands in for http.client.HTTPConnection inside pyDash."""

            def __init__(self, host, port=None, *args, **kwargs):
                self.host = host
                self.port = int(port) if port else 80
                self.path = None

            def request(self, method, path, *args, **kwargs):
                self.path = path

            def getresponse(self):
                return _BufferedResponse(
                    state.fetch(self.host, self.port, self.path))

            def close(self):
                pass

        return RetryingConnection


def install_hooks(options, out=None):
    """Patch the imported pyDash classes in memory; no file is touched."""
    from base.configuration_parser import ConfigurationParser
    from base.timer import Timer
    import connection.connection_handler as handler_module
    import player.player as player_module

    config = ConfigurationParser.get_instance()
    buffering_until = int(config.get_parameter("buffering_until"))
    max_buffer = int(options.max_buffer_s)
    if max_buffer < buffering_until:
        # pyDash starts playing only after buffering_until seconds and stops
        # downloading at max_buffer_size: below it the player deadlocks.
        raise SystemExit(
            f"--max-buffer-s {options.max_buffer_s} is below pyDash's "
            f"buffering_until ({buffering_until} s)")
    config.config_parameters["max_buffer_size"] = max_buffer

    handler_cls = handler_module.ConnectionHandler
    player_cls = player_module.Player
    for owner, name in ((handler_module, "http"),
                        (handler_cls, "handle_segment_size_request"),
                        (player_cls, "__init__"),
                        (player_cls, "buffering_video_segment"),
                        (player_cls, "handle_segment_size_response"),
                        (player_cls, "request_next_segment"),
                        (player_cls, "get_buffer_size"),
                        (player_cls, "get_amount_of_video_to_play")):
        if not hasattr(owner, name):
            raise RuntimeError(
                f"Unsupported pyDash version: {owner.__name__}.{name} missing")

    state = PlayerState(options, Timer.get_instance, out)
    handler_module.http = types.SimpleNamespace(client=types.SimpleNamespace(
        HTTPConnection=state.connection_class()))

    original_request = handler_cls.handle_segment_size_request

    def handle_segment_size_request(self, msg):
        state.request = (msg.get_segment_id(), msg.get_quality_id())
        try:
            return original_request(self, msg)
        finally:
            state.request = None

    original_init = player_cls.__init__

    def player_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        state.player = self

    original_buffering = player_cls.buffering_video_segment

    def buffering_video_segment(self, msg):
        segment = msg.get_segment_id()
        msg.add_segment_id(segment + state.offset_segments)
        try:
            original_buffering(self, msg)
        finally:
            msg.add_segment_id(segment)
        state.segments_in_loop += 1
        download = state.last_download
        state.emit(
            "segment", segment=segment, quality_bps=msg.get_quality_id(),
            bytes=len(download.body) if download else None,
            download_s=download.download_s if download else None,
            attempts=download.attempts if download else None,
            buffer_s=self.get_amount_of_video_to_play(),
            epoch=download.epoch if download else time.time())

    original_response = player_cls.handle_segment_size_response

    def handle_segment_size_response(self, msg):
        download = state.last_download
        end_of_video = (not msg.found() and download is not None
                        and download.status == 404)
        if options.loop and end_of_video and state.segments_in_loop > 0:
            # The video is over: start it again, keeping the buffer, the
            # playback thread and the statistics, like a playlist that
            # repeats the same title.
            self.already_downloading = False
            segment_size = msg.get_segment_size() or 1
            state.offset_segments = self.get_buffer_size() // segment_size
            state.loop += 1
            state.segments_in_loop = 0
            state.emit("loop_started")
            self.segment_id = 1
            self.request_next_segment()
            return None
        return original_response(self, msg)

    handler_cls.handle_segment_size_request = handle_segment_size_request
    player_cls.__init__ = player_init
    player_cls.buffering_video_segment = buffering_video_segment
    player_cls.handle_segment_size_response = handle_segment_size_response
    state.emit("player_configured", max_buffer_s=max_buffer,
               loop=bool(options.loop), retries=options.retries,
               retry_wait_s=options.retry_wait_s,
               request_timeout_s=options.request_timeout_s)
    return state


def is_pydash_checkout(source):
    return all((source / relative).is_file() for relative in (
        "connection/connection_handler.py", "player/player.py",
        "base/configuration_parser.py", "dash_client.json"))


def child_main(args):
    source = args.source.resolve()
    os.chdir(source)
    # Import pyDash's packages (base, player, ...) from the checkout, not
    # from the directory this runner lives in.
    sys.path[0] = str(source)
    if is_pydash_checkout(source):
        install_hooks(args)
    entrypoint = source / "main.py"
    sys.argv = [str(entrypoint)]
    runpy.run_path(str(entrypoint), run_name="__main__")
    return 0


# --- Parent: supervision and QoE accounting --------------------------------
def _mean(values):
    return statistics.mean(values) if values else None


class LoopStats:
    def __init__(self, number):
        self.number = number
        self.completed = False
        self.segments_ok = 0
        self.segments_failed = 0
        self.failed_attempts = 0
        self.bytes = 0
        self.download_s = []
        self.throughput_bps = []
        self.first_epoch = None
        self.last_epoch = None
        self.pauses_number = 0
        self.pause_seconds = 0.0

    def touch(self, epoch):
        if epoch is None:
            return
        if self.first_epoch is None:
            self.first_epoch = epoch
        self.last_epoch = epoch

    def as_dict(self):
        return {
            "loop": self.number,
            "completed": self.completed,
            "segments_ok": self.segments_ok,
            "segments_failed": self.segments_failed,
            "failed_attempts": self.failed_attempts,
            "bytes": self.bytes,
            "first_epoch": self.first_epoch,
            "last_epoch": self.last_epoch,
            "mean_download_s": _mean(self.download_s),
            "max_download_s": max(self.download_s) if self.download_s else None,
            "mean_throughput_bps": _mean(self.throughput_bps),
            "pauses_number": self.pauses_number,
            "rebuffer_seconds": self.pause_seconds,
        }


class RunTracker:
    """Turns the player's output into the events/segments CSVs and summary."""

    def __init__(self, events_file, segments_file):
        self.events_file = events_file
        self.segments_file = segments_file
        self.events_writer = csv.writer(events_file)
        self.events_writer.writerow(
            ("simulation_time_seconds", "event", "value"))
        events_file.flush()
        self.segments_writer = csv.writer(segments_file)
        self.segments_writer.writerow(SEGMENT_COLUMNS)
        segments_file.flush()
        self.events = []
        self.pause_durations = []
        self.ongoing_pause_seconds = 0.0
        self.pauses_number = 0
        self.open_pause = None  # (start execution time, loop)
        self.last_time = None
        self.player_summary = {}
        self.loops = {}
        self.loop_base = 0
        self.child_loop = 1
        self.session_segments = 0
        self.sessions = []
        self.failed_attempts = 0
        self.failed_segments = 0
        self.startup_seconds = None
        self.player_config = None

    @property
    def current_loop(self):
        return self.loop_base + self.child_loop

    def loop(self, number=None):
        number = self.current_loop if number is None else number
        if number not in self.loops:
            self.loops[number] = LoopStats(number)
        return self.loops[number]

    def start_session(self):
        if self.sessions:
            # A new player process plays the video from the start: a new
            # loop, unless the previous process downloaded nothing.
            self.loop_base = (self.current_loop if self.session_segments
                              else self.current_loop - 1)
        self.child_loop = 1
        self.session_segments = 0
        self.last_time = None
        self.sessions.append(None)

    def end_session(self, return_code):
        # A pause still open when the player stopped counts up to the last
        # line the player printed.
        if self.open_pause is not None and self.last_time is not None:
            start, loop = self.open_pause
            ongoing = max(0.0, self.last_time - start)
            self.ongoing_pause_seconds += ongoing
            self.loop(loop).pause_seconds += ongoing
        self.open_pause = None
        self.sessions[-1] = return_code

    def _event(self, time_value, name, value):
        self.events_writer.writerow((time_value, name, value))
        self.events_file.flush()

    def _segment_row(self, record, status):
        size = record.get("bytes") or 0
        download_s = record.get("download_s")
        throughput = (size * 8 / download_s
                      if status == "ok" and download_s else 0.0)
        self.segments_writer.writerow((
            record.get("epoch"), self.current_loop, record.get("segment"),
            record.get("quality_bps"), size, download_s, throughput,
            record.get("buffer_s"), record.get("attempts"), status))
        self.segments_file.flush()
        return size, download_s, throughput

    def _record(self, kind, record):
        child_loop = record.get("loop")
        if isinstance(child_loop, int) and child_loop >= 1:
            self.child_loop = child_loop
        t = record.get("t")
        if kind == "segment":
            size, download_s, throughput = self._segment_row(record, "ok")
            self.session_segments += 1
            loop = self.loop()
            loop.segments_ok += 1
            loop.bytes += size
            if download_s is not None:
                loop.download_s.append(download_s)
            loop.throughput_bps.append(throughput)
            loop.touch(record.get("epoch"))
        elif kind == "segment_failed":
            self._segment_row(record, "failed")
            self.failed_segments += 1
            loop = self.loop()
            loop.segments_failed += 1
            loop.touch(record.get("epoch"))
            self._event(t, "segment_failed", record.get("segment"))
        elif kind == "attempt_failed":
            self.failed_attempts += 1
            self.loop().failed_attempts += 1
            self._event(t, "attempt_failed",
                        f"{record.get('request')} {record.get('segment')} "
                        f"attempt {record.get('attempt')}: "
                        f"{record.get('error')}")
        elif kind == "loop_started":
            previous = self.loops.get(self.current_loop - 1)
            if previous is not None:
                previous.completed = True
            self.loop()
            self._event(t, "loop_started", self.current_loop)
        elif kind == "player_configured":
            self.player_config = {
                key: value for key, value in record.items()
                if key not in ("t", "epoch", "loop")}

    def feed(self, line):
        match = RECORD.search(line)
        if match:
            try:
                record = json.loads(match.group(2))
            except ValueError:
                record = None
            if isinstance(record, dict):
                self._record(match.group(1), record)
                return
        match = EXECUTION_TIME.search(line)
        if match:
            self.last_time = float(match.group(1))
        match = STARTUP_DONE.search(line)
        if match and self.startup_seconds is None:
            self.startup_seconds = float(match.group(1))
        match = PAUSE_STARTED.search(line)
        if match:
            self.pauses_number += 1
            self.open_pause = (float(match.group(1)), self.current_loop)
            self.loop().pauses_number += 1
            self._event(match.group(1), "pause_started", "")
        for event_name, pattern in EVENTS:
            match = pattern.search(line)
            if match:
                simulation_time, value = match.groups()
                self._event(simulation_time, event_name, value)
                self.events.append((event_name, float(value)))
                if event_name == "pause_ended_seconds":
                    duration = float(value)
                    self.pause_durations.append(duration)
                    loop = (self.open_pause[1] if self.open_pause
                            else self.current_loop)
                    self.loop(loop).pause_seconds += duration
                    self.open_pause = None
        for key, pattern in PLAYER_SUMMARY:
            match = pattern.search(line)
            if match:
                value = float(match.group(1))
                self.player_summary[key] = (
                    int(value) if key == "pauses_number" else value)

    def summary(self, return_code, stopped, deadline_reached, options):
        buffer_samples = [v for k, v in self.events if k == "buffer_size"]
        throughput_samples = [v for k, v in self.events
                              if k == "throughput_bps"]
        quality_samples = [v for k, v in self.events if k == "quality_index"]
        total_pause = sum(self.pause_durations) + self.ongoing_pause_seconds
        loops = [self.loops[n].as_dict() for n in sorted(self.loops)]
        loops_completed = sum(1 for loop in loops if loop["completed"])
        summary = {
            "return_code": return_code,
            # The whole video was played at least once: pyDash reached its
            # finalization (no loop) or a loop restarted it.
            "completed": ("pauses_number" in self.player_summary
                          or loops_completed > 0),
            "stopped_by_testbed": stopped,
            "stopped_at_deadline": deadline_reached,
            "last_execution_time_seconds": self.last_time,
            "event_count": len(self.events),
            "buffer_samples": len(buffer_samples),
            "throughput_samples": len(throughput_samples),
            "segments_downloaded": len(throughput_samples),
            "minimum_buffer_segments": (
                min(buffer_samples) if buffer_samples else None),
            "mean_throughput_bps": _mean(throughput_samples),
            "pauses_number": self.pauses_number,
            "average_pause_seconds": _mean(self.pause_durations),
            "total_pause_seconds": total_pause,
            # pyDash's playback starts only after the initial buffering, so
            # every pause it reports is a rebuffering event.
            "rebuffer_events": self.pauses_number,
            "rebuffer_seconds": total_pause,
            "startup_seconds": self.startup_seconds,
            "average_quality_index": _mean(quality_samples),
            "average_quality_index_source": (
                "downloaded segments" if quality_samples else None),
            "failed_attempts": self.failed_attempts,
            "failed_segments": self.failed_segments,
            "loops_started": len(loops),
            "loops_completed": loops_completed,
            "loops": loops,
            "player_sessions": len(self.sessions),
            "player_session_return_codes": list(self.sessions),
            "config": {
                "max_buffer_s": options.max_buffer_s,
                "loop": bool(options.loop),
                "retries": options.retries,
                "retry_wait_s": options.retry_wait_s,
                "request_timeout_s": options.request_timeout_s,
                "duration_s": options.duration,
                "traffic_shaping": traffic_shaping_enabled(options.source),
                "player_hooks_installed": self.player_config is not None,
            },
        }
        # When the video ended without looping, pyDash's own end-of-run
        # numbers are authoritative.
        if "average_quality_index" in self.player_summary:
            summary["average_quality_index_source"] = "pyDash finalization"
        summary.update(self.player_summary)
        return summary


def _non_negative_int(text):
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return value


def _non_negative_float(text):
    value = float(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--source", required=True, type=Path,
                        help="staged pyDash checkout (contains main.py)")
    parser.add_argument("--log", type=Path, help="raw player output")
    parser.add_argument("--events", type=Path, help="events CSV")
    parser.add_argument("--summary", type=Path, help="QoE summary JSON")
    parser.add_argument(
        "--segments", type=Path,
        help="per-segment CSV (default: pydash_segments.csv next to "
             "--summary)")
    parser.add_argument("--max-buffer-s", type=_non_negative_int,
                        default=DEFAULT_MAX_BUFFER_S,
                        help="maximum buffer, seconds of video (default 20)")
    loop = parser.add_mutually_exclusive_group()
    loop.add_argument("--loop", dest="loop", action="store_true",
                      default=True,
                      help="restart the video when it ends (default)")
    loop.add_argument("--no-loop", dest="loop", action="store_false",
                      help="play the video once")
    parser.add_argument("--retries", type=_non_negative_int,
                        default=DEFAULT_RETRIES,
                        help="extra attempts per failed request (default 2)")
    parser.add_argument("--retry-wait-s", type=_non_negative_float,
                        default=DEFAULT_RETRY_WAIT_S,
                        help="wait between attempts, seconds (default 1)")
    parser.add_argument("--request-timeout-s", type=_non_negative_float,
                        default=DEFAULT_REQUEST_TIMEOUT_S,
                        help="socket timeout per attempt, seconds; 0 = none "
                             "(default 10)")
    parser.add_argument("--duration", type=_non_negative_float, default=0.0,
                        help="stop the player after this many seconds; "
                             "0 = until SIGTERM (default)")
    parser.add_argument("--child", action="store_true",
                        help=argparse.SUPPRESS)
    return parser


def child_command(args):
    return [
        sys.executable, "-u", str(Path(__file__).resolve()), "--child",
        "--source", str(args.source),
        "--max-buffer-s", str(args.max_buffer_s),
        "--loop" if args.loop else "--no-loop",
        "--retries", str(args.retries),
        "--retry-wait-s", str(args.retry_wait_s),
        "--request-timeout-s", str(args.request_timeout_s),
    ]


def _write_atomically(path, text):
    # edos.py waits for the summary file to exist; never let it see half.
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.child:
        return child_main(args)
    for name in ("log", "events", "summary"):
        if getattr(args, name) is None:
            parser.error(f"--{name} is required")
    entrypoint = args.source / "main.py"
    if not entrypoint.is_file():
        parser.error(f"pyDash entrypoint not found: {entrypoint}")
    if args.segments is None:
        args.segments = args.summary.parent / "pydash_segments.csv"
    try:
        with open(args.source / "dash_client.json", encoding="utf-8") as f:
            buffering_until = json.load(f).get("buffering_until")
    except (OSError, ValueError):
        buffering_until = None
    if buffering_until is not None and args.max_buffer_s < int(buffering_until):
        # The player would deadlock (see install_hooks); fail before starting.
        parser.error(f"--max-buffer-s {args.max_buffer_s} is below pyDash's "
                     f"buffering_until ({buffering_until} s)")
    for path in (args.log, args.events, args.summary, args.segments):
        path.parent.mkdir(parents=True, exist_ok=True)

    process = None
    stopped = False
    deadline_reached = False
    stop_event = threading.Event()
    process_lock = threading.Lock()

    def stop(deadline=False):
        nonlocal stopped, deadline_reached
        if deadline:
            deadline_reached = True
        else:
            stopped = True
        stop_event.set()
        with process_lock:
            if process is not None and process.poll() is None:
                process.terminate()

    def stop_player(signum, frame):
        # The testbed sends SIGTERM at teardown: end the player and fall
        # through to the summary instead of dying without one.
        stop()

    timer = None
    if args.duration > 0:
        timer = threading.Timer(args.duration, stop, kwargs={"deadline": True})
        timer.daemon = True
        timer.start()

    previous_handler = signal.signal(signal.SIGTERM, stop_player)
    return_code = None
    try:
        with args.log.open("w", encoding="utf-8") as log, \
                args.events.open("w", newline="", encoding="utf-8") as events, \
                args.segments.open("w", newline="", encoding="utf-8") as segments:
            tracker = RunTracker(events, segments)
            while not stop_event.is_set():
                tracker.start_session()
                with process_lock:
                    process = subprocess.Popen(
                        # -u: the player's stdout is a pipe; unbuffered output
                        # keeps the log and CSVs current if it is stopped.
                        child_command(args),
                        cwd=args.source,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        bufsize=1,
                    )
                    if stop_event.is_set():
                        process.terminate()
                try:
                    assert process.stdout is not None
                    for line in process.stdout:
                        log.write(line)
                        log.flush()
                        tracker.feed(line)
                    return_code = process.wait()
                except KeyboardInterrupt:
                    stopped = True
                    stop_event.set()
                    process.terminate()
                    return_code = process.wait(timeout=10)
                tracker.end_session(return_code)
                # A player that crashed is started again while the run lasts
                # (a viewer reloading the page); a clean exit means the video
                # ended with looping off.
                if not args.loop or return_code == 0:
                    break
                stop_event.wait(args.retry_wait_s)
    finally:
        signal.signal(signal.SIGTERM, previous_handler)
        if timer is not None:
            timer.cancel()

    summary = tracker.summary(return_code, stopped, deadline_reached, args)
    _write_atomically(args.summary, json.dumps(summary, indent=2) + "\n")
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())

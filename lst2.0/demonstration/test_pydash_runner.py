"""Tests for pydash_runner.py.

Run with pytest, or with plain python (no pytest needed):
    python test_pydash_runner.py
The real-player smoke test runs only when PYDASH_SOURCE_DIR (a pyDash
checkout) and PYDASH_MEDIA_DIR (the DASH content) are exported.
"""

import csv
import http.client
import http.server
import io
import json
import os
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

try:
    import pytest
except ImportError:  # plain python: see the runner at the end of the file
    pytest = None

from pydash_runner import (
    PAUSE_PATCHES, SEGMENT_COLUMNS, SHAPING_OFF_PATCH, URL_PATCH,
    PlayerState, fetch_with_retry, main, stage_pydash_source)


class Skip(Exception):
    pass


def skip(reason):
    if pytest is not None:
        pytest.skip(reason)
    raise Skip(reason)


def raises(exception, match, function, *args, **kwargs):
    try:
        function(*args, **kwargs)
    except exception as error:
        assert match in str(error), (match, str(error))
        return
    raise AssertionError(f"{exception.__name__} not raised")


def _run(root, script, *extra):
    source = root / "pydash"
    source.mkdir(exist_ok=True)
    (source / "main.py").write_text(script, encoding="utf-8")
    paths = {name: root / name for name in (
        "player.log", "events.csv", "qoe.json", "pydash_segments.csv")}
    return_code = main([
        "--source", str(source),
        "--log", str(paths["player.log"]),
        "--events", str(paths["events.csv"]),
        "--summary", str(paths["qoe.json"]),
        *extra,
    ])
    summary = json.loads(paths["qoe.json"].read_text(encoding="utf-8"))
    return return_code, summary, paths


def _segments(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.reader(f))


def _record(kind, **fields):
    """A line of the fake player that prints one structured record."""
    return f"print('LST2 {kind} ' + {json.dumps(json.dumps(fields))})\n"


# --- Parent: parsing, CSVs and summary -----------------------------------
def test_runner_captures_buffer_throughput_and_player_summary():
    with tempfile.TemporaryDirectory() as directory:
        return_code, summary, paths = _run(Path(directory), (
            "print('Execution Time 1.0 > buffer size: 4')\n"
            "print('Execution Time 1.5 > measured throughput: 8000')\n"
            "print('Pauses number: 2')\n"
            "print('Average Time Pauses: 1.25')\n"
            "print('Average QI: 1200')\n"))
        assert return_code == 0
        assert summary["pauses_number"] == 2
        assert summary["average_pause_seconds"] == 1.25
        assert summary["average_quality_index"] == 1200
        assert summary["buffer_samples"] == 1
        assert summary["minimum_buffer_segments"] == 4
        assert summary["mean_throughput_bps"] == 8000
        assert summary["completed"] is True
        assert "throughput_bps" in paths["events.csv"].read_text(
            encoding="utf-8")
        # The segments CSV always exists, next to the summary by default.
        assert _segments(paths["pydash_segments.csv"]) == [
            list(SEGMENT_COLUMNS)]


def test_runner_replaces_invalid_utf8_and_still_writes_summary():
    with tempfile.TemporaryDirectory() as directory:
        return_code, summary, paths = _run(Path(directory), (
            "import sys\n"
            "sys.stdout.buffer.write(b'library output: \\x88\\n')\n"
            "sys.stdout.buffer.flush()\n"
            "print('Execution Time 2.0 > buffer size: 3')\n"
            "print('Execution Time 2.5 > measured throughput: 6400')\n"))
        assert return_code == 0
        assert "\N{REPLACEMENT CHARACTER}" in paths["player.log"].read_text(encoding="utf-8")
        assert summary["buffer_samples"] == 1
        assert summary["mean_throughput_bps"] == 6400


def test_runner_counts_pauses_from_patched_player_events():
    with tempfile.TemporaryDirectory() as directory:
        return_code, summary, paths = _run(Path(directory), (
            "print('Execution Time 5.0 > buffer size: 0')\n"
            "print('Execution Time 6.0 > pause started')\n"
            "print('Execution Time 9.0 > pause ended: 3.0')\n"
            "print('Execution Time 20.0 > pause started')\n"
            "print('Execution Time 21.0 > pause ended: 1.0')\n"
            "print('Execution Time 22.0 > measured throughput: 1000')\n"))
        assert return_code == 0
        assert summary["pauses_number"] == 2
        assert summary["average_pause_seconds"] == 2.0
        assert summary["total_pause_seconds"] == 4.0
        assert summary["rebuffer_seconds"] == 4.0
        assert summary["rebuffer_events"] == 2
        # pyDash never reached its finalization: not a complete playback.
        assert summary["completed"] is False
        assert summary["stopped_by_testbed"] is False
        assert summary["last_execution_time_seconds"] == 22.0
        assert "pause_started" in paths["events.csv"].read_text(
            encoding="utf-8")


def test_runner_marks_finished_playback_complete():
    with tempfile.TemporaryDirectory() as directory:
        _, summary, _ = _run(Path(directory), (
            "print('Execution Time 1.0 > pause started')\n"
            "print('Execution Time 2.0 > pause ended: 1.0')\n"
            "print('Pauses number: 1')\n"))
        assert summary["completed"] is True
        assert summary["pauses_number"] == 1


def test_segment_records_fill_csv_and_loop_summary():
    with tempfile.TemporaryDirectory() as directory:
        script = "".join((
            _record("player_configured", loop=1, max_buffer_s=20),
            "print('Execution Time 1.0 > measured throughput: 8000')\n",
            _record("segment", t=1.0, epoch=100.0, loop=1, segment=1,
                    quality_bps=46980, bytes=1000, download_s=0.5,
                    attempts=1, buffer_s=1),
            _record("attempt_failed", t=2.0, epoch=101.0, loop=1,
                    request="segment", segment=2, attempt=1, error="HTTP 503"),
            _record("attempt_failed", t=3.0, epoch=102.0, loop=1,
                    request="segment", segment=2, attempt=2, error="reset"),
            _record("segment_failed", t=3.0, epoch=102.0, loop=1, segment=2,
                    quality_bps=46980, attempts=2, download_s=1.5,
                    buffer_s=0),
            "print('Execution Time 3.5 > pause started')\n",
            "print('Execution Time 4.5 > pause ended: 1.0')\n",
            _record("segment", t=4.0, epoch=103.0, loop=1, segment=2,
                    quality_bps=46980, bytes=2000, download_s=4.0,
                    attempts=3, buffer_s=1),
            _record("loop_started", t=5.0, epoch=104.0, loop=2),
            _record("segment", t=5.5, epoch=104.5, loop=2, segment=1,
                    quality_bps=99000, bytes=500, download_s=0.25,
                    attempts=1, buffer_s=2),
        ))
        _, summary, paths = _run(Path(directory), script)
        rows = _segments(paths["pydash_segments.csv"])
        assert rows[0] == ["epoch", "loop", "segment", "quality_bps", "bytes",
                           "download_s", "throughput_bps", "buffer_s",
                           "attempts", "status"]
        assert rows[1] == ["100.0", "1", "1", "46980", "1000", "0.5",
                           "16000.0", "1", "1", "ok"]
        assert rows[2] == ["102.0", "1", "2", "46980", "0", "1.5", "0.0",
                           "0", "2", "failed"]
        assert rows[3][-2:] == ["3", "ok"]
        assert rows[4][:3] == ["104.5", "2", "1"]
        assert summary["failed_attempts"] == 2
        assert summary["failed_segments"] == 1
        assert summary["loops_started"] == 2
        assert summary["loops_completed"] == 1
        assert summary["completed"] is True
        first, second = summary["loops"]
        assert first["segments_ok"] == 2 and first["segments_failed"] == 1
        assert first["failed_attempts"] == 2
        assert first["pauses_number"] == 1 and first["rebuffer_seconds"] == 1.0
        assert first["completed"] is True and second["completed"] is False
        assert second["bytes"] == 500
        assert summary["config"]["player_hooks_installed"] is True
        assert summary["config"]["max_buffer_s"] == 20
        assert summary["config"]["loop"] is True
        events = paths["events.csv"].read_text(encoding="utf-8")
        assert "attempt_failed" in events and "loop_started" in events


def test_deadline_stops_player_and_writes_summary():
    with tempfile.TemporaryDirectory() as directory:
        started = time.monotonic()
        _, summary, _ = _run(Path(directory), (
            "import time\n"
            "print('Execution Time 1.0 > buffer size: 2')\n"
            "print('Execution Time 2.0 > pause started')\n"
            "print('Execution Time 5.0 > buffer size: 0')\n"
            "time.sleep(60)\n"), "--duration", "2")
        assert time.monotonic() - started < 30
        assert summary["stopped_at_deadline"] is True
        assert summary["stopped_by_testbed"] is False
        assert summary["total_pause_seconds"] == 3.0
        assert summary["player_sessions"] == 1
        assert summary["config"]["duration_s"] == 2.0


def test_crashed_player_is_restarted_as_a_new_loop():
    with tempfile.TemporaryDirectory() as directory:
        marker = Path(directory) / "crashed-once"
        script = (
            "import sys\n"
            "from pathlib import Path\n"
            + _record("segment", t=1.0, epoch=1.0, loop=1, segment=1,
                      quality_bps=1, bytes=10, download_s=1.0, attempts=1,
                      buffer_s=1)
            + f"marker = Path({str(marker)!r})\n"
            "if not marker.exists():\n"
            "    marker.write_text('x')\n"
            "    sys.exit(3)\n")
        return_code, summary, paths = _run(
            Path(directory), script, "--retry-wait-s", "0")
        assert return_code == 0
        assert summary["player_sessions"] == 2
        assert summary["player_session_return_codes"] == [3, 0]
        assert [row[1] for row in _segments(
            paths["pydash_segments.csv"])[1:]] == ["1", "2"]


def test_no_loop_does_not_restart_crashed_player():
    with tempfile.TemporaryDirectory() as directory:
        return_code, summary, _ = _run(
            Path(directory), "import sys\nsys.exit(3)\n", "--no-loop")
        assert return_code == 3
        assert summary["player_sessions"] == 1
        assert summary["config"]["loop"] is False


def test_max_buffer_below_startup_buffer_is_rejected():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "pydash"
        source.mkdir()
        (source / "main.py").write_text("", encoding="utf-8")
        (source / "dash_client.json").write_text(
            json.dumps({"buffering_until": 5}), encoding="utf-8")
        raises(SystemExit, "", main, [
            "--source", str(source), "--log", str(root / "l"),
            "--events", str(root / "e"), "--summary", str(root / "s"),
            "--max-buffer-s", "4"])
        assert not (root / "s").exists()


def test_sigterm_stops_player_and_writes_partial_summary():
    # Teardown sends SIGTERM to the runner; it must stop the player and still
    # write the summary, counting the pause that was open at that moment.
    if os.name == "nt":
        skip("os.kill(SIGTERM) terminates the whole process on Windows")
    with tempfile.TemporaryDirectory() as directory:
        timer = threading.Timer(
            2.0, os.kill, args=(os.getpid(), signal.SIGTERM))
        timer.start()
        try:
            _, summary, _ = _run(Path(directory), (
                "import time\n"
                "print('Execution Time 1.0 > buffer size: 2')\n"
                "print('Execution Time 1.5 > measured throughput: 5000')\n"
                "print('Execution Time 3.0 > pause started')\n"
                "print('Execution Time 7.0 > buffer size: 0')\n"
                "time.sleep(60)\n"))
        finally:
            timer.cancel()
        assert summary["stopped_by_testbed"] is True
        assert summary["completed"] is False
        assert summary["pauses_number"] == 1
        assert summary["total_pause_seconds"] == 4.0
        assert summary["segments_downloaded"] == 1
        # A testbed stop is not a crash: the player is not restarted.
        assert summary["player_sessions"] == 1


# --- Child: retry ---------------------------------------------------------
class _FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self):
        return self._body


def _fake_factory(outcomes, calls):
    def factory(host, port, timeout=None):
        calls.append((host, port, timeout))
        outcome = outcomes.pop(0)
        connection = types.SimpleNamespace(close=lambda: None)

        def request(method, path):
            if isinstance(outcome, BaseException):
                raise outcome

        def getresponse():
            return _FakeResponse(*outcome)

        connection.request = request
        connection.getresponse = getresponse
        return connection
    return factory


def _fetch(outcomes, retries=2):
    attempts, rounds, sleeps, calls = [], [], [], []
    result = fetch_with_retry(
        "h", 80, "/seg", retries=retries, wait_s=1.5, timeout_s=10,
        on_attempt_failed=lambda **kw: attempts.append(kw),
        on_round_failed=lambda **kw: rounds.append(kw),
        connection_factory=_fake_factory(list(outcomes), calls),
        sleep=sleeps.append)
    return result, attempts, rounds, sleeps, calls


def test_fetch_retries_errors_and_5xx_then_succeeds():
    result, attempts, rounds, sleeps, calls = _fetch([
        ConnectionRefusedError("refused"), (503, b"busy"), (200, b"\x00\x01")])
    assert (result.status, result.body, result.attempts) == (
        200, b"\x00\x01", 3)
    assert [a["attempt"] for a in attempts] == [1, 2]
    assert "ConnectionRefusedError" in attempts[0]["error"]
    assert attempts[1]["error"] == "HTTP 503"
    assert rounds == []  # the third attempt of the round succeeded
    assert sleeps == [1.5, 1.5]
    assert calls[0] == ("h", 80, 10)


def test_fetch_records_failed_segment_and_keeps_trying():
    result, attempts, rounds, sleeps, _ = _fetch([
        ConnectionResetError(), socket.timeout("timed out"),
        http.client.RemoteDisconnected("gone"),
        (502, b""), (200, b"data")])
    # 1 + 2 retries failed: one failed segment, then a new round succeeds.
    assert len(attempts) == 4
    assert len(rounds) == 1 and rounds[0]["attempts"] == 3
    assert result.attempts == 5 and result.body == b"data"
    assert len(sleeps) == 4


def test_fetch_does_not_retry_not_found():
    result, attempts, _, _, _ = _fetch([(404, b"404 Not Found")])
    assert result.status == 404 and attempts == []


def test_fetch_retries_against_real_http_server():
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            status, body = (503, b"busy") if len(hits) == 1 else (200, b"ok")
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        failures = []
        result = fetch_with_retry(
            "127.0.0.1", server.server_address[1], "/x", retries=1,
            wait_s=0.01, timeout_s=5,
            on_attempt_failed=lambda **kw: failures.append(kw),
            on_round_failed=lambda **kw: None)
    finally:
        server.shutdown()
        server.server_close()
    assert result.body == b"ok" and result.attempts == 2
    assert hits == ["/x", "/x"] and failures[0]["error"] == "HTTP 503"


def test_player_state_emits_failure_records_with_segment_context():
    out = io.StringIO()
    options = types.SimpleNamespace(retries=1, retry_wait_s=0,
                                    request_timeout_s=10)

    def fake_fetch(host, port, path, **kw):
        assert (host, port) == ("10.0.0.1", 8080)
        kw["on_attempt_failed"](attempt=1, error="HTTP 503", elapsed_s=0.1)
        kw["on_round_failed"](attempts=2, elapsed_s=1.2)
        return types.SimpleNamespace(status=200, body=b"x")

    state = PlayerState(options, out=out, fetch=fake_fetch)
    state.player = types.SimpleNamespace(get_amount_of_video_to_play=lambda: 7)
    state.request = (42, 46980)
    connection = state.connection_class()("10.0.0.1:8080", "80")
    connection.request("GET", "/dash/a.m4s")
    assert connection.getresponse().read() == b"x"
    records = [line.split(" ", 2) for line in out.getvalue().splitlines()]
    assert [r[1] for r in records] == ["attempt_failed", "segment_failed"]
    failed = json.loads(records[1][2])
    assert (failed["segment"], failed["quality_bps"], failed["attempts"],
            failed["buffer_s"], failed["loop"]) == (42, 46980, 2, 7, 1)


# --- Staging --------------------------------------------------------------
def _fake_checkout(root, player_extra=""):
    source = root / "checkout"
    (source / "player").mkdir(parents=True)
    (source / "connection").mkdir()
    (source / "r2a").mkdir()
    (source / ".git").mkdir()
    (source / "main.py").write_text("", encoding="utf-8")
    (source / "player" / "player.py").write_text(
        "\n".join(original for _, original, _ in (URL_PATCH, *PAUSE_PATCHES))
        + "\n" + player_extra, encoding="utf-8")
    (source / "connection" / "connection_handler.py").write_text(
        SHAPING_OFF_PATCH[1] + "\n", encoding="utf-8")
    (source / "r2a" / "r2a_averagethroughput.py").write_text(
        "class R2A_AverageThroughput(IR2A):\n    pass\n", encoding="utf-8")
    (source / "dash_client.json").write_text(json.dumps({
        "url_mpd": "http://example.invalid/x.mpd",
        "r2a_algorithm": "R2AFixed", "max_buffer_size": 60}), encoding="utf-8")
    return source


def test_stage_configures_and_patches_checkout():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = _fake_checkout(root)
        staged = root / "staged"
        stage_pydash_source(
            source, staged, mpd_url="http://192.168.100.10/dash/1sec/a.mpd",
            r2a_algorithm="R2A_AverageThroughput", traffic_shaping=False)
        config = json.loads((staged / "dash_client.json").read_text())
        assert config["url_mpd"] == "http://192.168.100.10/dash/1sec/a.mpd"
        assert config["r2a_algorithm"] == "R2A_AverageThroughput"
        player = (staged / "player" / "player.py").read_text()
        for _, _, replacement in (URL_PATCH, *PAUSE_PATCHES):
            assert replacement in player
        handler = (staged / "connection" / "connection_handler.py").read_text()
        assert handler.startswith("if True:")
        assert not (staged / ".git").exists()
        # The source checkout itself is never modified.
        assert "pause started" not in (
            source / "player" / "player.py").read_text()


def test_stage_switches_shaping_off_by_default():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        staged = root / "staged"
        stage_pydash_source(
            _fake_checkout(root), staged, mpd_url="http://x/a.mpd",
            r2a_algorithm="R2A_AverageThroughput")
        handler = (staged / "connection" / "connection_handler.py").read_text()
        assert handler.startswith("if True:")


def test_stage_keeps_shaping_when_requested():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        staged = root / "staged"
        stage_pydash_source(
            _fake_checkout(root), staged, mpd_url="http://x/a.mpd",
            r2a_algorithm="R2A_AverageThroughput", traffic_shaping=True)
        handler = (staged / "connection" / "connection_handler.py").read_text()
        assert handler == SHAPING_OFF_PATCH[1] + "\n"


def test_stage_rejects_unknown_pydash_version_and_algorithm():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = _fake_checkout(root, player_extra=PAUSE_PATCHES[0][1])
        raises(RuntimeError, "Unsupported pyDash version", stage_pydash_source,
               source, root / "a", mpd_url="http://x/a.mpd",
               r2a_algorithm="R2A_AverageThroughput", traffic_shaping=False)
        raises(ValueError, "not found", stage_pydash_source,
               source, root / "b", mpd_url="http://x/a.mpd",
               r2a_algorithm="R2ANope", traffic_shaping=False)


def test_stage_applies_to_real_pydash_checkout():
    if not os.environ.get("PYDASH_SOURCE_DIR"):
        skip("needs a real pyDash checkout in PYDASH_SOURCE_DIR")
    with tempfile.TemporaryDirectory() as directory:
        for algorithm in ("R2A_AverageThroughput", "R2AFixed", "R2ARandom"):
            stage_pydash_source(
                os.environ["PYDASH_SOURCE_DIR"], Path(directory) / algorithm,
                mpd_url="http://192.168.100.10/dash/1sec/a.mpd",
                r2a_algorithm=algorithm, traffic_shaping=False)


# --- Smoke test with the real player --------------------------------------
SMOKE_SEGMENTS = 12  # segments copied per quality: a 12 s video
SMOKE_MPD = "BigBuckBunny_1s_simple_2014_05_09.mpd"


class _OutageHandler(http.server.SimpleHTTPRequestHandler):
    outage = threading.Event()

    def do_GET(self):
        if self.outage.is_set():
            self.send_error(503, "overloaded")
            return
        super().do_GET()

    def log_message(self, *args):
        pass


def test_real_player_loops_retries_and_logs_segments():
    pydash = os.environ.get("PYDASH_SOURCE_DIR")
    media = os.environ.get("PYDASH_MEDIA_DIR")
    if not pydash or not media:
        skip("needs PYDASH_SOURCE_DIR and PYDASH_MEDIA_DIR")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        # A short copy of the video, so a loop happens within seconds.
        served = root / "www" / "dash" / "1sec"
        served.mkdir(parents=True)
        shutil.copy(Path(media) / SMOKE_MPD, served)
        for representation in Path(media).glob("bunny_*bps"):
            target = served / representation.name
            target.mkdir()
            for number in range(1, SMOKE_SEGMENTS + 1):
                shutil.copy(representation / f"BigBuckBunny_1s{number}.m4s",
                            target)
        handler = _OutageHandler
        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            lambda *a, **kw: handler(*a, directory=str(root / "www"), **kw))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        staged = root / "pydash"
        stage_pydash_source(
            pydash, staged,
            mpd_url=f"http://127.0.0.1:{port}/dash/1sec/{SMOKE_MPD}",
            r2a_algorithm="R2A_AverageThroughput")
        (staged / "results").mkdir(exist_ok=True)
        env_path = os.environ.get("PYTHONPATH", "")
        try:
            import seaborn  # noqa: F401  (pyDash imports it, never uses it)
        except ImportError:
            stub = root / "stub"
            stub.mkdir()
            (stub / "seaborn.py").write_text("", encoding="utf-8")
            os.environ["PYTHONPATH"] = os.pathsep.join(
                filter(None, (str(stub), env_path)))
        # Outage: HTTP 503 from 12 s to 24 s, longer than the 8 s buffer.
        timers = [threading.Timer(12, handler.outage.set),
                  threading.Timer(24, handler.outage.clear)]
        for timer in timers:
            timer.start()
        try:
            main([
                "--source", str(staged),
                "--log", str(root / "pydash.log"),
                "--events", str(root / "events.csv"),
                "--summary", str(root / "qoe.json"),
                "--max-buffer-s", "8", "--retries", "2",
                "--retry-wait-s", "1", "--duration", "40"])
        finally:
            for timer in timers:
                timer.cancel()
            handler.outage.clear()
            os.environ["PYTHONPATH"] = env_path
            server.shutdown()
            server.server_close()
        summary = json.loads((root / "qoe.json").read_text(encoding="utf-8"))
        rows = _segments(root / "pydash_segments.csv")
        log = (root / "pydash.log").read_text(encoding="utf-8")
        print(json.dumps({k: v for k, v in summary.items() if k != "loops"},
                         indent=1))
        print("loops:", json.dumps(summary["loops"]))
        print("segment rows:", len(rows) - 1, "failed:",
              sum(1 for row in rows if row[-1] == "failed"))
        assert "Houston" not in log, log[-2000:]
        assert summary["stopped_at_deadline"] is True
        assert summary["player_sessions"] == 1, log[-2000:]
        assert summary["config"]["player_hooks_installed"] is True
        assert summary["config"]["traffic_shaping"] is False
        assert summary["loops_completed"] >= 1
        assert summary["failed_attempts"] >= 3
        assert summary["failed_segments"] >= 1
        assert summary["rebuffer_seconds"] > 0
        assert rows[0] == list(SEGMENT_COLUMNS)
        assert {row[-1] for row in rows[1:]} == {"ok", "failed"}
        assert max(float(row[7]) for row in rows[1:]) <= 8
        assert {row[1] for row in rows[1:]} >= {"1", "2"}


if __name__ == "__main__":
    import traceback
    failures = 0
    for name, test in sorted(globals().items()):
        if not name.startswith("test_") or not callable(test):
            continue
        try:
            test()
        except Skip as reason:
            print(f"SKIP {name}: {reason}")
        except Exception as error:  # report every failure, keep going
            failures += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
            traceback.print_exc()
        else:
            print(f"ok   {name}")
    sys.exit(1 if failures else 0)

#!/usr/bin/env python3
"""End-to-end: responses STREAM through the dial-out tunnel (SPEC §3.7) instead of arriving buffered.

  fake upstream ──chunked, delays──▶ capdel tunnel ──NDJSON frames, chunked POST──▶ pod/relay.ts ──▶ client

The real tunnel client (capdel.py) and the real relay (pod/relay.ts under `deno run`), against a
stdlib fake upstream standing in for the laptop broker (any chunked response — the tunnel is a
byte mux and never looks at the path):

  /sse   text/event-stream, 3 chunks 0.4s apart → the FIRST chunk reaches the client before the
         upstream has written its last; Content-Type + a custom header survive both hops
  /gz    a gzip body (not UTF-8)                 → byte-exact through both hops
  /boom  head + one chunk, then the socket dies  → the client gets an ERROR, never a cleanly
         truncated response (a truncated stream must not look finished); the relay says why
  dead   a second tunnel aimed at a closed port   → the agent gets the broker's 502 via the relay

Needs deno on PATH (skips otherwise). Touches only a tempdir.  Run: python3 -m pytest -q test
"""
import gzip, http.client, json, os, shutil, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
SECRET = "relay-test-secret"
SSE = b"data: 0\n\ndata: 1\n\ndata: 2\n\n"
GZ = gzip.compress(b"capdel \xff\xfe binary \x00 body " * 50, mtime=0)


class Upstream(BaseHTTPRequestHandler):
    """Stands in for the laptop broker: whatever the tunnel's --broker points at."""
    protocol_version = "HTTP/1.1"
    sse_writes: list = []                                      # perf_counter() per SSE chunk written

    def do_GET(self):
        if self.path == "/sse":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(3):
                d = f"data: {i}\n\n".encode()
                self.wfile.write(b"%x\r\n" % len(d) + d + b"\r\n"); self.wfile.flush()
                self.sse_writes.append(time.perf_counter())
                time.sleep(0.4)
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/gz":
            self.send_response(200); self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Length", str(len(GZ))); self.end_headers()
            self.wfile.write(GZ)
        elif self.path == "/boom":
            self.send_response(200); self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            self.wfile.write(b"5\r\nhello\r\n"); self.wfile.flush()
            self.close_connection = True                        # drop without the terminating 0-chunk
        else:
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")

    def log_message(self, *a): pass


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]


def _get(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    c.request("GET", path)
    return c, c.getresponse()


def _peek(port, path):
    c, r = _get(port, path)
    status, body = r.status, r.read()
    c.close()
    return status, body


def _wait(pred, dump, what, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if pred(): return
        except OSError:
            pass
        time.sleep(0.1)
    raise AssertionError(f"{what} did not come up within {timeout}s\n{dump()}")


def _tunnel(tmp, log, relay_port, bid, broker):
    return subprocess.Popen(
        [sys.executable, str(ROOT / "capdel.py"), "tunnel", "--relay", f"http://127.0.0.1:{relay_port}",
         "--broker-id", bid, "--broker", broker, "--secret", SECRET],
        cwd=ROOT, stdout=log, stderr=log, env={**os.environ, "CAPDEL_HOME": str(tmp / "home")})


@pytest.fixture(scope="module")
def rig():
    if not shutil.which("deno"):
        pytest.skip("deno not on PATH — pod/relay.ts needs it")
    tmp = Path(tempfile.mkdtemp(prefix="capdel-tunnel-"))
    logs = {n: open(tmp / f"{n}.log", "a+") for n in ("relay", "tunnel", "dead")}   # O_APPEND: the children share our file offset
    dump = lambda: "".join(f"--- {n}.log ---\n{f.seek(0) or f.read()}" for n, f in logs.items())
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    relay_port, dead_port = _free_port(), _free_port()
    procs = [
        subprocess.Popen(["deno", "run", "-A", str(ROOT / "pod/relay.ts")], cwd=ROOT,
                         stdout=logs["relay"], stderr=logs["relay"],
                         env={**os.environ, "PORT": str(relay_port), "CAPDEL_RELAY_SECRET": SECRET}),
        _tunnel(tmp, logs["tunnel"], relay_port, "t1", f"127.0.0.1:{upstream.server_address[1]}"),
        _tunnel(tmp, logs["dead"], relay_port, "dead", f"127.0.0.1:{dead_port}"),
    ]
    try:
        _wait(lambda: _peek(relay_port, "/mockup")[0] == 200, dump, "relay")
        _wait(lambda: _peek(relay_port, "/b/t1/json")[0] == 200, dump, "tunnel t1 registering with the relay")
        _wait(lambda: b"local broker unreachable" in _peek(relay_port, "/b/dead/json")[1], dump, "tunnel dead registering")
        yield SimpleNamespace(relay_port=relay_port, dump=dump)
    finally:
        for p in procs: p.terminate()
        for p in procs:
            try: p.wait(5)
            except subprocess.TimeoutExpired: p.kill()
        upstream.shutdown()
        for f in logs.values(): f.close()
        shutil.rmtree(tmp, ignore_errors=True)


def test_sse_streams_incrementally_with_headers(rig):
    Upstream.sse_writes.clear()
    c, r = _get(rig.relay_port, "/b/t1/sse")
    assert r.status == 200, rig.dump()
    assert r.getheader("Content-Type") == "text/event-stream"
    assert r.getheader("Cache-Control") == "no-cache"
    parts, arrivals = [], []
    while chunk := r.read1(1 << 16):
        parts.append(chunk); arrivals.append(time.perf_counter())
    c.close()
    writes = Upstream.sse_writes
    assert b"".join(parts) == SSE
    assert len(writes) == 3 and len(arrivals) >= 2, "chunks were coalesced into one buffered blob"
    assert arrivals[0] < writes[-1], \
        f"first chunk arrived at {arrivals[0]:.3f}, upstream only finished at {writes[-1]:.3f} — buffered, not streamed"


def test_gzip_body_round_trips_byte_exact(rig):
    c, r = _get(rig.relay_port, "/b/t1/gz")
    assert r.status == 200 and r.getheader("Content-Type") == "application/gzip", rig.dump()
    assert r.read() == GZ
    c.close()


def test_broker_dropping_mid_stream_errors_the_client(rig):
    c, r = _get(rig.relay_port, "/b/t1/boom")
    assert r.status == 200
    got = []
    with pytest.raises(http.client.IncompleteRead):     # the relay cuts the connection: never a clean b"" end
        while chunk := r.read1(1 << 16): got.append(chunk)
    c.close()
    assert got == [b"hello"]
    _wait(lambda: "stream aborted: broker stream failed" in rig.dump(), rig.dump, "relay's abort line on stderr")


def test_unreachable_broker_answers_502_through_the_relay(rig):
    status, body = _peek(rig.relay_port, "/b/dead/anything")
    assert status == 502, body
    assert "local broker unreachable" in json.loads(body)["error"]


def test_a_stream_does_not_block_other_requests(rig):
    done = []
    t = threading.Thread(target=lambda: done.append(_get(rig.relay_port, "/b/t1/sse")[1].read()))
    t.start()
    time.sleep(0.1)                                      # the stream is in flight (it lasts ≥ 0.8s)
    t0 = time.perf_counter()
    c, r = _get(rig.relay_port, "/b/t1/json")
    assert r.read() == b"{}"; c.close()
    assert time.perf_counter() - t0 < 0.5, "a streaming reply held up the queue"
    t.join(10)
    assert done == [SSE]

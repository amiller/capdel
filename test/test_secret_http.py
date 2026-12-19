"""secret caps in http mode: /caps/<id>/proxy/<path> forwards to the cap's one destination with
the vaulted credential injected as a header. Black-box: a throwaway broker + local fake upstreams."""
import hashlib, hmac, http.client, json, os, secrets, socket, ssl, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parent.parent
CAPDEL = str(ROOT / "capdel.py")
KEY = "sk-MARKER-proxy-never-leak"
INJECT = "Authorization: Bearer {{secret}}"


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"     # like real providers: SSE arrives chunked
    seen, go = [], threading.Event()

    def _do(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        Upstream.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()), "body": body.decode()})
        if self.path == "/sse":
            self.send_response(200); self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            chunk = lambda b: self.wfile.write(b"%x\r\n%s\r\n" % (len(b), b))
            chunk(b"data: 1\n\n")
            chunk(b"data: 2\n\n" if Upstream.go.wait(5) else b"data: BUFFERED\n\n"); chunk(b"")
            return
        code = 418 if self.path == "/teapot" else 200
        out = json.dumps({"path": self.path}).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

    do_GET = do_POST = do_PUT = _do

    def log_message(self, *a): pass


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@pytest.fixture(scope="module")
def env():
    home = tempfile.mkdtemp(prefix="capdel-proxy-")
    d = tempfile.mkdtemp(prefix="capdel-proxy-tls-")
    cert, key = f"{d}/cert.pem", f"{d}/key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert, "-days", "1",
                    "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                   check=True, capture_output=True)
    up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    tup = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
    tup.socket = ctx.wrap_socket(tup.socket, server_side=True)
    for s in (up, tup):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    port = free_port()
    e = {**os.environ, "CAPDEL_HOME": home, "SSL_CERT_FILE": cert, "CAPDEL_POP": "allow"}
    srv = subprocess.Popen([sys.executable, CAPDEL, "serve", "--bind", f"127.0.0.1:{port}"], stderr=subprocess.DEVNULL, env=e)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close(); break
        except OSError:
            time.sleep(0.1)
    yield {"home": home, "env": e, "port": port, "up": up.server_address[1], "tup": tup.server_address[1]}
    srv.terminate(); up.shutdown(); tup.shutdown()


def vault(env, port, *extra, tls=False, pop=False):
    args = [sys.executable, CAPDEL, "vault", "--name", "up", "--allow", f"127.0.0.1:{port}", "--inject", INJECT,
            "--http", *([] if tls else ["--no-tls"]), *([] if pop else ["--no-pop"]), *extra]
    r = subprocess.run(args, input=KEY, capture_output=True, text=True, env=env["env"])
    assert r.returncode == 0, r.stderr
    return dict(l.split("=", 1) for l in r.stdout.split() if "=" in l)


def req(env, method, path, token=None, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", env["port"], timeout=10)
    h = {**({"Authorization": f"Bearer {token}"} if token else {}), **(headers or {})}
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse()
    return r.status, r.read()


def test_injects_key_and_strips_client_auth(env):
    cap = vault(env, env["up"])
    Upstream.seen.clear()
    st, out = req(env, "GET", f"/caps/{cap['id']}/proxy/v1/models?x=1", cap["token"], headers={"X-Keep": "yes"})
    assert st == 200 and json.loads(out) == {"path": "/v1/models?x=1"}
    h = Upstream.seen[-1]["headers"]
    assert h["Authorization"] == f"Bearer {KEY}" and h["X-Keep"] == "yes"
    assert cap["token"] not in json.dumps(h)
    st, out = req(env, "POST", f"/caps/{cap['id']}/proxy/v1/chat", cap["token"], body={"a": 1})
    assert st == 200 and Upstream.seen[-1]["body"] == '{"a": 1}'
    audit = (Path(env["home"]) / "audit.jsonl").read_text()
    assert KEY not in audit and f'"dest": "127.0.0.1:{env["up"]}"' in audit and '"status": 200' in audit
    st, desc = req(env, "GET", f"/caps/{cap['id']}", cap["token"])
    assert st == 200 and "/proxy/<path>" in desc.decode() and KEY not in desc.decode()


def test_upstream_status_passes_through(env):
    cap = vault(env, env["up"])
    assert req(env, "GET", f"/caps/{cap['id']}/proxy/teapot", cap["token"])[0] == 418


def test_real_tls_upstream(env):
    cap = vault(env, env["tup"], tls=True)
    st, _ = req(env, "GET", f"/caps/{cap['id']}/proxy/tls", cap["token"])
    assert st == 200 and Upstream.seen[-1]["headers"]["Authorization"] == f"Bearer {KEY}"


def test_bad_token_refused_and_upstream_untouched(env):
    cap = vault(env, env["up"])
    Upstream.seen.clear()
    assert req(env, "GET", f"/caps/{cap['id']}/proxy/x", "ct-wrong")[0] == 401
    assert req(env, "GET", f"/caps/{cap['id']}/proxy/x")[0] == 401
    assert Upstream.seen == []


def test_destination_rules(env):
    r = subprocess.run([sys.executable, CAPDEL, "vault", "--name", "two", "--allow", "127.0.0.1:1", "--allow", "127.0.0.1:2",
                        "--inject", INJECT, "--http", "--no-pop"], input=KEY, capture_output=True, text=True, env=env["env"])
    assert r.returncode != 0 and "exactly one destination" in r.stderr
    r = subprocess.run([sys.executable, CAPDEL, "vault", "--name", "raw", "--allow", "127.0.0.1:1",
                        "--inject", "GET / HTTP/1.1\r\nAuthorization: {{secret}}\r\n\r\n", "--http", "--no-pop"],
                       input=KEY, capture_output=True, text=True, env=env["env"])
    assert r.returncode != 0 and "one header line" in r.stderr
    cap = vault(env, env["up"])
    st, out = req(env, "POST", f"/caps/{cap['id']}/attenuate", cap["token"],
                  {"constraints": {"destinations": [["evil.example", 443]], "inject": INJECT, "tls": False, "http": True}})
    assert st == 403 and b"not covered" in out
    st, out = req(env, "POST", f"/caps/{cap['id']}/invoke", cap["token"], {"op": "connect", "host": "127.0.0.1", "port": env["up"]})
    assert st == 403 and b"proxy" in out


def test_non_http_secret_cap_has_no_proxy(env):
    r = subprocess.run([sys.executable, CAPDEL, "vault", "--name", "raw", "--allow", f"127.0.0.1:{env['up']}", "--no-tls",
                        "--no-pop", "--inject", "GET / HTTP/1.0\r\nAuthorization: {{secret}}\r\n\r\n"],
                       input=KEY, capture_output=True, text=True, env=env["env"])
    cap = dict(l.split("=", 1) for l in r.stdout.split() if "=" in l)
    st, out = req(env, "GET", f"/caps/{cap['id']}/proxy/x", cap["token"])
    assert st == 403 and b"not in http mode" in out


def test_sse_streams_chunk_by_chunk(env):
    cap = vault(env, env["up"])
    Upstream.go.clear()
    c = http.client.HTTPConnection("127.0.0.1", env["port"], timeout=10)
    c.request("GET", f"/caps/{cap['id']}/proxy/sse", headers={"Authorization": f"Bearer {cap['token']}"})
    r = c.getresponse()
    assert r.status == 200 and r.headers["Content-Type"] == "text/event-stream"
    assert r.read1(100) == b"data: 1\n\n"      # arrives while upstream is still blocked on `go`
    Upstream.go.set()
    assert r.read() == b"data: 2\n\n"


def test_max_bytes_truncates(env):
    cap = vault(env, env["up"], "--max-bytes", "5")
    c = http.client.HTTPConnection("127.0.0.1", env["port"], timeout=10)
    c.request("GET", f"/caps/{cap['id']}/proxy/abc", headers={"Authorization": f"Bearer {cap['token']}"})
    with pytest.raises(http.client.IncompleteRead):
        c.getresponse().read()
    assert '"truncated": true' in (Path(env["home"]) / "audit.jsonl").read_text().splitlines()[-1]


def test_json_allow_and_max(env):
    cap = vault(env, env["up"], "--json-allow", "model=a,b", "--json-max", "max_tokens=100")
    p, t = f"/caps/{cap['id']}/proxy/v1/chat/completions", cap["token"]
    assert req(env, "POST", p, t, {"model": "a", "max_tokens": 100})[0] == 200
    assert req(env, "POST", p, t, {"model": "c", "max_tokens": 10})[0] == 403
    assert req(env, "POST", p, t, {"model": "a"})[0] == 403
    assert req(env, "POST", p, t, {"model": "a", "max_tokens": 101})[0] == 403
    assert req(env, "POST", p, t, [1])[0] == 403
    assert req(env, "GET", f"/caps/{cap['id']}/proxy/v1/models", t)[0] == 200   # no body: nothing to check


def test_forwards_the_checked_body(env):
    cap = vault(env, env["up"], "--json-allow", "model=a")
    c = http.client.HTTPConnection("127.0.0.1", env["port"], timeout=10)
    c.request("POST", f"/caps/{cap['id']}/proxy/x", body=b'{"model": "expensive", "model": "a"}',
              headers={"Authorization": f"Bearer {cap['token']}"})
    assert c.getresponse().status == 200 and json.loads(Upstream.seen[-1]["body"]) == {"model": "a"}
    assert Upstream.seen[-1]["body"].count("model") == 1


def test_http_key_must_be_one_header_safe_line(env):
    r = subprocess.run([sys.executable, CAPDEL, "vault", "--name", "ml", "--allow", "127.0.0.1:1", "--inject", INJECT,
                        "--http", "--no-pop"], input=KEY + "\nsecond-line", capture_output=True, text=True, env=env["env"])
    assert r.returncode != 0 and "printable ASCII" in r.stderr and KEY not in r.stderr


def test_narrowing(env):
    cap = vault(env, env["up"], "--json-allow", "model=a,b", "--json-max", "max_tokens=100")
    base = {"destinations": [["127.0.0.1", env["up"]]], "inject": INJECT, "tls": False, "http": True}
    def att(**c):
        return req(env, "POST", f"/caps/{cap['id']}/attenuate", cap["token"], {"constraints": {**base, **c}})
    st, out = att(json_allow={"model": ["a"]}, json_max={"max_tokens": 50})
    assert st == 200
    child = json.loads(out)
    assert req(env, "POST", f"/caps/{child['id']}/proxy/x", child["token"], {"model": "b", "max_tokens": 1})[0] == 403
    assert req(env, "POST", f"/caps/{child['id']}/proxy/x", child["token"], {"model": "a", "max_tokens": 1})[0] == 200
    assert att(json_allow={"model": ["a", "z"]}, json_max={"max_tokens": 50})[0] == 403
    assert att(json_max={"max_tokens": 50})[0] == 403                         # dropping json_allow widens
    assert att(json_allow={"model": ["a"]}, json_max={"max_tokens": 200})[0] == 403
    assert att(json_allow={"model": ["a"]})[0] == 403
    assert att(http=False, inject=INJECT)[0] == 403


def test_revoked_and_expired_refused(env):
    cap = vault(env, env["up"])
    subprocess.run([sys.executable, CAPDEL, "revoke", cap["id"]], check=True, capture_output=True, env=env["env"])
    st, out = req(env, "GET", f"/caps/{cap['id']}/proxy/x", cap["token"])
    assert st == 403 and b"revoked" in out
    cap = vault(env, env["up"], "--ttl", "1s")
    time.sleep(2.1)
    st, out = req(env, "GET", f"/caps/{cap['id']}/proxy/x", cap["token"])
    assert st == 403 and b"expired" in out


def test_pop_cap_needs_signature(env):
    cap = vault(env, env["up"], pop=True)
    path = f"/caps/{cap['id']}/proxy/v1/models"
    assert req(env, "GET", path, cap["token"])[0] == 403
    nonce, ts = secrets.token_hex(16), str(int(time.time()))
    msg = "\n".join(["capdel-hmac-sha256", "GET", path, hashlib.sha256(b"").hexdigest(), nonce, ts])
    sig = hmac.new(cap["token"].encode(), msg.encode(), hashlib.sha256).hexdigest()
    st, _ = req(env, "GET", path, headers={"Capdel-Nonce": nonce, "Capdel-Timestamp": ts, "Capdel-Signature": sig})
    assert st == 200 and Upstream.seen[-1]["headers"]["Authorization"] == f"Bearer {KEY}"
    assert not any(k.lower().startswith("capdel-") for k in Upstream.seen[-1]["headers"])
    assert subprocess.run([sys.executable, CAPDEL, "tree"], capture_output=True, text=True, env=env["env"]).stdout.count("http") >= 1

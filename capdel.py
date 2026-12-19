#!/usr/bin/env python3
"""capdel — broker for dynamic capability delegation to agents. See SPEC.md."""
import argparse, base64, contextlib, ctypes, fcntl, hashlib, hmac, json, os, platform, re, secrets, signal, socket, ssl, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOME = Path(os.environ.get("CAPDEL_HOME", str(Path.home() / ".capdel")))
CAPS, REQS, AUDIT, SECRETS = HOME / "caps", HOME / "requests", HOME / "audit.jsonl", HOME / "secrets"
# `secret`-type caps vault the credential here (issue #19). The value is NEVER a field on the
# cap JSON (cap["secret"] is the unrelated PoP HMAC key); only `secret_ref` points at a file
# under SECRETS, read solely inside secret_invoke. Encrypted-at-rest, stdlib-only.
FS_OPS = {"list", "read", "write", "stat"}
DEF_MAX_BYTES, DEF_TIMEOUT, DEF_MAX_OUTPUT = 1 << 20, 60, 1 << 18
OWNER_SECRET = os.environ.get("CAPDEL_OWNER_SECRET")  # gates read-only /_tree, /_audit
REQUEST_TTL = int(os.environ.get("CAPDEL_REQUEST_TTL", 3600))  # escalation requests expire after this
ESCALATE_HOOK = os.environ.get("CAPDEL_ESCALATE_HOOK")
HOOK_TIMEOUT = 10

# --- Proof-of-possession (HMAC-PoP), issue #4 — see tasks/pop-design-hmac.md ------------------
# CAPDEL_POP=off (default: bearer-only, existing flows unchanged) | allow (per-request)
# | require (PoP mandatory). Per-cap `pop: true` (mint --pop) forces PoP even under allow.
POP_MODE = os.environ.get("CAPDEL_POP", "off")
SKEW = 300  # ±seconds a signed request's timestamp may drift
SCHEME = "capdel-hmac-sha256"
_nonces, _nlock = {}, threading.Lock()  # nonce -> expiry unix ts (in-memory replay store)


def _git_commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"],
                                       cwd=str(Path(__file__).resolve().parent),
                                       text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


COMMIT = os.environ.get("CAPDEL_COMMIT") or _git_commit()  # env pin wins: bundled/container deploys have no .git

# The agent-side signer, served verbatim at GET /capdel-sign and inlined into a PoP cap's
# self-description, so an agent with only CAPDEL_URL + CAPDEL_TOKEN can bootstrap itself.
# Keep this byte-for-byte identical to the standalone ./capdel-sign file in the repo root.
SIGN_HELPER = '''#!/usr/bin/env python3
# capdel-sign — sign+send a capdel PoP request (HMAC-SHA256), or derive a child secret.
#   capdel-sign METHOD PATH [BODY]   sign and send via curl (BODY is JSON text, or empty)
#   capdel-sign derive <child-id>    derive a child cap's secret locally (attenuation mode b)
# Env: CAPDEL_URL (broker base, may include a relay /b/<id> prefix; the signed PATH never does),
#      CAPDEL_TOKEN (this cap's secret key — used to sign, NEVER sent on the wire).
import hashlib, hmac, os, secrets, subprocess, sys, time
SCHEME = "capdel-hmac-sha256"
tok = os.environ["CAPDEL_TOKEN"].encode()

def send(method, path, body):
    base = os.environ["CAPDEL_URL"].rstrip("/")
    bh = hashlib.sha256(body.encode()).hexdigest()
    nonce, ts = secrets.token_hex(16), str(int(time.time()))
    msg = "\\n".join([SCHEME, method.upper(), path, bh, nonce, ts]).encode()
    sig = hmac.new(tok, msg, hashlib.sha256).hexdigest()
    args = ["curl", "-s", "-X", method.upper(), base + path,
            "-H", "Capdel-Nonce: " + nonce, "-H", "Capdel-Timestamp: " + ts,
            "-H", "Capdel-Signature: " + sig]
    if body:
        args += ["-H", "Content-Type: application/json", "--data-binary", body]
    sys.exit(subprocess.call(args))

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "derive":
        print("ct-" + hmac.new(tok, sys.argv[2].encode(), hashlib.sha256).hexdigest()[:32])
    else:
        send(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "")
'''


class Denied(Exception): pass


def ensure_home():
    for d in (CAPS, REQS, SECRETS):
        d.mkdir(parents=True, exist_ok=True)
    HOME.chmod(0o700)


# --- `secret` cap vault (issue #19) -----------------------------------------------------------
# At-rest protection for pasted credentials. No symmetric cipher ships in the Python stdlib,
# so this is an HMAC-SHA256 counter-mode keystream XOR'd against the plaintext, with an
# HMAC tag for tamper detection. Prototype-grade by design (the issue's own caveat: without
# kernel confinement #8 a holder with FS access can read the vault anyway — this layer is
# belt-and-suspenders against offline disk reads / accidental commits, not a strong bound).
# Upgrade path: AES-GCM via `cryptography`, or a kernel keyring. Fast to decrypt (a few HMACs).

def _keystream(key, salt, n):
    out, i = b"", 0
    while len(out) < n:
        out += hmac.new(key, salt + i.to_bytes(8, "big"), hashlib.sha256).digest()
        i += 1
    return out[:n]


def _master_key():
    p = SECRETS / "master.key"
    if not p.exists():
        SECRETS.mkdir(parents=True, exist_ok=True)
        p.write_bytes(secrets.token_bytes(32))
        p.chmod(0o600)
    return p.read_bytes()


def vault_store(capid, value):
    SECRETS.mkdir(parents=True, exist_ok=True)
    mk, salt = _master_key(), secrets.token_bytes(16)
    pt = value.encode()
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(mk, salt, len(pt))))
    tag = hmac.new(mk, salt + ct, hashlib.sha256).digest()
    f = SECRETS / f"{capid}.bin"
    f.write_bytes(salt + tag + ct)
    f.chmod(0o600)


def vault_load(capid):
    f = SECRETS / f"{capid}.bin"
    if not f.exists():
        raise Denied(f"no vaulted secret for {capid} (secret_ref points nowhere)")
    blob = f.read_bytes()
    salt, tag, ct = blob[:16], blob[16:48], blob[48:]
    mk = _master_key()
    if not hmac.compare_digest(hmac.new(mk, salt + ct, hashlib.sha256).digest(), tag):
        raise Denied(f"vaulted secret for {capid} is corrupt or tampered (HMAC mismatch)")
    return bytes(a ^ b for a, b in zip(ct, _keystream(mk, salt, len(ct)))).decode()


def now(): return int(time.time())
def sha(t): return hashlib.sha256(t.encode()).hexdigest()
def req_status(req):  # a pending request past its TTL is effectively expired
    return "expired" if req["status"] == "pending" and now() > req.get("expires_at", 1 << 62) else req["status"]


def load(kind_dir, oid):
    p = kind_dir / f"{oid}.json"
    if not re.fullmatch(r"[a-z]+-[0-9a-f]+", oid or "") or not p.exists():
        return None
    return json.loads(p.read_text())


def save(kind_dir, obj):
    # Atomic write (temp file + os.replace): readers of a cap (e.g. _authn's load) take NO
    # lock, so a plain write_text can hand them a torn half-written JSON under the #16 race
    # (json.JSONDecodeError -> handler dies -> connection dropped). rename(2) is atomic on
    # POSIX; the temp lives in the same dir (same fs) and is pid-suffixed so concurrent
    # writers of the same id never share a temp. Dot-prefixed + .tmp so all_caps()'s
    # *.json glob never sees it.
    tmp = kind_dir / f".{obj['id']}.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(obj, indent=1))
    os.replace(tmp, kind_dir / f"{obj['id']}.json")


@contextlib.contextmanager
def _cap_locked(cid):
    """Per-cap cross-process advisory lock (fcntl.flock) serializing read-modify-writes of an
    existing cap. Held by invoke's last_used stamp (record_last_used), fire_event, and
    cmd_revoke, so a stale in-memory copy can never clobber a revoke that landed in the window
    between the auth-time load and the save (the TOCTOU un-revoke, issue #16). Advisory locks
    only protect writers that take them — every in-tree path that mutates an existing cap's
    revoked state now does."""
    d = HOME / "locks"
    d.mkdir(parents=True, exist_ok=True)
    lf = (d / f"{cid}.lock").open("w")
    try:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        lf.close()


def record_last_used(cid):
    """Stamp last_used on the FRESHEST on-disk cap, under the per-cap lock. The cap a handler
    holds in memory was loaded at auth time; re-saving that stale copy after a racing
    fire_event/revoke would silently un-revoke it. Re-load under the lock and SKIP the write
    when the cap is revoked or has vanished (issue #16)."""
    with _cap_locked(cid):
        fresh = load(CAPS, cid)
        if fresh is None or fresh.get("revoked"):
            return
        fresh["last_used"] = now()
        save(CAPS, fresh)


def audit(**kw):
    kw = {"ts": now(), **kw}
    with AUDIT.open("a") as f:
        f.write(json.dumps(kw) + "\n")


def cap_lineage(cap):
    lineage = []
    while cap:
        lineage.append(cap["id"])
        cap = load(CAPS, cap["parent"]) if cap.get("parent") else None
    return lineage


def cap_audit(cap_id, n=10):
    return [e for e in audit_tail() if e.get("cap") == cap_id][-n:]


def fire_escalation_hook(req, cap):
    """Notify an owner without making the hook part of the broker request path."""
    if not ESCALATE_HOOK:
        return
    envelope = {
        "granted_if_approved": req["want"],
        "kind": "escalation.filed",
        "request_id": req["id"],
        "cap": {"id": cap["id"], "name": cap["name"], "lineage": cap_lineage(cap)},
        "reason": req["reason"], "want": req["want"], "expires_at": req["expires_at"],
        "decide": {"approve": f"capdel approve {req['id']}", "deny": f"capdel deny {req['id']}"},
    }

    def run():
        try:
            p = subprocess.Popen([ESCALATE_HOOK], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                p.communicate(json.dumps(envelope).encode() + b"\n", timeout=HOOK_TIMEOUT)
            except subprocess.TimeoutExpired:
                p.kill(); p.communicate()
                audit(event="hook", request=req["id"], decision="fail", reason="timeout")
                return
            if p.returncode:
                audit(event="hook", request=req["id"], decision="fail", reason=f"exit {p.returncode}")
        except (OSError, ValueError) as e:
            audit(event="hook", request=req["id"], decision="fail", reason=str(e))

    threading.Thread(target=run, daemon=True).start()


def request_view(req):
    cap = load(CAPS, req["cap"])
    filed_want = req.get("filed_want", req["want"])
    return {"id": req["id"], "status": req_status(req), "granted_if_approved": filed_want,
            "want": filed_want, "reason": req["reason"], "created": req["created"],
            "expires_at": req["expires_at"],
            "cap": ({"id": cap["id"], "name": cap["name"], "type": cap["type"],
                     "lineage": cap_lineage(cap), "expires_at": cap["expires_at"],
                     "audit": cap_audit(cap["id"])} if cap else None)}


def all_caps(): return [json.loads(p.read_text()) for p in sorted(CAPS.glob("*.json"))]


def _nonce_seen(nonce, ts):
    """Record a nonce; return True if it was already seen (replay). A nonce is remembered
    for at most 2*SKEW, after which the timestamp check alone rejects any replay."""
    exp = max(now(), ts) + SKEW
    with _nlock:
        for stale in [n for n, e in _nonces.items() if e < now()]:  # lazy GC
            del _nonces[stale]
        if nonce in _nonces:
            return True
        _nonces[nonce] = exp
        return False


def verify_pop(cap, method, path, body_bytes, headers):
    """Holder-bound PoP: HMAC-SHA256 over (scheme, method, path, body-sha256, nonce,
    timestamp), keyed by the cap's stored secret. Raises Denied on any failure. The HMAC
    is verified BEFORE the nonce is consumed, so unsigned garbage cannot burn nonces.
    `path` is the broker-local request-target (what the broker sees, post relay-strip)."""
    if not cap.get("secret"):
        raise Denied("capability has no PoP secret — mint with --pop (or run under CAPDEL_POP=allow)")
    sig = headers.get("Capdel-Signature", "")
    nonce = headers.get("Capdel-Nonce", "")
    ts_s = headers.get("Capdel-Timestamp", "")
    if not (sig and nonce and ts_s):
        raise Denied("missing PoP headers (Capdel-Signature/Nonce/Timestamp)")
    try:
        ts = int(ts_s)
    except ValueError:
        raise Denied("bad Capdel-Timestamp")
    if abs(now() - ts) > SKEW:
        raise Denied(f"timestamp outside \u00b1{SKEW}s window")
    bh = hashlib.sha256(body_bytes).hexdigest()
    canonical = "\n".join([SCHEME, method, path, bh, nonce, ts_s])
    expect = hmac.new(cap["secret"].encode(), canonical.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, sig):
        raise Denied("bad signature")
    if _nonce_seen(nonce, ts):
        raise Denied("nonce replay")
    return True


def check_live(cap):
    c = cap
    while c:
        if c["revoked"]: raise Denied(f"capability {c['id']} is revoked")
        if now() > c["expires_at"]: raise Denied(f"capability {c['id']} is expired")
        c = load(CAPS, c["parent"]) if c["parent"] else None


def effective_closes_on(cap):
    """Union of closes_on along the ancestor chain — the events that would close this cap,
    whether declared on it or inherited (a parent closing revokes its whole subtree)."""
    evs, c = set(), cap
    while c:
        evs |= set(c.get("closes_on") or [])
        c = load(CAPS, c["parent"]) if c["parent"] else None
    return sorted(evs)


def fire_event(name):
    """Close (revoke) every non-revoked cap whose closes_on lists `name`. This is the trusted
    closure primitive (PORTICO): a cap's authority dies with the reason it was granted. Only the
    owner files events (CLI or owner-secret /_event) — a delegated holder must not be able to
    forge the 'tests passed' signal that justifies continued authority. Children whose closure
    comes only from an ancestor die via check_live's ancestor walk; marking the ancestor is enough."""
    if not re.fullmatch(r"[\w.:-]+", name or ""):
        raise Denied("event name must match [\\w.:-]+")
    closed = []
    for c in all_caps():
        if c.get("revoked"):
            continue
        if name in (c.get("closes_on") or []):
            with _cap_locked(c["id"]):
                fresh = load(CAPS, c["id"])   # re-load under lock; a concurrent writer may have moved it
                if not fresh or fresh.get("revoked"):
                    continue                   # lost the race — another writer already closed it
                fresh["revoked"] = True
                save(CAPS, fresh)
                closed.append(fresh["id"])
    audit(event="close_event", name=name, closed=closed)
    return closed


def resolve_inside(root, path):
    rp, rroot = os.path.realpath(path), os.path.realpath(root)
    if os.path.commonpath([rroot, rp]) != rroot:
        raise Denied(f"path {path} escapes root {root}")
    return rp


def path_under(parent, child):
    rp, rc = os.path.realpath(parent), os.path.realpath(child)
    return os.path.commonpath([rp, rc]) == rp


def validate_constraints(type_, c):
    if type_ == "fs":
        if not (isinstance(c.get("root"), str) and os.path.isabs(c["root"])):
            raise Denied("fs constraints need an absolute 'root'")
        if not c.get("ops") or set(c["ops"]) - FS_OPS:
            raise Denied(f"fs 'ops' must be a non-empty subset of {sorted(FS_OPS)}")
    elif type_ == "exec":
        allow = c.get("allow")
        if not allow or not all(isinstance(a, list) and a and all(isinstance(x, str) for x in a) for a in allow):
            raise Denied("exec 'allow' must be a non-empty list of argv prefixes (lists of strings)")
        if not (isinstance(c.get("cwd_root"), str) and os.path.isabs(c["cwd_root"])):
            raise Denied("exec constraints need an absolute 'cwd_root'")
        if not isinstance(c.get("deny_syscalls", []), list) or any(not isinstance(name, str) for name in c.get("deny_syscalls", [])):
            raise Denied("exec 'deny_syscalls' must contain syscall names")
        for key in ("cpu_quota_us", "memory_max_bytes", "disk_max_bps"):
            if key in c and (not isinstance(c[key], int) or c[key] <= 0):
                raise Denied(f"exec {key} must be a positive integer")
        _check_enforceable(c)
    elif type_ == "net":
        allow = c.get("allow")
        if not allow or not all(isinstance(a, list) and len(a) == 2 and isinstance(a[0], str)
                                and isinstance(a[1], int) and a[1] >= 0 for a in allow):
            raise Denied("net 'allow' must be a non-empty list of [host, port] (port int, 0=any)")
    elif type_ == "llm":
        if not c.get("models") or not all(isinstance(m, str) for m in c["models"]):
            raise Denied("llm 'models' must be a non-empty list of model-name strings")
        if "max_tokens" in c and not (isinstance(c["max_tokens"], int) and c["max_tokens"] > 0):
            raise Denied("llm 'max_tokens' must be a positive int")
    elif type_ == "secret":
        dests = c.get("destinations")
        if not dests or not all(isinstance(d, list) and len(d) == 2 and isinstance(d[0], str)
                                and isinstance(d[1], int) and d[1] >= 0 for d in dests):
            raise Denied("secret 'destinations' must be a non-empty list of [host, port] (port int, 0=any)")
        if not isinstance(c.get("inject"), str) or "{{secret}}" not in c["inject"]:
            raise Denied("secret 'inject' must be a template string containing the literal {{secret}}")
        if "tls" in c and not isinstance(c["tls"], bool):
            raise Denied("secret 'tls' must be a boolean")
        if "max_bytes" in c and not (isinstance(c["max_bytes"], int) and c["max_bytes"] > 0):
            raise Denied("secret 'max_bytes' must be a positive int")
        if "timeout_s" in c and not (isinstance(c["timeout_s"], int) and c["timeout_s"] > 0):
            raise Denied("secret 'timeout_s' must be a positive int")
    else:
        raise Denied(f"unknown capability type {type_!r}")


def check_subset(type_, child, parent_cap):
    if type_ != parent_cap["type"]:
        raise Denied(f"type {type_!r} differs from parent type {parent_cap['type']!r}")
    p = parent_cap["constraints"]
    if type_ == "fs":
        extra = set(child["ops"]) - set(p["ops"])
        if extra: raise Denied(f"ops {sorted(extra)} exceed parent ops {p['ops']}")
        if not path_under(p["root"], child["root"]):
            raise Denied(f"root {child['root']} is not under parent root {p['root']}")
        if child.get("max_bytes", DEF_MAX_BYTES) > p.get("max_bytes", DEF_MAX_BYTES):
            raise Denied("max_bytes exceeds parent's")
    elif type_ == "exec":
        for a in child["allow"]:
            if not any(a[:len(pref)] == pref for pref in p["allow"]):
                raise Denied(f"argv prefix {a} is not an extension of any parent prefix {p['allow']}")
        if not path_under(p["cwd_root"], child["cwd_root"]):
            raise Denied(f"cwd_root {child['cwd_root']} is not under parent's {p['cwd_root']}")
        if child.get("timeout_s", DEF_TIMEOUT) > p.get("timeout_s", DEF_TIMEOUT):
            raise Denied("timeout_s exceeds parent's")
        if child.get("max_output", DEF_MAX_OUTPUT) > p.get("max_output", DEF_MAX_OUTPUT):
            raise Denied("max_output exceeds parent's")
        if not set(child.get("deny_syscalls", [])) >= set(p.get("deny_syscalls", [])):
            raise Denied("exec deny_syscalls may only be narrowed")
        for key in ("cpu_quota_us", "memory_max_bytes", "disk_max_bps"):
            if key in child and (key not in p or child[key] >= p[key]):
                raise Denied(f"{key} may only be narrowed")
            if key not in child and key in p:
                raise Denied(f"{key} cannot be removed from a child capability")
    elif type_ == "net":
        for ch, cp in child["allow"]:
            if not any(ph == ch and (pp == 0 or pp == cp) for ph, pp in p["allow"]):
                raise Denied(f"destination [{ch}, {cp}] not covered by parent allow {p['allow']}")
        if child.get("max_bytes", DEF_MAX_BYTES) > p.get("max_bytes", DEF_MAX_BYTES):
            raise Denied("max_bytes exceeds parent's")
        if child.get("timeout_s", DEF_TIMEOUT) > p.get("timeout_s", DEF_TIMEOUT):
            raise Denied("timeout_s exceeds parent's")
    elif type_ == "llm":
        extra = set(child["models"]) - set(p["models"])
        if extra: raise Denied(f"models {sorted(extra)} exceed parent models {p['models']}")
        if child.get("max_tokens", 1 << 30) > p.get("max_tokens", 1 << 30):
            raise Denied("max_tokens exceeds parent's")
        if child.get("base_url", p.get("base_url")) != p.get("base_url"):
            raise Denied("base_url may not differ from parent's")
    else:  # secret (validate_constraints already rejected anything unknown before we get here)
        _check_secret_subset(child, p)


def _check_secret_subset(child, p):
    # secret: narrow WHERE (destinations subset), never HOW (inject byte-equal) or whether TLS.
    for ch, cp in child["destinations"]:
        if not any(ph == ch and (pp == 0 or pp == cp) for ph, pp in p["destinations"]):
            raise Denied(f"destination [{ch}, {cp}] not covered by parent destinations {p['destinations']}")
    if child.get("inject") != p.get("inject"):
        raise Denied("inject template may not differ from parent's (you may narrow WHERE the key is used, not HOW)")
    if child.get("tls", True) != p.get("tls", True):
        raise Denied("tls setting may not differ from parent's")
    if child.get("max_bytes", DEF_MAX_BYTES) > p.get("max_bytes", DEF_MAX_BYTES):
        raise Denied("max_bytes exceeds parent's")
    if child.get("timeout_s", DEF_TIMEOUT) > p.get("timeout_s", DEF_TIMEOUT):
        raise Denied("timeout_s exceeds parent's")


def validate_closes_on(events):
    """Closure predicate: trusted-event names that auto-revoke this cap when filed by the
    owner. Closure only NARROWS authority (ends a grant earlier), so a child may freely add
    events; a parent's closure still cascades to its subtree via check_live's ancestor walk."""
    if events is None:
        return []
    if not isinstance(events, list) or not all(isinstance(e, str) and re.fullmatch(r"[\w.:-]+", e) for e in events):
        raise Denied("closes_on must be a list of event-name strings (letters/digits/_/./:/-)")
    return sorted(set(events))


def mint(type_, constraints, name, ttl_s, parent=None, pop=False, closes_on=None):
    validate_constraints(type_, constraints)
    closes_on = validate_closes_on(closes_on)
    expires = now() + ttl_s
    if parent:
        check_live(parent)
        check_subset(type_, constraints, parent)
        expires = min(expires, parent["expires_at"])
    cid = "cap-" + secrets.token_hex(6)
    if pop:
        # PoP cap: the token IS an HMAC key that never crosses the wire again. A child's
        # key is DERIVED from the parent's secret (so attenuation over an untrusted relay
        # need never transmit the child secret — mode b in the design); a root's is random.
        if parent and parent.get("secret"):
            secret = "ct-" + hmac.new(parent["secret"].encode(), cid.encode(),
                                      hashlib.sha256).hexdigest()[:32]
        else:
            secret = "ct-" + secrets.token_hex(16)
        token, tok_sha = secret, sha(secret)
    else:
        token = "ct-" + secrets.token_hex(16)            # bearer (default): unchanged from v0
        tok_sha, secret = sha(token), None
    cap = {"id": cid, "parent": parent["id"] if parent else None,
           "name": name, "type": type_, "constraints": constraints, "expires_at": expires,
           "revoked": False, "token_sha256": tok_sha, "created": now(), "last_used": None,
           "pop": bool(pop), "closes_on": closes_on}
    if secret is not None:
        cap["secret"] = secret                            # bearer caps store only the hash
    if type_ == "secret":
        # The vaulted credential lives OUT of the cap JSON (in SECRETS/<id>.bin); `secret_ref`
        # names the root cap whose vault holds it. A child inherits its parent's secret_ref
        # (same key, narrower use). Note: cap["secret"] above is the unrelated PoP HMAC key.
        cap["secret_ref"] = (parent["secret_ref"] if (parent and parent.get("secret_ref")) else cid)
    save(CAPS, cap)
    audit(event="mint", cap=cap["id"], parent=cap["parent"], name=name, constraints=constraints,
          pop=bool(pop), closes_on=closes_on)
    return cap, token


def fs_invoke(cap, body):
    c, op = cap["constraints"], body["op"]
    if op not in c["ops"]:
        raise Denied(f"op {op!r} not in granted ops {c['ops']}")
    rp = resolve_inside(c["root"], body["path"])
    max_bytes = c.get("max_bytes", DEF_MAX_BYTES)
    if op == "list":
        with os.scandir(rp) as it:
            entries = [{"name": e.name, "type": "dir" if e.is_dir() else ("file" if e.is_file() else "other"),
                        "size": e.stat().st_size if e.is_file() else None} for e in it]
        return {"entries": sorted(entries, key=lambda x: x["name"])}
    if op == "stat":
        st = os.stat(rp)
        return {"size": st.st_size, "mtime": int(st.st_mtime), "is_dir": os.path.isdir(rp)}
    if op == "read":
        off, length = int(body.get("offset", 0)), body.get("length")
        with open(rp, "rb") as f:
            f.seek(off)
            data = f.read(max_bytes + 1 if length is None else min(int(length), max_bytes + 1))
        if len(data) > max_bytes:
            raise Denied(f"read of {len(data)}B over max_bytes {max_bytes}; pass a smaller length or read in offset windows")
        return {"content": data.decode("utf-8", "replace"), "offset": off, "bytes": len(data)}
    data = body["content"].encode()
    if len(data) > max_bytes:
        raise Denied(f"write of {len(data)}B is over max_bytes {max_bytes}")
    created = not os.path.exists(rp)
    Path(rp).write_bytes(data)
    return {"path": rp, "written": len(data), "created": created}


_LANDLOCK_CREATE_RULESET = 444
_LANDLOCK_ADD_RULE = 445
_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_RULE_PATH_BENEATH = 1
_LANDLOCK_ACCESS = 0x1FFF  # Landlock ABI 1, available on kernels >= 5.13.
_O_PATH = 0o10000000
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_libc = ctypes.CDLL(None, use_errno=True)


class _LandlockAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]


class _LandlockPath(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int)]


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_SockFilter))]


def _syscall(number, *args):
    result = _libc.syscall(number, *args)
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


_SYSTEM_RO = ("/usr", "/bin", "/lib", "/lib64")  # read+execute: interpreter & loader dirs

# macOS (Seatbelt) counterpart of _SYSTEM_RO — what an ordinary command needs to start, read+execute
# only. /usr, /bin, /sbin, /System/Library: dyld, libSystem and every system framework (a CLT,
# python.org or Homebrew python3 links CoreFoundation et al.); the Cryptexes: the dyld shared cache;
# /Library/{Developer,Frameworks,Java,Python,Apple}: the Xcode CLT that /usr/bin/python3|git|clang
# shim into, python.org/JDK installs, Rosetta; /opt/homebrew/*: the Apple-Silicon package manager (its
# service data under opt/homebrew/var is deliberately NOT listed); /private/etc and
# /private/var/db/timezone: tz, path_helper, CA bundle, passwd (getpwuid falls back to it when
# opendirectoryd is unreachable). /System is NOT granted wholesale: /System/Volumes/Data is the
# Data-volume mount point.
_DARWIN_RO = ("/usr", "/bin", "/sbin", "/System/Library",
              "/System/Cryptexes/App", "/System/Cryptexes/OS",
              "/System/Volumes/Preboot/Cryptexes/App/System", "/System/Volumes/Preboot/Cryptexes/OS",
              "/Library/Apple", "/Library/Developer", "/Library/Frameworks", "/Library/Java", "/Library/Python",
              "/Library/Preferences",
              "/opt/homebrew/bin", "/opt/homebrew/sbin", "/opt/homebrew/lib", "/opt/homebrew/opt",
              "/opt/homebrew/Cellar", "/opt/homebrew/Frameworks", "/opt/homebrew/share", "/opt/homebrew/include",
              "/opt/homebrew/etc", "/private/etc", "/private/var/db/timezone")
_DARWIN_ALIASES = ("/etc", "/tmp", "/var")  # stat/readlink of the -> /private/* symlinks themselves
_DARWIN_DEV_RW, _DARWIN_DEV_RO, _DARWIN_DEV_FD = ("/dev/null", "/dev/zero"), ("/dev/random", "/dev/urandom"), "/dev/fd"
_DARWIN_MACH = ("com.apple.system.opendirectoryd.libinfo", "com.apple.system.opendirectoryd.membership",  # getpwuid/getgrgid
                "com.apple.bsd.dirhelper", "com.apple.SecurityServer", "com.apple.trustd.agent", "com.apple.ocspd",
                "com.apple.networkd", "com.apple.SystemConfiguration.DNSConfiguration", "com.apple.SystemConfiguration.configd")
# sysctl: enumerated so kern.procargs2 (every same-uid process's argv+env, incl. this broker's) stays
# unreadable, as it is under Landlock (/proc is outside the Linux ruleset).
_DARWIN_SYSCTL_RO = (("hw.", "machdep.", "vm.", "kern.proc.pgrp.", "kern.proc.pid.", "net.routetable."),
                     ("kern.argmax", "kern.bootargs", "kern.hostname", "kern.maxfiles", "kern.maxfilesperproc",
                      "kern.maxproc", "kern.ngroups", "kern.osproductversion", "kern.osrelease", "kern.ostype",
                      "kern.osvariant_status", "kern.osversion", "kern.secure_kernel", "kern.sysv.semmns",
                      "kern.tcsm_available", "kern.tcsm_enable", "kern.usrstack64", "kern.version", "kern.willshutdown",
                      "security.mac.lockdown_mode_state", "sysctl.proc_cputype"))
_DARWIN_SYSCTL_WO = ("kern.tcsm_enable", "kern.grade_cputype")  # reads that pass an output buffer (Node, Java)
# Process/IPC floor, same one codex and the sandbox-runtime ship for running arbitrary tools: fork,
# exec, signals and pidinfo only within this sandbox; no ptys, no /dev/tty, no debugger helpers.
_DARWIN_BASE = ("(allow process-exec)", "(allow process-fork)",
                "(allow process-info* (target same-sandbox))", "(allow signal (target same-sandbox))",
                "(allow system-mac-syscall (mac-policy-name \"vnguard\"))",
                "(allow system-mac-syscall (require-all (mac-policy-name \"Sandbox\") (mac-syscall-number 67)))",
                "(allow system-fsctl (fsctl-command FSIOC_CAS_BSDFLAGS))",
                "(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))",
                "(allow ipc-posix-shm)", "(allow ipc-posix-sem)",
                "(allow iokit-open (iokit-registry-entry-class \"RootDomainUserClient\"))")


def _sbpl(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ancestors(path):
    out, p = [], os.path.dirname(path)
    while p != "/":
        out.append(p); p = os.path.dirname(p)
    return out


def seatbelt_profile(cwd_root):
    """SBPL for sandbox-exec(1): read+write only under cwd_root, read+execute on the system paths an
    ordinary macOS command needs to start, everything else denied. Network stays open because the
    Linux ruleset does not handle it either (handled_access_net=0; no socket names in the deny
    table). Rule set is non-overlapping (no deny but the default) because in Seatbelt a specific deny
    beats a later general allow. Ancestor directories get metadata only, so realpath()/getcwd() work
    without listing them; the /System/Volumes/Data form is how Seatbelt sees firmlinked paths."""
    root = os.path.realpath(cwd_root)
    meta = sorted(set(_ancestors(root) + _ancestors("/System/Volumes/Data" + root)))
    prefixes, names = _DARWIN_SYSCTL_RO
    lines = ["(version 1)", "(deny default)", *_DARWIN_BASE,
             "(allow mach-lookup " + " ".join(f"(global-name {_sbpl(m)})" for m in _DARWIN_MACH) + ")",
             "(allow sysctl-read " + " ".join([*(f"(sysctl-name-prefix {_sbpl(p)})" for p in prefixes),
                                               *(f"(sysctl-name {_sbpl(n)})" for n in names)]) + ")",
             "(allow sysctl-write " + " ".join(f"(sysctl-name {_sbpl(n)})" for n in _DARWIN_SYSCTL_WO) + ")",
             "(allow network*)",
             f"(allow file-read* file-write* file-map-executable file-test-existence (subpath {_sbpl(root)}))"]
    lines += [f"(allow file-read* file-map-executable file-test-existence (subpath {_sbpl(p)}))" for p in _DARWIN_RO]
    lines += ["(allow file-map-executable (subpath \"/private/var/db/oah\"))",  # Rosetta AOT cache
              "(allow file-read* file-test-existence (literal \"/\"))",  # getcwd()
              "(allow file-read-metadata file-test-existence " + " ".join(
                  f"(literal {_sbpl(p)})" for p in (*_DARWIN_ALIASES, *meta)) + ")",
              "(allow file-read* file-test-existence file-write-data file-ioctl " + " ".join(
                  f"(literal {_sbpl(d)})" for d in _DARWIN_DEV_RW) + ")",
              "(allow file-read* file-test-existence file-ioctl " + " ".join(
                  f"(literal {_sbpl(d)})" for d in _DARWIN_DEV_RO) + ")",
              f"(allow file-read* file-test-existence file-write-data (subpath {_sbpl(_DARWIN_DEV_FD)}))"]
    return "\n".join(lines) + "\n"


def _check_enforceable(c):
    # cgroup limits and the seccomp deny list have no sandbox-exec equivalent: on darwin such caps
    # are refused at mint AND invoke rather than run with less confinement than was granted.
    if sys.platform == "darwin":
            unsupported = [k for k in ("cpu_quota_us", "memory_max_bytes", "disk_max_bps", "deny_syscalls") if c.get(k)]
            if unsupported:
                raise Denied(f"exec {', '.join(unsupported)} are enforced with cgroups/seccomp, which macOS "
                             "lacks; mint the cap without them")


def _apply_landlock(rules):
    """rules: [(path, allowed_access)] — restrict the calling thread (and everything it
    spawns) to the union of the rules. Paths that do not exist on this host are skipped."""
    if sys.platform != "linux":
        raise OSError("kernel-backed exec confinement requires Linux")
    attr = _LandlockAttr(_LANDLOCK_ACCESS, 0)
    ruleset = _syscall(_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    try:
        for path, access in rules:
            if not os.path.exists(path):
                continue
            fd = os.open(path, _O_PATH | _O_CLOEXEC)
            try:
                rule = _LandlockPath(access, fd)
                _syscall(_LANDLOCK_ADD_RULE, ctypes.c_int(ruleset), _LANDLOCK_RULE_PATH_BENEATH,
                         ctypes.byref(rule), 0)
            finally:
                os.close(fd)
        _libc.prctl(38, 1, 0, 0, 0)
        _syscall(_LANDLOCK_RESTRICT_SELF, ruleset, 0)
    finally:
        os.close(ruleset)


_SYSCALLS_X86_64 = {"getpid": 39, "mount": 165, "umount2": 166, "ptrace": 101,
                    "unshare": 272, "setns": 308, "bpf": 321, "open_by_handle_at": 304}


def _load_seccomp_filter(instructions):
    array = (_SockFilter * len(instructions))(*instructions)
    program = _SockFprog(len(instructions), array)
    if _libc.prctl(38, 1, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    # seccomp(SECCOMP_SET_MODE_FILTER) is x86_64 syscall 317. prctl's mode constants differ:
    # prctl(PR_SET_SECCOMP, 1, …) selects STRICT mode, which ignores the program and
    # SIGKILLs the child on any syscall outside read/write/exit.
    _syscall(317, 1, 0, ctypes.byref(program))


def _apply_seccomp(names):
    unknown = sorted(set(names) - _SYSCALLS_X86_64.keys())
    if unknown:
        raise OSError(f"unsupported syscall names on this architecture: {unknown}")
    if not names:
        return
    # Load syscall number; kill with SIGSYS on a named syscall; allow all other calls.
    instructions = [_SockFilter(0x20, 0, 0, 0)]
    for name in names:
        instructions.extend((_SockFilter(0x15, 0, 1, _SYSCALLS_X86_64[name]),
                             _SockFilter(0x06, 0, 0, 0x00030000 | signal.SIGSYS)))
    instructions.append(_SockFilter(0x06, 0, 0, 0x7fff0000))
    _load_seccomp_filter(instructions)


def apply_kernel_limits(constraints):
    _apply_landlock([(constraints["cwd_root"], _LANDLOCK_ACCESS)] +
                    [(p, 1 | 4 | 8) for p in _SYSTEM_RO])
    _apply_seccomp(constraints.get("deny_syscalls", []))


# Broker self-confinement syscall floor (#24): anything a Python stdlib server, its request
# threads, and the ordinary commands an exec cap may spawn actually call — plus the
# confinement syscalls themselves (landlock/seccomp/prctl, so exec children can stack their
# own rules). Notably absent: ptrace, mount, bpf, keyctl, setuid-family, io_uring, perf.
# x86_64 numbers only, like _SYSCALLS_X86_64 above.
_BROKER_SYSCALLS = {
    "read": 0, "write": 1, "open": 2, "close": 3,
    "stat": 4, "fstat": 5, "lstat": 6, "poll": 7,
    "lseek": 8, "mmap": 9, "mprotect": 10, "munmap": 11,
    "brk": 12, "rt_sigaction": 13, "rt_sigprocmask": 14, "rt_sigreturn": 15,
    "ioctl": 16, "pread64": 17, "pwrite64": 18, "readv": 19,
    "writev": 20, "access": 21, "pipe": 22, "select": 23,
    "sched_yield": 24, "mremap": 25, "msync": 26, "mincore": 27,
    "madvise": 28, "dup": 32, "dup2": 33, "nanosleep": 35,
    "getpid": 39, "sendfile": 40, "socket": 41, "connect": 42,
    "accept": 43, "sendto": 44, "recvfrom": 45, "sendmsg": 46,
    "recvmsg": 47, "shutdown": 48, "bind": 49, "listen": 50,
    "sendmmsg": 307, "recvmmsg": 299,  # glibc ≥2.39 resolver batches A+AAAA via sendmmsg
    "getsockname": 51, "getpeername": 52, "socketpair": 53, "setsockopt": 54,
    "getsockopt": 55, "clone": 56, "fork": 57, "vfork": 58,
    "execve": 59, "exit": 60, "wait4": 61, "kill": 62,
    "uname": 63, "fcntl": 72, "flock": 73, "fsync": 74,
    "fdatasync": 75, "truncate": 76, "ftruncate": 77, "getdents": 78,
    "getcwd": 79, "chdir": 80, "fchdir": 81, "rename": 82,
    "mkdir": 83, "rmdir": 84, "creat": 85, "link": 86,
    "unlink": 87, "symlink": 88, "readlink": 89, "chmod": 90,
    "fchmod": 91, "chown": 92, "fchown": 93, "lchown": 94,
    "umask": 95, "gettimeofday": 96, "getrlimit": 97, "getrusage": 98,
    "sysinfo": 99, "times": 100, "getuid": 102, "getgid": 104,
    "geteuid": 107, "getegid": 108, "getppid": 110, "getpgrp": 111,
    "setsid": 112, "getgroups": 115, "rt_sigpending": 127, "rt_sigtimedwait": 128,
    "rt_sigsuspend": 130, "sigaltstack": 131, "statfs": 137, "fstatfs": 138,
    "prctl": 157, "arch_prctl": 158, "gettid": 186, "futex": 202,
    "sched_getaffinity": 204, "epoll_create": 213, "getdents64": 217, "set_tid_address": 218,
    "restart_syscall": 219, "fadvise64": 221, "clock_gettime": 228, "clock_getres": 229,
    "clock_nanosleep": 230, "exit_group": 231, "epoll_wait": 232, "epoll_ctl": 233,
    "tgkill": 234, "waitid": 247, "openat": 257, "mkdirat": 258,
    "fchownat": 260, "newfstatat": 262, "unlinkat": 263, "renameat": 264,
    "linkat": 265, "symlinkat": 266, "readlinkat": 267, "fchmodat": 268,
    "faccessat": 269, "pselect6": 270, "ppoll": 271, "set_robust_list": 273,
    "utimensat": 280, "epoll_pwait": 281, "fallocate": 285, "accept4": 288,
    "epoll_create1": 291, "dup3": 292, "pipe2": 293, "prlimit64": 302,
    "renameat2": 316, "seccomp": 317, "getrandom": 318, "execveat": 322,
    "copy_file_range": 326, "statx": 332, "rseq": 334, "clone3": 435,
    "close_range": 436, "faccessat2": 439, "epoll_pwait2": 441,
}


def _apply_seccomp_allowlist():
    if platform.machine() not in ("x86_64", "amd64"):
        raise OSError("self-confinement syscall allowlist is x86_64-only")
    # Allow exactly the floor above (plus the Landlock syscalls exec children need); any other
    # syscall terminates the calling thread with SIGSYS. Stacks with per-cap deny lists:
    # a child must clear BOTH filters.
    allowed = set(_BROKER_SYSCALLS.values()) | {_LANDLOCK_CREATE_RULESET,
                                                _LANDLOCK_ADD_RULE, _LANDLOCK_RESTRICT_SELF}
    instructions = [_SockFilter(0x20, 0, 0, 0)]
    for nr in sorted(allowed):
        instructions.extend((_SockFilter(0x15, 0, 1, nr), _SockFilter(0x06, 0, 0, 0x7fff0000)))
    instructions.append(_SockFilter(0x06, 0, 0, 0x00030000 | signal.SIGSYS))
    _load_seccomp_filter(instructions)


def apply_self_confinement(extra_roots=()):
    """#24: confine the broker process itself, before any request thread exists (every thread
    and exec child inherits both filters). Landlock bounds the broker's filesystem reach to
    its working set; seccomp bounds its syscalls to an allowlist. There is deliberately NO
    userspace pre-check of capability roots against the working set — the kernel is the
    backstop, so a broker bug or an over-broad grant gets EACCES at open time, loudly."""
    rules = [(str(HOME), _LANDLOCK_ACCESS)]
    for r in extra_roots:
        p = os.path.realpath(r)
        if not os.path.exists(p):
            raise OSError(f"--confinement-root {r!r} does not exist — refusing to start "
                          "(caps rooted there would be kernel-denied at invoke)")
        rules.append((p, _LANDLOCK_ACCESS))
    rules += [(str(Path(__file__).resolve().parent), 4 | 8)]  # own source (git commit pin)
    rules += [(p, 1 | 4 | 8) for p in _SYSTEM_RO]
    # /etc: CA store + DNS config; /proc, /sys: self-exe, cpu count (DAC still applies)
    rules += [(p, 4 | 8) for p in ("/etc", "/proc", "/sys")]
    # /sys/fs/cgroup, write-side only (#23/#25): exec resource limits create, program and
    # join per-invocation cgroups from the broker process and from the child's preexec_fn
    # (before its own ruleset stacks and denies cgroupfs); reads are covered by the /sys
    # rule above, and the writes are still bounded by kernel cgroup delegation.
    rules += [("/sys/fs/cgroup", 2 | 16 | 128)]
    rules += [("/dev", 2 | 4 | 8)]  # /dev/null, /dev/urandom
    _apply_landlock(rules)
    _apply_seccomp_allowlist()


class _Cgroup:
    def __init__(self, path): self.path = path
    def attach_self(self):
        # Called as the child's preexec_fn, BEFORE exec and BEFORE apply_kernel_limits'
        # Landlock restriction (which revokes write access outside cwd_root, cgroupfs
        # included): joining here means the process is inside the throttled cgroup for its
        # very first instruction — attaching from the parent after Popen returns leaves a
        # window where a fast child finishes before cpu.max/memory.max/io.max apply to it.
        (self.path / "cgroup.procs").write_text(str(os.getpid()))
    def cleanup(self):
        self.path.rmdir()


def _disk_dev(dev):
    # io.max throttles at the whole-disk request queue — naming a partition (e.g. vda1,
    # what os.stat().st_dev reports for files on it) fails with ENODEV, so walk up the
    # sysfs device chain to the ancestor /sys/block lists (nvme nests a namespace under
    # its controller, .../nvme0/nvme0n1/nvme0n1p2; sata/virtio are flat, .../vda/vda1).
    node = Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}")
    if not node.exists():
        raise OSError(f"cwd_root is not on a block device ({os.major(dev)}:{os.minor(dev)}); "
                      "disk_max_bps applies only to block-backed filesystems")
    node = node.resolve()
    for anc in (node, *node.parents):
        if (Path("/sys/block") / anc.name).is_dir():
            return (Path("/sys/block") / anc.name / "dev").read_text().strip()
    raise OSError(f"no whole-disk ancestor of {os.major(dev)}:{os.minor(dev)} in /sys/block")


def prepare_cgroup(constraints):
    if not any(key in constraints for key in ("cpu_quota_us", "memory_max_bytes", "disk_max_bps")):
        return None
    root = Path("/sys/fs/cgroup")
    if not (root / "cgroup.controllers").exists():
        raise OSError("cgroup v2 is required for exec resource limits")
    if "disk_max_bps" in constraints:
        # io.max throttles one device per line; the per-invocation cgroup below gets an
        # io.max file only if "io" is enabled in the root's subtree_control. systemd
        # enables cpu/memory at root by default but not io, so turn it on when missing.
        if "io" not in (root / "cgroup.controllers").read_text().split():
            raise OSError("cgroup v2 io controller is required for disk_max_bps")
        if "io" not in (root / "cgroup.subtree_control").read_text().split():
            (root / "cgroup.subtree_control").write_text("+io")
    path = root / f"capdel-{os.getpid()}-{secrets.token_hex(4)}"
    path.mkdir()
    try:
        if "cpu_quota_us" in constraints:
            (path / "cpu.max").write_text(f"{constraints['cpu_quota_us']} 100000")
        if "memory_max_bytes" in constraints:
            (path / "memory.max").write_text(str(constraints["memory_max_bytes"]))
        if "disk_max_bps" in constraints:
            disk = _disk_dev(os.stat(constraints["cwd_root"]).st_dev)
            (path / "io.max").write_text(
                f"{disk} rbps={constraints['disk_max_bps']} "
                f"wbps={constraints['disk_max_bps']} riops=max wiops=max")
    except BaseException:
        path.rmdir()
        raise
    return _Cgroup(path)


def confined_command(c, argv, cgroup):
    """How THIS platform confines an exec child — never unconfined. Linux applies Landlock + seccomp
    in preexec_fn (after the cgroup join); macOS has no preexec hook into Seatbelt, so argv is wrapped
    in sandbox-exec with a generated profile; anything else is refused with a clear error."""
    if sys.platform == "linux":
        return argv, lambda: (cgroup and cgroup.attach_self(), apply_kernel_limits(c))
    if sys.platform == "darwin":
        return ["/usr/bin/sandbox-exec", "-p", seatbelt_profile(c["cwd_root"]), *argv], None
    raise subprocess.SubprocessError(f"kernel-backed exec confinement requires Linux (Landlock) or macOS "
                                     f"(sandbox-exec), not {sys.platform!r}")


def exec_invoke(cap, body):
    c, argv = cap["constraints"], body["argv"]
    if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)):
        raise Denied("argv must be a non-empty list of strings")
    if not any(argv[:len(pref)] == pref for pref in c["allow"]):
        raise Denied(f"argv {argv[:3]}… does not extend any allowed prefix {c['allow']}")
    cwd = resolve_inside(c["cwd_root"], body.get("cwd", c["cwd_root"]))
    _check_enforceable(c)
    cgroup = prepare_cgroup(c)
    command, preexec = confined_command(c, argv, cgroup)
    try:
        proc = subprocess.Popen(command, cwd=cwd, stdin=subprocess.PIPE if body.get("stdin") is not None else None,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, preexec_fn=preexec)
        stdout, stderr = proc.communicate(body.get("stdin"), timeout=c.get("timeout_s", DEF_TIMEOUT))
    except subprocess.TimeoutExpired:
        proc.kill(); proc.communicate()
        raise
    finally:
        if cgroup: cgroup.cleanup()
    mo = c.get("max_output", DEF_MAX_OUTPUT)
    return {"code": proc.returncode, "stdout": stdout[:mo], "stderr": stderr[:mo],
            "truncated": len(stdout) > mo or len(stderr) > mo}


def net_invoke(cap, body):
    c = cap["constraints"]
    if body.get("op") != "connect":
        raise Denied(f"op {body.get('op')!r} not supported; net op is 'connect'")
    host, port = body["host"], int(body["port"])
    if not any(ph == host and (pp == 0 or pp == port) for ph, pp in c["allow"]):
        raise Denied(f"[{host}, {port}] not in allowed destinations {c['allow']}")
    max_bytes = c.get("max_bytes", DEF_MAX_BYTES)
    timeout_s = c.get("timeout_s", DEF_TIMEOUT)
    send = base64.b64decode(body["send"]) if body.get("send") else b""
    chunks, total = [], 0
    with socket.create_connection((host, port), timeout=timeout_s) as s:
        s.settimeout(timeout_s)
        if send: s.sendall(send)
        while total < max_bytes:
            b = s.recv(min(65536, max_bytes - total))
            if not b: break
            chunks.append(b); total += len(b)
    return {"recv": base64.b64encode(b"".join(chunks)).decode(), "bytes": total,
            "truncated": total >= max_bytes}


def llm_invoke(cap, body):
    # Wrap a shared LLM key: the broker holds it (env CAPDEL_LLM_KEY) and INJECTS it into the
    # outbound request. The holder sends only {op:"chat", model, messages} and never sees the key.
    import urllib.request, urllib.error
    c = cap["constraints"]
    if body.get("op") != "chat":
        raise Denied(f"op {body.get('op')!r} not supported; llm op is 'chat'")
    key = os.environ.get("CAPDEL_LLM_KEY")
    if not key:
        raise Denied("broker has no CAPDEL_LLM_KEY configured — cannot exercise an llm cap")
    model = body.get("model") or c["models"][0]
    if model not in c["models"]:
        raise Denied(f"model {model!r} not in allowed models {c['models']}")
    if not isinstance(body.get("messages"), list) or not body["messages"]:
        raise Denied("'messages' must be a non-empty list")
    base = c.get("base_url") or os.environ.get("CAPDEL_LLM_BASE_URL") or "https://api.z.ai/api/coding/paas/v4"
    payload = {"model": model, "messages": body["messages"], "temperature": body.get("temperature", 0)}
    cap_max, req_max = c.get("max_tokens"), body.get("max_tokens")
    if cap_max or req_max:
        payload["max_tokens"] = min(req_max or cap_max, cap_max or req_max)
    req = urllib.request.Request(base.rstrip("/") + "/chat/completions",
                                 data=json.dumps(payload).encode(),
                                 headers={"content-type": "application/json", "authorization": f"Bearer {key}"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=c.get("timeout_s", 60)) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise Denied(f"llm upstream {e.code}: {e.read()[:200].decode(errors='replace')}")


def secret_invoke(cap, body):
    # The credential cap (issue #19). The broker holds the key in an encrypted vault and INJECTS
    # it into the outbound bytes AFTER the relay boundary; the holder sends only {op:"connect",
    # host, port, send?} and never sees the key. Same one-shot dial+relay+close shape as net.
    c = cap["constraints"]
    if body.get("op") != "connect":
        raise Denied(f"op {body.get('op')!r} not supported; the only secret op is 'connect' "
                     f"(the broker injects the vaulted key — there is deliberately no op that returns it)")
    host, port = body["host"], int(body["port"])
    if not any(ph == host and (pp == 0 or pp == port) for ph, pp in c["destinations"]):
        raise Denied(f"[{host}, {port}] not in allowed destinations {c['destinations']}")
    value = vault_load(cap["secret_ref"])                 # the ONE place the value is decrypted
    prefix = c["inject"].replace("{{secret}}", value).encode()   # …never returned, logged, or stored
    max_bytes = c.get("max_bytes", DEF_MAX_BYTES)
    timeout_s = c.get("timeout_s", DEF_TIMEOUT)
    send = base64.b64decode(body["send"]) if body.get("send") else b""   # optional request body (NOT the key)
    chunks, total = [], 0
    raw = socket.create_connection((host, port), timeout=timeout_s)
    sock = raw
    try:
        raw.settimeout(timeout_s)
        if c.get("tls", True):
            ctx = ssl.create_default_context()            # system CA store; hostname verified
            sock = ctx.wrap_socket(raw, server_hostname=host)
        sock.sendall(prefix)
        if send:
            sock.sendall(send)
        while total < max_bytes:
            b = sock.recv(min(65536, max_bytes - total))
            if not b:
                break
            chunks.append(b); total += len(b)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return {"recv": base64.b64encode(b"".join(chunks)).decode(), "bytes": total,
            "truncated": total >= max_bytes}


def describe(cap, base):
    c, cpath = cap["constraints"], f"/caps/{cap['id']}"
    if cap.get("pop"):  # PoP cap: `how` bootstraps the capdel-sign helper (no Bearer on the wire)
        root = c.get("root", "")
        if cap["type"] == "fs":
            ex = [f"./capdel-sign POST {cpath}/invoke '{{\"op\":\"list\",\"path\":\"{root}\"}}'",
                  "shapes: {\"op\":\"list|stat\",\"path\":…} {\"op\":\"read\",\"path\":…,\"offset\"?:…,\"length\"?:…} {\"op\":\"write\",\"path\":…,\"content\":…}"]
        elif cap["type"] == "exec":
            ex = [f"./capdel-sign POST {cpath}/invoke '{{\"op\":\"run\",\"argv\":[\"ls\"]}}'",
                  'op: {"op":"run","argv":[…],"cwd"?:…,"stdin"?:…}']
        elif cap["type"] == "llm":
            ex = [f"./capdel-sign POST {cpath}/invoke '{{\"op\":\"chat\",\"model\":\"{(c.get('models') or ['MODEL'])[0]}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}]}}'",
                  'op: {"op":"chat","model":…,"messages":[…],"max_tokens"?:…} (broker injects the shared key)']
        elif cap["type"] == "secret":
            d = c["destinations"][0] if c.get("destinations") else ["HOST", 0]
            ex = [f"./capdel-sign POST {cpath}/invoke '{{\"op\":\"connect\",\"host\":\"{d[0]}\",\"port\":{d[1]}}}'",
                  'op: {"op":"connect","host":…,"port":…,"send"?:<base64>} (broker injects the vaulted key; you never see it)']
        else:
            dest = c["allow"][0] if c.get("allow") else ["HOST", 0]
            ex = [f"./capdel-sign POST {cpath}/invoke '{{\"op\":\"connect\",\"host\":\"{dest[0]}\",\"port\":{dest[1]}}}'",
                  'op: {"op":"connect","host":…,"port":…,"send"?:<base64>}']
        how = ["# 1) save the signer once (stdlib python, no deps):",
               f"curl -s {base}/capdel-sign > capdel-sign && chmod +x capdel-sign",
               "# 2) set broker + key (CAPDEL_URL may include a relay /b/<id> prefix):",
               "export CAPDEL_URL=… CAPDEL_TOKEN=ct-…",
               "# 3) invoke — same shape as before, minus the Bearer header:"]
        how += ex + [f"./capdel-sign GET {cpath} ''   # re-read this description",
                     f"./capdel-sign POST {cpath}/escalate '{{\"want\":…,\"reason\":…}}'  (same as Bearer, just signed)"]
        out = {"id": cap["id"], "name": cap["name"], "type": cap["type"],
               "constraints": cap["constraints"], "expires_at": cap["expires_at"],
               "auth": "pop-hmac-sha256", "how": how, "sign_helper": SIGN_HELPER}
    else:  # bearer cap: the original curl one-liner
        if cap["type"] == "net":
            dest = c["allow"][0] if c.get("allow") else ["HOST", 0]
        elif cap["type"] == "secret":
            dest = c["destinations"][0] if c.get("destinations") else ["HOST", 0]
        else:
            dest = ["HOST", 0]
        how = {
            "fs": [f"curl -s -H 'Authorization: Bearer $CAPDEL_TOKEN' -d '{{\"op\":\"list\",\"path\":\"{c.get('root','')}\"}}' {base}/caps/{cap['id']}/invoke",
                   f"you may: {', '.join(c.get('ops', []))}. shapes: "
                   '{"op":"list|stat","path":…} {"op":"read","path":…,"offset"?:…,"length"?:…} {"op":"write","path":…,"content":…}'],
            "exec": [f"curl -s -H 'Authorization: Bearer $CAPDEL_TOKEN' -d '{{\"op\":\"run\",\"argv\":[\"ls\"]}}' {base}/caps/{cap['id']}/invoke",
                     'op: {"op":"run","argv":[…],"cwd"?:…,"stdin"?:…}'],
            "net": [f"curl -s -H 'Authorization: Bearer $CAPDEL_TOKEN' -d '{{\"op\":\"connect\",\"host\":\"{dest[0]}\",\"port\":{dest[1]}}}' {base}/caps/{cap['id']}/invoke",
                    'op: {"op":"connect","host":…,"port":…,"send"?:<base64>} → {recv:<base64>,bytes,truncated}; send a request with Connection: close so the peer closes'],
            "llm": [f"curl -s -H 'Authorization: Bearer $CAPDEL_TOKEN' -d '{{\"op\":\"chat\",\"model\":\"{(c.get('models') or ['MODEL'])[0]}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}]}}' {base}/caps/{cap['id']}/invoke",
                    f"you may call models {c.get('models', [])} (the broker injects the shared key; you never see it). op: {{\"op\":\"chat\",\"model\":…,\"messages\":[…],\"max_tokens\"?:…}} → OpenAI-shaped completion"],
            "secret": [
                f"curl -s -H 'Authorization: Bearer $CAPDEL_TOKEN' -d '{{\"op\":\"connect\",\"host\":\"{dest[0]}\",\"port\":{dest[1]}}}' {base}/caps/{cap['id']}/invoke",
                "the broker injects the vaulted credential per the template below; you NEVER see the value. "
                'op: {"op":"connect","host":…,"port":…,"send"?:<base64 body>} → {"recv":<base64>,"bytes":N,"truncated":bool}. '
                "inject template (value redacted as {{secret}}): " + c.get("inject", ""),
            ],
        }[cap["type"]]
        out = {"id": cap["id"], "name": cap["name"], "type": cap["type"],
               "constraints": cap["constraints"], "expires_at": cap["expires_at"],
               "auth": "bearer", "how": how}
    # Effective closure = this cap's events ∪ ancestors' (a parent closing kills the subtree).
    out["closes_on"] = effective_closes_on(cap)
    out["escalate"] = f'POST {base}/caps/{cap["id"]}/escalate {{"want":{{just the fields to change, e.g. add an op}},"reason":…}} → poll GET {base}/requests/<request_id>; on approval the poll returns a NEW token+cap to switch to'
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "capdel/0.1"

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _text(self, s, code=200):
        data = s.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n)) if n else {}

    def _token(self):
        s = self.headers.get("Authorization") or ""
        return (s[len("Bearer "):].strip() if s.startswith("Bearer ") else s.strip())

    def _authn(self, cid, method, body_bytes):
        """Resolve the cap at `cid` and authenticate by PoP mode + per-cap `pop` flag.
        Returns the cap on success, None for an unknown cap or a wrong bearer token, and
        raises Denied when PoP is required and the signature/replay/timestamp check fails."""
        cap = load(CAPS, cid)
        if not cap:
            return None
        per_cap = cap.get("pop")
        has_sig = "Capdel-Signature" in self.headers
        want_pop = (POP_MODE == "require") or per_cap is True or (POP_MODE == "allow" and has_sig)
        if want_pop:
            verify_pop(cap, method, self.path, body_bytes, self.headers)  # raises Denied
            return cap
        if POP_MODE != "require" and cap.get("token_sha256") \
                and hmac.compare_digest(sha(self._token()), cap["token_sha256"]):
            return cap
        return None

    def _base(self):
        # When a request arrives through the pod relay, the tunnel injects the public
        # URL so self-description hints point somewhere a remote agent can actually reach.
        fwd = self.headers.get("X-Capdel-Public-Base")
        return fwd if fwd else f"http://{self.headers.get('Host', self.server.server_address[0])}"

    def _owner_ok(self):
        return bool(OWNER_SECRET) and hmac.compare_digest(self._token().encode(), OWNER_SECRET.encode())

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/capdel-sign":
            return self._text(SIGN_HELPER)                 # public: the agent-side signer source
        if path == "/_api/version":
            return self._json(200, {"server": self.server_version, "commit": COMMIT,
                                    "pop_mode": POP_MODE, "schemes": ["bearer", SCHEME]})
        if path == "/whoami":
            # Token-keyed self-description: a worker whose environment is ONLY
            # CAPDEL_URL + CAPDEL_TOKEN (no cap id — the SPEC 3.8 shape) can still
            # discover what it holds. Tries each cap; a PoP cap must verify.
            for cap in all_caps():
                try:
                    if cap.get("pop"):
                        verify_pop(cap, "GET", "/whoami", b"", self.headers)
                    elif not (cap.get("token_sha256")
                              and hmac.compare_digest(sha(self._token()), cap["token_sha256"])):
                        continue
                except Denied:
                    continue
                return self._json(200, describe(cap, self._base()))
            return self._json(401, {"error": "no capability holds this token"})
        if path == "/_requests":
            if not self._owner_ok(): return self._json(401, {"error": "owner secret required"})
            pending = [request_view(json.loads(p.read_text())) for p in sorted(REQS.glob("*.json"))]
            return self._json(200, {"requests": [r for r in pending if r["status"] == "pending"]})
        if path in ("/_tree", "/_audit"):
            if not self._owner_ok(): return self._json(401, {"error": "owner secret required"})
            return self._json(200, {"tree": tree_data()} if path == "/_tree" else {"audit": audit_tail()})
        m = re.fullmatch(r"/caps/([\w-]+)", self.path)
        if m:
            try:
                cap = self._authn(m.group(1), "GET", b"")
            except Denied as e:
                audit(event="authn", cap=m.group(1), op=self.path, decision="deny", violated=str(e))
                return self._json(403, {"error": "denied", "violated": str(e)})
            if not cap: return self._json(401, {"error": "unknown capability or bad token"})
            return self._json(200, describe(cap, self._base()))
        m = re.fullmatch(r"/requests/([\w-]+)", self.path)
        if m:
            req = load(REQS, m.group(1))
            if not req: return self._json(404, {"error": "unknown request"})
            try:
                cap = self._authn(req["cap"], "GET", b"")
            except Denied as e:
                audit(event="authn", cap=req["cap"], op=self.path, decision="deny", violated=str(e))
                return self._json(403, {"error": "denied", "violated": str(e)})
            if not cap:
                return self._json(401, {"error": "polling a request needs the SAME token you escalated with (Bearer, or its PoP signature)"})
            st = req_status(req)
            out = {"request_id": req["id"], "status": st}
            if st == "approved":
                out.update(token=req["token"], cap=req["minted_cap"])
            return self._json(200, out)
        self._json(404, {"error": "no such route"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        m = re.fullmatch(r"/_requests/([\w-]+)/(approve|deny)", path)
        if m:
            if not self._owner_ok(): return self._json(401, {"error": "owner secret required"})
            req = load(REQS, m.group(1))
            if not req or req_status(req) != "pending":
                return self._json(404, {"error": "no pending request"})
            if m.group(2) == "deny":
                deny_request(req)
                return self._json(200, {"ok": True})
            try:
                body = self._body()
                ttl = int(body.get("ttl_s", max(1, req["expires_at"] - now())))
                max_ttl = max(1, req["expires_at"] - now())
                if ttl > max_ttl:
                    return self._json(400, {"error": "ttl exceeds the requester's remaining request TTL"})
                cap = approve_request(req, ttl, body.get("closes_on"))
                return self._json(200, {"ok": True, "cap_id": cap["id"]})
            except (KeyError, ValueError, TypeError, Denied) as e:
                return self._json(400, {"error": str(e)})
        if path == "/_event":
            # Trusted closure (§3.6): owner-filed only. A delegated holder must not be able to
            # forge the event that ends its own authority (or DoS a peer's), so this needs the
            # owner secret just like /_tree and /_audit.
            if not self._owner_ok():
                return self._json(401, {"error": "owner secret required (closure events are owner-filed — a delegated holder cannot forge them)"})
            name = self._body().get("name")
            try:
                closed = fire_event(name)
            except Denied as e:
                return self._json(400, {"error": "denied", "violated": str(e)})
            except (ValueError, TypeError) as e:
                return self._json(400, {"error": f"bad request: {e!r}"})
            return self._json(200, {"event": name, "closed": closed, "count": len(closed)})
        if path == "/_gc":
            if not self._owner_ok(): return self._json(401, {"error": "owner secret required"})
            removed = gc_expired()
            return self._json(200, {"cleared": len(removed), "ids": removed})
        if path == "/_mint":
            # owner-gated HTTP mint (symmetric with the CLI; lets the whole protocol be
            # driven over HTTP, e.g. from a pod where there is no shell to run `capdel mint`).
            if not self._owner_ok(): return self._json(401, {"error": "owner secret required"})
            b = self._body()
            if b["type"] == "secret":
                return self._json(400, {"error": "secret caps are created via `capdel vault` "
                                     "(reads the value from stdin so it never hits argv/audit), not /_mint"})
            try:
                cap, token = mint(b["type"], b["constraints"], b.get("name", "root grant"),
                                  int(b.get("ttl_s", 14400)), pop=bool(b.get("pop")), closes_on=b.get("closes_on"))
                return self._json(200, {"id": cap["id"], "token": token, "expires_at": cap["expires_at"], "pop": cap["pop"]})
            except Denied as e:
                return self._json(403, {"error": "denied", "violated": str(e)})
            except (KeyError, ValueError, TypeError) as e:
                return self._json(400, {"error": f"bad request: {e!r}"})
        m = re.fullmatch(r"/caps/([\w-]+)/(invoke|attenuate|escalate)", self.path)
        if not m:
            return self._json(404, {"error": "no such route"})
        cid, action = m.group(1), m.group(2)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""           # read once: used for both auth + JSON
        try:
            cap = self._authn(cid, "POST", raw)
        except Denied as e:
            audit(event="authn", cap=cid, op=self.path, decision="deny", violated=str(e))
            return self._json(403, {"error": "denied", "violated": str(e)})
        if not cap:
            return self._json(401, {"error": "unknown capability or failed PoP/bearer auth"})
        try:
            body = json.loads(raw) if raw else {}
            check_live(cap)
            if action == "invoke":
                result = {"fs": fs_invoke, "exec": exec_invoke, "net": net_invoke,
                          "llm": llm_invoke, "secret": secret_invoke}[cap["type"]](cap, body)
                record_last_used(cap["id"])   # locked + re-load freshest; a stale save here un-revokes (#16)
                a = {"event": "invoke", "cap": cap["id"], "op": body.get("op"),
                     "arg": body.get("path") or body.get("argv") or body.get("host"), "decision": "allow"}
                if body.get("op") == "connect":   # net/secret: record destination + reply size (issue #19 audit)
                    a["dest"] = f"{body.get('host')}:{body.get('port')}"
                    if isinstance(result, dict) and "bytes" in result:
                        a["bytes"] = result["bytes"]
                audit(**a)
                return self._json(200, result)
            if action == "attenuate":
                child_pop = bool(cap.get("pop")) or ("secret" in cap)   # a PoP parent begets PoP children
                child, token = mint(cap["type"], body["constraints"], body.get("name", f"child of {cap['id']}"),
                                    int(body.get("ttl_s", 3600)), parent=cap, pop=child_pop, closes_on=body.get("closes_on"))
                return self._json(200, {"id": child["id"], "token": token, "expires_at": child["expires_at"],
                                        "pop": child.get("pop", False), "closes_on": child.get("closes_on", [])})
            # `want` may be a delta — merge it onto the cap's current constraints so a
            # holder can ask for just the extra op/host without restating root/cwd_root.
            want = {**cap["constraints"], **(body.get("want") or {})}
            validate_constraints(cap["type"], want)
            req = {"id": "req-" + secrets.token_hex(6), "cap": cap["id"], "type": cap["type"],
                   "want": want, "reason": body.get("reason", ""), "status": "pending",
                   "created": now(), "expires_at": now() + REQUEST_TTL,
                   "filed_want": json.loads(json.dumps(want))}
            save(REQS, req)
            audit(event="escalate", cap=cap["id"], request=req["id"], want=want, reason=req["reason"])
            fire_escalation_hook(req, cap)
            return self._json(200, {"request_id": req["id"], "status": "pending",
                                    "granted_if_approved": want,
                                    "note": "if approved, poll returns a NEW token + cap id — switch to them; your current token is unchanged",
                                    "poll": f"GET {self._base()}/requests/{req['id']} — authenticate as THIS cap (Bearer, or PoP-sign if it is a --pop cap)"})
        except Denied as e:
            audit(event=action, cap=cap["id"], op=self.path, decision="deny", violated=str(e))
            return self._json(403, {"error": "denied", "violated": str(e)})
        except (KeyError, ValueError, TypeError) as e:
            return self._json(400, {"error": f"bad request: {e!r}"})
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError) as e:
            return self._json(404, {"error": str(e)})
        except subprocess.TimeoutExpired as e:
            return self._json(408, {"error": f"timed out after {e.timeout}s"})
        except subprocess.SubprocessError as e:
            return self._json(502, {"error": f"kernel confinement failed: {e}"})
        except TimeoutError:
            return self._json(408, {"error": "connection timed out (peer may not have closed; send Connection: close)"})
        except OSError as e:
            return self._json(502, {"error": f"connection failed: {e}"})

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


def parse_ttl(s):
    m = re.fullmatch(r"(\d+)([smhd]?)", s)
    if not m: raise SystemExit(f"bad ttl {s!r} (use e.g. 90s, 30m, 4h, 2d)")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def fmt_constraints(cap):
    c = cap["constraints"]
    if cap["type"] == "fs":
        return f"fs {','.join(c['ops'])} {c['root']}"
    if cap["type"] == "exec":
        return f"exec [{' | '.join(' '.join(a) for a in c['allow'])}] cwd={c['cwd_root']}"
    if cap["type"] == "llm":
        mt = f" ≤{c['max_tokens']}tok" if c.get("max_tokens") else ""
        return f"llm [{','.join(c['models'])}]{mt}"
    if cap["type"] == "secret":
        dests = ', '.join(f"{h}:{p if p else '*'}" for h, p in c["destinations"])
        return f"secret [{dests}] tls={'on' if c.get('tls', True) else 'off'}"
    dests = ', '.join(f"{h}:{p if p else '*'}" for h, p in c["allow"])
    return f"net [{dests}]"


def tree_data():
    kids = {}
    for c in all_caps():
        kids.setdefault(c["parent"], []).append(c)
    def node(c):
        return {"id": c["id"], "name": c["name"], "type": c["type"], "summary": fmt_constraints(c),
                "constraints": c["constraints"], "expires_at": c["expires_at"],
                "revoked": c["revoked"], "last_used": c["last_used"], "closes_on": c.get("closes_on") or [],
                "created": c.get("created"), "escalation": c.get("escalation"),
                "children": [node(k) for k in kids.get(c["id"], [])]}
    return [node(c) for c in kids.get(None, [])]


def audit_tail(n=200):
    if not AUDIT.exists(): return []
    return [json.loads(l) for l in AUDIT.read_text().splitlines()[-n:]]


def gc_expired():
    """Delete cap files whose TTL has passed (the "clear expired" sweep, issue #7:
    approved escalations are minted as fresh owner roots that otherwise pile up until
    TTL and then linger as dead files). Safe because mint() clamps a child's expires_at
    to <= its parent's, so every cap under an expired root is itself expired — nothing
    live can lose an ancestor. Revoked-but-unexpired caps are kept (revocation is an
    audit state; check_live already refuses them at invoke time)."""
    removed = []
    for c in all_caps():
        if now() > c["expires_at"]:
            (CAPS / f"{c['id']}.json").unlink(missing_ok=True)
            removed.append(c["id"])
    if removed:
        audit(event="gc", removed=removed)
    return removed


def cmd_tree(_):
    def walk(n, depth, inherited):
        state = "REVOKED" if n["revoked"] else ("expired" if now() > n["expires_at"] else
                f"expires in {(n['expires_at'] - now()) // 60}m")
        used = f", last used {(now() - n['last_used']) // 60}m ago" if n["last_used"] else ""
        eff = sorted(set(inherited) | set(n.get("closes_on") or []))   # effective closure incl. ancestors
        closes = f", closes-on:{','.join(eff)}" if eff else ""
        print(f"{'  ' * depth}{n['id']}  {n['name']!r}  {n['summary']}  [{state}{used}{closes}]")
        for k in n["children"]:
            walk(k, depth + 1, eff)
    for n in tree_data():
        walk(n, 0, set())


def parse_dest(s):
    host, sep, port = s.rpartition(":")
    if not sep or not host:
        raise SystemExit(f"bad destination {s!r} (use host:port or host:*)")
    return [host, 0 if port in ("*", "0", "") else int(port)]


def cmd_mint(a):
    if a.type == "fs":
        constraints = {"root": os.path.realpath(a.root), "ops": a.ops.split(",")}
        if a.max_bytes: constraints["max_bytes"] = a.max_bytes
    elif a.type == "exec":
        constraints = {"allow": [al.split() for al in a.allow], "cwd_root": os.path.realpath(a.cwd_root)}
        if a.timeout: constraints["timeout_s"] = a.timeout
        if a.deny_syscall: constraints["deny_syscalls"] = a.deny_syscall
        if a.cpu_quota_us: constraints["cpu_quota_us"] = a.cpu_quota_us
        if a.memory_max_bytes: constraints["memory_max_bytes"] = a.memory_max_bytes
        if a.disk_max_bps: constraints["disk_max_bps"] = a.disk_max_bps
    elif a.type == "net":
        constraints = {"allow": [parse_dest(al) for al in a.allow]}
        if a.max_bytes: constraints["max_bytes"] = a.max_bytes
        if a.timeout: constraints["timeout_s"] = a.timeout
    else:  # llm
        constraints = {"models": [m for al in a.models for m in al.split(",")]}
        if a.base_url: constraints["base_url"] = a.base_url
        if a.max_tokens: constraints["max_tokens"] = a.max_tokens
        if a.timeout: constraints["timeout_s"] = a.timeout
    cap, token = mint(a.type, constraints, a.name, parse_ttl(a.ttl), pop=a.pop, closes_on=a.closes_on)
    print(f"id={cap['id']}\ntoken={token}\nexpires_at={cap['expires_at']}")


def decode_escapes(s):
    # Let --inject be written readably from a shell: \r \n \t \\ are decoded to real bytes.
    # ASCII HTTP templates only — anything non-ASCII passes through untouched.
    try:
        return s.encode("utf-8").decode("unicode_escape")
    except UnicodeDecodeError:
        return s


def cmd_vault(a):
    # Ingest a credential (issue #19): read the value from stdin so it never enters argv,
    # shell history, ps, or the audit log. Vault it encrypted-at-rest and mint a `secret` cap
    # that references it by id. Default pop=True (a leaked token ≠ a spent key); --no-pop opts out.
    constraints = {"destinations": [parse_dest(d) for d in a.allow],
                   "inject": decode_escapes(a.inject), "tls": not a.no_tls}
    if a.max_bytes: constraints["max_bytes"] = a.max_bytes
    if a.timeout: constraints["timeout_s"] = a.timeout
    value = sys.stdin.read().rstrip("\r\n")
    if not value:
        raise SystemExit("no secret read on stdin — pipe it: printf 'sk-...' | capdel vault --name … --allow … --inject …")
    cap, token = mint("secret", constraints, a.name, parse_ttl(a.ttl), pop=not a.no_pop)
    vault_store(cap["secret_ref"], value)   # secret_ref == cap['id'] for a root (set in mint)
    print(f"id={cap['id']}\ntoken={token}\nexpires_at={cap['expires_at']}\n"
          f"type=secret name={cap['name']} pop={cap['pop']}\n"
          f"note: the value is vaulted under secrets/{cap['secret_ref']}.bin and is never returned by any op")


def cmd_requests(_):
    for p in sorted(REQS.glob("*.json")):
        r = json.loads(p.read_text())
        if req_status(r) != "pending": continue   # skip decided AND expired
        cap = load(CAPS, r["cap"])
        mins = (r.get("expires_at", now()) - now()) // 60
        print(f"{r['id']}  from {r['cap']} ({cap['name']!r})  reason: {r['reason']}  [expires in {mins}m]\n"
              f"  wants: {json.dumps(r['want'])}")


def cmd_approve(a):
    req = load(REQS, a.request)
    if not req: raise SystemExit(f"no such request {a.request}")
    if req_status(req) != "pending": raise SystemExit(f"request {a.request} is {req_status(req)}, not pending")
    cap = approve_request(req, parse_ttl(a.ttl), a.closes_on, a.pop)
    print(f"approved: minted {cap['id']} (fresh owner grant)")


def approve_request(req, ttl_s, closes_on=None, pop=False):
    # The owner is the root of authority. An escalation exists because the needed grant
    # was NOT in the requester's chain, so approving mints it as a fresh owner capability
    # (same power as `capdel mint`) — not a sibling clamped to the requester's ancestor.
    # `filed_want` is immutable evidence of what the requester asked for.  It prevents
    # an owner-facing path from approving a request after its JSON was widened on disk.
    filed_want = req.get("filed_want", req["want"])
    cap, token = mint(req["type"], filed_want, f"escalation {req['id']} for {req['cap']}",
                      ttl_s, pop=pop, closes_on=closes_on)
    # Record provenance on the minted cap so the dashboard can render the grant's
    # lineage (which request, from which cap, why) as data instead of parsing the name.
    cap["escalation"] = {"request": req["id"], "source_cap": req["cap"], "reason": req["reason"]}
    if req["type"] == "secret":
        # The value can't be re-derived; an approved secret escalation widens destinations but
        # keeps the SAME vaulted key — point the fresh cap at the source cap's vault.
        src = load(CAPS, req["cap"])
        if not src or not src.get("secret_ref"):
            raise SystemExit(f"source cap {req['cap']} has no vaulted secret to widen")
        cap["secret_ref"] = src["secret_ref"]
    save(CAPS, cap)
    req.update(status="approved", token=token, minted_cap=cap["id"], decided=now())
    save(REQS, req)
    audit(event="approve", request=req["id"], cap=cap["id"])
    return cap


def deny_request(req):
    req.update(status="denied", decided=now())
    save(REQS, req)
    audit(event="deny", request=req["id"])


def cmd_deny(a):
    req = load(REQS, a.request)
    if not req or req["status"] != "pending": raise SystemExit(f"no pending request {a.request}")
    deny_request(req)
    print("denied")


def cmd_revoke(a):
    if not load(CAPS, a.cap): raise SystemExit(f"no capability {a.cap}")
    with _cap_locked(a.cap):
        cap = load(CAPS, a.cap)   # re-load freshest inside the lock so we revoke the current copy (#16)
        cap["revoked"] = True
        save(CAPS, cap)
    audit(event="revoke", cap=cap["id"])
    print(f"revoked {cap['id']} (and its whole subtree, checked at invoke time)")


def cmd_event(a):
    # Owner-filed trusted closure (§3.6): every cap whose closes_on lists this event auto-revokes.
    try:
        closed = fire_event(a.name)
    except Denied as e:
        raise SystemExit(str(e))
    if closed:
        print(f"event {a.name!r}: closed {len(closed)} cap(s): {', '.join(closed)}")
    else:
        print(f"event {a.name!r}: no capabilities close on it (0 closed)")


def cmd_gc(_):
    removed = gc_expired()
    word = "capability" if len(removed) == 1 else "capabilities"
    ids = f": {', '.join(removed)}" if removed else ""
    print(f"cleared {len(removed)} expired {word}{ids}")


def cmd_audit(a):
    if not AUDIT.exists(): return
    for line in AUDIT.read_text().splitlines():
        e = json.loads(line)
        if a.cap and e.get("cap") != a.cap: continue
        print(json.dumps(e))


def cmd_serve(a):
    host, port = a.bind.rsplit(":", 1)
    if a.self_confinement:
        apply_self_confinement(a.confinement_root)  # before the server: no thread predates it
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    owner = "with owner endpoints (/_tree, /_audit)" if OWNER_SECRET else "no owner secret (/_tree disabled)"
    print(f"capdel broker on http://{a.bind}  (state: {HOME}; {owner})", file=sys.stderr)
    srv.serve_forever()


def cmd_tunnel(a):
    # Dial-out relay client (§3.7): long-poll the pod relay for requests aimed at this
    # broker, replay each against the LOCAL broker, post the response back. No inbound
    # port on this machine; the broker is the only thing that enforces anything.
    import urllib.request, urllib.error
    relay, bid, local = a.relay.rstrip("/"), a.broker_id, f"http://{a.broker}"
    sec = {"X-Capdel-Relay-Secret": a.secret} if a.secret else {}
    def call(url, data=None, headers=None, method=None, timeout=40):
        r = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        return urllib.request.urlopen(r, timeout=timeout)
    print(f"capdel tunnel: {relay} <-> {local} as broker {bid!r}", file=sys.stderr)
    while True:
        try:
            with call(f"{relay}/_pull/{bid}?wait=25", headers=sec, timeout=40) as r:
                if r.status == 204: continue
                job = json.loads(r.read())
        except urllib.error.HTTPError as e:
            print(f"pull error {e.code}: {e.read()[:200]}", file=sys.stderr); time.sleep(3); continue
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            time.sleep(3); continue
        body = job.get("body")
        lheaders = dict(job.get("headers") or {})
        lheaders["X-Capdel-Public-Base"] = f"{relay}/b/{bid}"  # so hints point at the relay, not localhost
        try:
            with call(local + job["path"], data=body.encode() if body else None,
                      headers=lheaders, method=job["method"], timeout=90) as lr:
                status, out = lr.status, lr.read().decode()
        except urllib.error.HTTPError as e:
            status, out = e.code, e.read().decode()
        except Exception as e:
            status, out = 502, json.dumps({"error": f"local broker unreachable: {e}"})
        try:
            call(f"{relay}/_reply/{bid}/{job['req_id']}",
                 data=json.dumps({"status": status, "body": out}).encode(),
                 headers={**sec, "Content-Type": "application/json"}, method="POST", timeout=15).read()
        except Exception as e:
            print(f"reply error: {e}", file=sys.stderr)


def main():
    ensure_home()
    p = argparse.ArgumentParser(prog="capdel")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve"); s.add_argument("--bind", default="127.0.0.1:4571")
    s.add_argument("--self-confinement", action="store_true",
                   help="confine THIS broker process (#24): Landlock to the working set + a seccomp syscall "
                        "allowlist; every thread and exec child inherits both — a cap root outside the set is "
                        "kernel-denied at invoke")
    s.add_argument("--confinement-root", action="append", default=[], dest="confinement_root",
                   help="read-write dir to add to the working set beyond CAPDEL_HOME (repeatable); e.g. an "
                        "exec cwd_root or fs root you intend to grant")
    s.set_defaults(f=cmd_serve)
    s = sub.add_parser("tunnel")
    s.add_argument("--relay", required=True); s.add_argument("--broker-id", dest="broker_id", required=True)
    s.add_argument("--broker", default="127.0.0.1:4571")
    s.add_argument("--secret", default=os.environ.get("CAPDEL_RELAY_SECRET"))
    s.set_defaults(f=cmd_tunnel)
    s = sub.add_parser("mint")
    s.add_argument("type", choices=["fs", "exec", "net", "llm"])
    s.add_argument("--root"); s.add_argument("--ops", default="list,read"); s.add_argument("--max-bytes", type=int, dest="max_bytes")
    s.add_argument("--allow", action="append", default=[]); s.add_argument("--cwd-root", dest="cwd_root"); s.add_argument("--timeout", type=int)
    s.add_argument("--deny-syscall", action="append", default=[], dest="deny_syscall")
    s.add_argument("--cpu-quota-us", type=int, dest="cpu_quota_us")
    s.add_argument("--memory-max-bytes", type=int, dest="memory_max_bytes")
    s.add_argument("--disk-max-bps", type=int, dest="disk_max_bps",
                   help="exec: cap disk I/O at N bytes/s (read and write) on the whole disk backing cwd_root, via cgroup-v2 io.max")
    s.add_argument("--models", action="append", default=[], help="llm: allowed model name(s), repeatable or comma-sep")
    s.add_argument("--base-url", dest="base_url", help="llm: OpenAI-compatible base (default z.ai coding paas)")
    s.add_argument("--max-tokens", type=int, dest="max_tokens", help="llm: cap max_tokens per call")
    s.add_argument("--ttl", default="4h"); s.add_argument("--name", default="root grant")
    s.add_argument("--pop", action="store_true", help="mint a PoP cap: token is an HMAC key that never re-crosses the wire")
    s.add_argument("--closes-on", dest="closes_on", action="append", default=[],
                   help="trusted event name that auto-revokes this cap when the owner fires `capdel event NAME` (repeatable)")
    s.set_defaults(f=cmd_mint)
    s = sub.add_parser("vault",
                       help="paste-vault a credential (stdin) as a `secret` cap; the broker injects it on connect (issue #19)")
    s.add_argument("--name", required=True, help="human label for the vaulted credential (e.g. openai)")
    s.add_argument("--allow", action="append", required=True,
                   help="destination host:port the key may be used toward (repeatable); port * or 0 = any")
    s.add_argument("--inject", required=True,
                   help="request template the broker writes after connect; must contain the literal {{secret}}; \\r\\n\\t escapes decoded")
    s.add_argument("--no-tls", action="store_true", help="dial raw TCP instead of TLS (default TLS, system CA, SNI=host)")
    s.add_argument("--no-pop", action="store_true", help="mint as a bearer cap (default: PoP — a leaked token ≠ a spent key)")
    s.add_argument("--ttl", default="4h")
    s.add_argument("--max-bytes", type=int, dest="max_bytes", help="cap on relayed reply bytes per connect")
    s.add_argument("--timeout", type=int, help="connect/relay timeout in seconds")
    s.set_defaults(f=cmd_vault)
    s = sub.add_parser("tree"); s.set_defaults(f=cmd_tree)
    s = sub.add_parser("requests"); s.set_defaults(f=cmd_requests)
    s = sub.add_parser("approve"); s.add_argument("request"); s.add_argument("--ttl", default="1h")
    s.add_argument("--pop", action="store_true", help="mint the approved cap as PoP")
    s.add_argument("--closes-on", dest="closes_on", action="append", default=[],
                   help="trusted event name that auto-revokes the approved cap when fired (repeatable)")
    s.set_defaults(f=cmd_approve)
    s = sub.add_parser("deny"); s.add_argument("request"); s.set_defaults(f=cmd_deny)
    s = sub.add_parser("revoke"); s.add_argument("cap"); s.set_defaults(f=cmd_revoke)
    s = sub.add_parser("event"); s.add_argument("name", help="fire a trusted event; closes every cap whose --closes-on lists it")
    s.set_defaults(f=cmd_event)
    s = sub.add_parser("gc"); s.set_defaults(f=cmd_gc)
    s = sub.add_parser("audit"); s.add_argument("--cap"); s.set_defaults(f=cmd_audit)
    a = p.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()

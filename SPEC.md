# capdel — dynamic capability delegation for agents

Status: draft v0.1, 2026-07-11. Name provisional.
Source requirements: a live design discussion, 2026-07-11.

## 1. Problem

Agents with different trust levels share one user's authority. Today the practice is:
a trusted agent (Claude Code) runs with near-full user access on the laptop, while
less-trusted agents (unsupervised, cheaper/riskier models, remote workers) get
credentials by *copying* them — a cron that pushes cookies to remote machines every
few minutes. Two failures:

- **Over-grant**: the remote agent holds the whole credential, not the narrow slice
  the task needs. Revocation is "wait for the cookie to expire."
- **No back-channel**: remote agents can't act *on the laptop* at all, so anything
  that needs local authority gets pre-copied instead of brokered.

Existing agent-auth work assumes a fixed scope list defined ahead of time. Nothing
covers the lifecycle we actually need: **dynamically generating a capability at
dispatch time, attenuating it from an existing one, handing it to a subagent,
escalating mid-task when the task genuinely needs more, and revoking/expiring it.**

## 2. Requirements (from the source discussion)

R1. **Trust differential.** The trusted agent drafts/mints attenuated capabilities;
    the less-trusted agent only ever holds the attenuated thing. "I would use Claude
    to draft the capability restriction and then give the more risky model access
    only to that capability."

R2. **Attenuation as the primitive.** New capabilities are made by narrowing existing
    ones (not by picking from a pre-defined scope menu). Narrowing means: subset of
    operations, subset of resources (path prefix, command allowlist), shorter expiry.

R3. **Dispatch-time minting.** No standing switchboard of thousands of scopes. At the
    moment a subagent is dispatched, the dispatcher works out what it needs and mints
    exactly that.

R4. **Remote execution back to the owner's machine.** A capability must be exercisable
    by an agent on another machine: the authority stays home, the token travels.
    (Reverse-tunnel/exposed broker; the opposite of cookie-copying.)

R5. **Mid-task escalation.** If a subagent hits a wall it can *request* more, with a
    reason; the owner approves/denies out-of-band, ideally batched. "If it truly was
    not foreseeable at the beginning… I am okay giving it an extra credential."

R6. **Legibility.** A read-only view of total capability exposure at a glance
    (tree of live grants, what each can do, audit trail). Input stays agent-driven.

R7. **Agent-friendly surface.** Trivially usable from a shell by a model that has
    only `curl`/python and two env vars. Discoverable mid-flight (a capability can
    describe itself), because MCP tool lists are static per session.

R8. **Cheap.** No per-capability container. Enforcement happens in one broker
    process; sandboxes (Docker+gVisor / Deno) are a *complement* for confining the
    agent process itself, not the mechanism of authority.

Non-goals for v0: browser-cookie/account delegation (that's oauth3's lane), offline
attenuation (Biscuit-style), multi-user federation, signed audit. Exec resource limits
(CPU, memory, disk I/O) are implemented by the platform-specific annex below.

## 3. Design

One **broker** process runs where the authority lives (the laptop). It is a
reference monitor: it holds real authority (filesystem, subprocess execution) and
exposes it only through **capabilities**.

A **capability** is a record held by the broker plus a bearer **token** held by an
agent:

```json
{
  "id": "cap-3f9a…",
  "parent": "cap-root-fs",          // attenuation chain
  "name": "reader for refs/",
  "type": "fs",                      // fs | exec
  "constraints": { … type-specific … },
  "expires_at": 1783810000,          // unix; never later than parent's
  "revoked": false,
  "created_by": "cap-root-fs",       // which token minted it
  "closes_on": ["build-passed"],   // trusted events that auto-revoke this cap (closure)
  "token_sha256": "…"                // broker stores only the hash
}
```

The chain `parent → child` is the delegation history; revoking a node revokes its
whole subtree (checked at invoke time by walking ancestors). Authority ends three
ways: **TTL expiry**, **manual `revoke`**, and **closure** — a cap may declare
`closes_on`, a set of trusted-event names; when the owner files one of those events
the cap (and thus its subtree) auto-revokes. TTL-alone leaves authority live after
its justification ends (the subgoal finished, the tests passed, the phase exited);
closure ties a grant's lifetime to the reason it was granted (PORTICO). It only
*narrows* authority, so a child may freely add events and a parent's closure cascades
to its subtree via the same ancestor walk; the effective closure (shown in the cap
self-description and `capdel tree`) is the union of `closes_on` up the chain. Events
are owner-filed only (`capdel event`, or owner-secret `POST /_event`): the value is
a signal the delegated holder *cannot* forge — a holder could already simply stop
calling, so closure buys safety only when the firing condition is owner-asserted.

### 3.1 Capability types

**`fs`** — scoped filesystem access.

```json
{ "root": "/home/amiller/projects/oauth3/refs",
  "ops": ["list", "read"],           // subset of list|read|write|stat
  "max_bytes": 1048576 }             // per read/write, optional
```

Enforcement: every path argument is resolved (symlinks followed, `..` collapsed via
realpath) and must be inside `root` *after* resolution. Symlinks that escape the
root are rejected.

**`exec`** — scoped process execution on the broker's machine.

```json
{ "allow": [["git", "status"], ["ls"], ["rg"]],   // argv prefix allowlist
  "cwd_root": "/home/amiller/projects/oauth3",
  "timeout_s": 60, "max_output": 262144 }
```

Enforcement: the requested argv must extend one of the `allow` prefixes exactly
(`["git","status","--short"]` matches `["git","status"]`; `["git","push"]` does
not). No shell — argv is passed to `subprocess.run(list)` directly, so there is no
quoting/injection surface. `cwd` must resolve inside `cwd_root`.

**`net`** — scoped outbound network access *from the broker's machine*. The inverse
of the pod's shared openvpn-socks5 egress: instead of routing a remote agent's whole
traffic out one exit, this lends one specific dial-out as a capability. It exists
for the case where a remote agent needs the owner's *network position* (residential
IP, a LAN device, a service only reachable from home) rather than its files or shell.

```json
{ "allow": [["api.github.com", 443], ["10.0.0.5", 0]],  // (host, port) prefixes; port 0 = any
  "max_bytes": 10485760,                                 // per connection, optional
  "timeout_s": 30 }
```

Enforcement is a brokered CONNECT, **not a proxy handle**: the agent asks the broker
to open one TCP connection to an allowed `(host, port)`; the broker dials, then
relays bytes for that single connection and closes. `host` matches literally (no DNS
wildcards in v0 — an exact hostname or IP); `port` must equal an allowed port or the
entry's port is `0` (any). The agent never receives a socket, a SOCKS endpoint, or
the ability to open a second connection off the same grant — every connection is a
fresh `invoke` that re-checks the allowlist and is audited. This is the deliberate
non-answer to "just give it SOCKS5 back": a raw proxy is ambient L4 authority over
the whole home vantage; a `net` capability is a per-destination, per-connection,
revocable grant shaped exactly like `fs` paths and `exec` argv.

**`llm`** — scoped use of a broker-held LLM API key (OpenAI-compatible chat/completions).
The broker holds `CAPDEL_LLM_KEY` in its environment and injects it into the outbound
request; the holder sends only `{op:"chat", model, messages}` and never sees the key.
Attenuation narrows the allowed `models` and `max_tokens`; `base_url` may not differ from
the parent's. This is the narrow, single-protocol sibling of `secret` (below): one canned
HTTP shape, one key from the broker env. It exists so a fleet of agents can share one
billing key without any of them ever holding the string.

**`secret`** — a vaulted credential the broker injects into outbound bytes (the
terminal-agent analog of oauth3's browser cookie-vault; capdel as a powerbox for CLI
secrets). `fs | exec | net | llm` all scope access to things the broker's machine *has*;
`secret` covers the one thing SPEC §1 names first — a credential the remote agent "holds
the whole of, not the narrow slice." You paste it once, capdel vaults it (encrypted at
rest, keyed by a master key under `$CAPDEL_HOME/secrets/`), and it is *used* broker-side
so the plaintext never enters any holder's context.

```json
{ "destinations": [["api.openai.com", 443], ["10.0.0.5", 0]],   // (host, port) prefixes, like net; 0 = any port
  "inject": "GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\n"
            "Authorization: Bearer {{secret}}\r\nConnection: close\r\n\r\n",   // MUST contain the {{secret}} sentinel
  "tls": true,                        // wrap the dial in TLS (default; system CA, SNI = host)
  "max_bytes": 1048576, "timeout_s": 30 }
```

Enforcement reuses the `net` dial+relay shape, but with **broker-side injection**. The
holder calls `{op:"connect", host, port, send?}`; the broker validates the destination,
dials (TLS if `tls`), writes `inject` with `{{secret}}` replaced by the vaulted value
*after* the relay boundary, then relays the peer's reply and closes. The key string never
crosses to the agent: the holder only ever sees a connect whose bytes are already flowing.
There is **no invoke op that returns the raw secret** — `describe`/`read` of a `secret` cap
reveal `name` + `destinations` + the `inject` template (with the value redacted as
`{{secret}}`) + usage count, never the value. Ingest is `capdel vault --name …` (reads the
value from **stdin** — never argv, never shell history, never the audit log); secret caps
are created only by `vault`, never by `mint`/`_mint`. Every use is audited with destination
+ byte count so `capdel audit`/`tree` answer "how was my key used" without trusting the
agent's narration.

**Trustworthy only with confinement (§3.8/#8).** Unconfined, a holder with filesystem
access on the broker machine can read the vault file directly instead of asking the
broker — the property is real only once caps are kernel-backed. The at-rest encryption is
belt-and-suspenders against offline disk reads, not a strong bound against the holder
process. `secret` caps therefore default to PoP (`--pop`) so a leaked token ≠ a spent key
once one could transit the public relay (§3.7).

The five types are deliberately *deny-by-default and prefix-shaped*: the subset
relation needed for attenuation (3.2) is decidable by inspection.

### 3.2 Attenuation rules

`POST /caps/<id>/attenuate` with the parent token mints a child. The broker verifies
`child ⊆ parent` structurally; otherwise 403 with the violated field. No judgment
calls, no LLM in the loop at enforcement time.

- fs: `child.root` under `parent.root`; `child.ops ⊆ parent.ops`;
  `child.max_bytes ≤ parent.max_bytes`.
- exec: every `child.allow` entry must have some `parent.allow` entry as a prefix;
  `child.cwd_root` under `parent.cwd_root`; `child.timeout_s ≤`, `child.max_output ≤`.
- net: every `child.allow` entry `(h, p)` must be covered by some parent entry
  `(h, p')` where `h` is identical and `p' == 0` (parent allows any port) or
  `p' == p`; `child.max_bytes ≤ parent.max_bytes`, `child.timeout_s ≤`.
- llm: `child.models ⊆ parent.models`; `child.max_tokens ≤ parent.max_tokens`;
  `child.base_url` must equal `parent.base_url`.
- secret: every `child.destinations` entry `(h, p)` must be covered by some parent entry
  (same net rule); `child.inject` must be byte-equal to `parent.inject` (you may narrow
  WHERE the key is used, never HOW); `child.tls == parent.tls`;
  `child.max_bytes ≤`, `child.timeout_s ≤`. A child inherits the parent's `secret_ref`
  (same vaulted key) — attenuation never re-pastes the value.
- all: `child.expires_at ≤ parent.expires_at`; same `type`.

Anyone holding a token can attenuate it further (delegation is not owner-only —
that's the point). What a token can never do is *widen*.

### 3.3 Roots

`capdel mint` (local CLI, no HTTP) creates root capabilities from nothing. Only the
operator at the broker machine can do this. Root caps are ordinary caps with
`parent: null` — the same subset rules apply below them.

### 3.4 Escalation (R5)

A token whose capability is too narrow can file a request against *its own* cap:

```
POST /caps/<id>/escalate   {"want": {…constraints…}, "reason": "need write to update the index"}
→ {"request_id": "req-…", "status": "pending"}
GET  /requests/<request_id>          (same token) → pending | denied | {"status":"approved","token":…,"cap":…}
```

The broker may push an `escalation.filed` JSON envelope to the executable named by
`CAPDEL_ESCALATE_HOOK`; it receives the exact `granted_if_approved` shape first on
stdin and runs out-of-band with a 10-second hard timeout. Owner-gated `GET /_requests`
returns pending requests with that shape, cap lineage, expiry, and recent audit tail.
`POST /_requests/<id>/approve` and `/deny` share the CLI decision path. Approval is
bounded by the immutable filed shape and returns `{ok, cap_id}` without a token; the
requester's authenticated poll remains the only pickup path for the token.

The owner sees pending requests via `capdel requests` and rules with
`capdel approve req-… [--ttl …]` / `capdel deny req-…`. Approval mints the requested
constraints as a **fresh owner capability** (a new root, `parent: null`) — an
escalation exists precisely because the needed authority was *not* in the requester's
chain, so there is no ancestor to clamp against; the owner is the root of authority
and approving is the same act as `capdel mint`. The requesting agent polls and picks
up the new token; the lineage (which request, from which cap) is in the new cap's
name and the audit log. Batching = the owner rules on several at once; how the request
*reaches* the owner (poll, dashboard, push) is the open design axis — v0 is poll + CLI.

### 3.5 Discovery (R7)

`GET /caps/<id>` with the token returns the capability's own constraints and a
usage cheat-sheet (`how`: literal curl/python examples). A subagent that receives
only `CAPDEL_URL` + `CAPDEL_TOKEN` can bootstrap itself mid-flight — nothing needs
to be in the tool list at session start.

### 3.6 Audit + legibility (R6)

Every invoke/attenuate/escalate/deny is appended to `audit.jsonl`
(`ts, cap, op, args-digest, decision, latency`). `capdel tree` prints the live
grant tree with constraints and last-used; `capdel audit [--cap id]` tails the log.
These two views *are* the read-only dashboard for v0; an HTML rendering is v0.2.

### 3.7 Remote use (R4)

The broker binds localhost by default. Reaching it from a remote agent is the whole
point of R4 — but **the tunnel is transport, never authority**. Nothing about how
bytes reach the broker changes what a token is allowed to do; the tunnel only
determines who can *knock*, and the token determines what happens when they do.

**Principle: dial out, don't listen.** A SOCKS5 proxy or `ssh -R` that terminates at
the laptop hands the remote side raw L4 reach into the home network — exactly the
ambient over-grant `net` (§3.1) exists to replace. So the laptop broker makes an
**outbound** connection to a public rendezvous and serves capdel requests back down
it. No inbound ports, NAT-irrelevant, and revocation is "hang up the socket."

**The rendezvous is the pod (dogfooding).** oauth3's tee-daemon already hosts public,
attested apps, so the rendezvous is a small **relay app** on the pod rather than a
new piece of infrastructure:

```
remote agent ──HTTPS──▶ pod: /capdel-relay/<broker-id>/caps/<id>/invoke
                              │  (oauth3 app; reaching it is itself token-gated)
                              ▼
                        relay holds the laptop's live outbound WebSocket
                              │  forwards the request frame down it
                              ▼
   laptop: capdel broker ◀──WSS(dial-out)── relay
                              │  broker answers locally, frames the response back up
                              ▼
                        relay returns the HTTP response to the remote agent
```

- The laptop runs `capdel tunnel --relay https://pod…/capdel-relay --broker-id …`,
  which opens and keeps alive one WSS to the relay and pumps request/response frames
  to the local broker. Purely a byte mux — it parses nothing, enforces nothing.
- The relay app is ~a screenful: accept a broker's registration WSS, accept inbound
  HTTP for a registered `broker-id`, forward the request frame, await the matching
  response frame, reply. It never sees a capability or a decision — enforcement stays
  on the laptop, in the broker, where the authority actually is.
- Because the relay is an oauth3 app, **reaching the tunnel is itself a delegated,
  revocable capability** — the pod's own scoped-token gate sits in front of the
  capdel URL. Two independent layers now guard a remote invoke: the oauth3 token that
  lets you talk to the relay at all, and the capdel token that says what you may do.
  This is where PoP stops being theoretical: once warrants transit a public relay, a
  bearer token is replayable by the relay operator, so §8's holder-bound-token item
  becomes the natural next hardening.
- Off-the-shelf substitutes for the mux if you don't want to host the app: `ssh -R`
  to any box, or rathole/frp/chisel. Tailscale works but adds a third-party control
  plane; pagekite has shown 503s under load on zed. The pod relay is preferred
  precisely because it folds remote-reach into the same token model as everything
  else.

Tokens are bearer by default (v0); tunnel/TLS integrity is assumed from the transport (WSS +
the pod's in-TEE cert). **Holder-bound proof-of-possession is implemented** as an opt-in
HMAC-PoP scheme (`CAPDEL_POP=off|allow|require`, `capdel mint --pop`): the token becomes
an HMAC key that never re-crosses the wire; each request signs a canonical string over
method + broker-local path + body-hash + nonce + timestamp, so a token lifted from a relay
log or a captured request is useless (single-use nonces). See `tasks/pop-design-hmac.md`.
Asymmetric PoP (Ed25519, so the broker stores only a public key) is the reserved opt-in slot.

### 3.8 What the sandbox is for (R8)

Broker-side enforcement bounds what a token can *do to the owner's resources*.
It does not bound what the agent process does on its own machine. The two compose:
run the untrusted agent in Docker+gVisor / Deno with nothing but `CAPDEL_URL` and
`CAPDEL_TOKEN` in its environment, and its *only* route to the owner's world is the
brokered, audited, attenuated one. Per-capability cost is a JSON record, not a
container (the overhead comparison from the discussion — Deno ~shared runtime,
Docker ~30–50 MB, LXC weaker isolation — applies to confining agents, not to
capabilities).

#### Platform enforcement for exec capabilities

On Linux, every `exec` invoke creates the child under an unprivileged Landlock
ABI-1 ruleset rooted at `cwd_root`. The root is granted the capability's filesystem
access; only the interpreter and loader directories (`/usr`, `/bin`, `/lib`, `/lib64`)
are granted read/execute access needed to start ordinary commands. The child may also
install a seccomp-BPF deny list via `deny_syscalls`; a denied syscall terminates with
`SIGSYS`. `cpu_quota_us`, `memory_max_bytes`, and `disk_max_bps` (bytes/s, read and write)
use a private cgroup-v2 subtree (`cpu.max`, `memory.max`, `io.max`) that the child joins
before `exec`, so no un-throttled window precedes the limits. `disk_max_bps` throttles the
whole disk containing `cwd_root` — the io controller works at the disk's request queue and
rejects partitions — and the io controller is enabled at the cgroup root if missing. If
the kernel primitive or requested cgroup is unavailable, the invoke fails loudly; there is
no userspace fallback.

On macOS, `exec` children run under Seatbelt: the broker wraps `argv` as
`/usr/bin/sandbox-exec -p <profile> <argv>` with a generated SBPL profile — `(deny default)`,
read+write (and exec-map) only under `cwd_root`; read+execute on the system paths an ordinary
command needs to start (`/usr`, `/bin`, `/sbin`, `/System/Library` and the dyld cryptexes,
`/Library/{Apple,Developer,Frameworks,Java,Python,Preferences}`, Homebrew's
`/opt/homebrew/{bin,sbin,lib,opt,Cellar,Frameworks,share,include,etc}`, `/private/etc`,
`/private/var/db/timezone`); `/dev/null`, `/dev/zero` and `/dev/fd` writable; a fork/exec/
signal floor scoped to the same sandbox; and an enumerated sysctl/mach-lookup list — notably
no `kern.procargs2`, so other same-uid processes' argv/env (the broker's included) stay
unreadable, as they do under Landlock. Network is not handled, exactly as on Linux.
`deny_syscalls`, `cpu_quota_us`, `memory_max_bytes` and `disk_max_bps` have no sandbox-exec
equivalent, so on macOS such caps are refused with `Denied` at mint and at invoke rather than
run with less confinement than was granted. On any other platform every `exec` invoke fails
with a clear error; no platform ever runs a child unconfined. Broker self-confinement
(`--self-confinement`) remains Linux-only.

#### Broker self-confinement (#24)

`capdel serve --self-confinement` applies the same primitives to the broker process
itself, before any request thread exists (every thread the broker spawns and every
exec child inherits both filters): a Landlock ABI-1 ruleset over the broker's working
set — `CAPDEL_HOME` plus any `--confinement-root` (read-write), the broker's own source
directory, `/usr /bin /lib /lib64` (read/execute), `/etc /proc /sys` (read),
`/sys/fs/cgroup` (write — the exec resource limits create and join per-invocation
subtrees there), `/dev` (read/write) — and a seccomp-BPF allowlist: a syscall outside the floor terminates the
calling thread with `SIGSYS`. The working set, not the userspace checks, is the outer
bound: an `fs` root or `exec` `cwd_root` outside it passes every broker check and is
then denied by the kernel at open time — deliberately, because the point of kernel
backing (#8/#24) is that a fallible userspace TCB is not the only barrier. There is no
userspace pre-check of roots against the working set; a denial surfaces as the kernel's
`EACCES`. Hosts whose `/etc/resolv.conf` is systemd-resolved's `/run` stub need that
stub path inside the working set for DNS-backed `net`/`secret` invokes. The allowlist
and the syscall tables are x86_64-only.

## 4. Security model

- **Holder of a token** = the principal. Tokens are 128-bit random, broker stores
  only SHA-256. Loss of a token loses exactly its subtree of authority; `capdel
  revoke` kills a subtree immediately.
- **Prompt injection at draft time** (raised in the discussion): if the same agent
  drafts and uses a capability, injection can shape the draft. Mitigation is the
  trust differential itself (R1: drafting happens in the trusted agent's context)
  plus structural subset-checking — even a malicious draft cannot exceed the parent
  it attenuates. Root minting is offline-only.
- **The broker is TCB.** ~600 lines of stdlib Python, no deps, no shell, realpath
  containment, prefix-matched argv. Small enough to read.
- **`secret` caps vault the credential at rest** under `$CAPDEL_HOME/secrets/<id>.bin`
  (HMAC-SHA256 counter-mode keystream XOR + HMAC tag, keyed by `secrets/master.key`; a
  prototype-grade cipher chosen because the stdlib ships no AES — the upgrade path is
  AES-GCM via `cryptography` or a kernel keyring). **This is trustworthy only under
  confinement (§3.8/#8):** unconfined, a holder with FS access on the broker machine reads
  the vault directly instead of asking the broker — the real property (the holder process
  never receives the key) holds only once caps are kernel-backed. `secret` caps default to
  PoP so a leaked token ≠ a spent key. Note the HTTP-level gap: the broker owns the auth
  header in the injected prefix, but a holder's `send` bytes are appended on the same
  socket, so a holder could emit a competing header — bounded by `destinations` (it can
  only talk to the allowed host) and by the upstream's own header handling.
- **Known v0 gaps**: bearer tokens are the default but **HMAC-PoP is implemented** (`--pop` /
  `CAPDEL_POP=require`) — the remaining gap is the *symmetric* cost: a PoP cap's secret is
  stored at rest in `~/.capdel` (the broker must hold it to verify), so reading the state
  dir yields usable keys (moot, since that read access already grants the real authority;
  asymmetric Ed25519-PoP removes it); no rate limits; fs `write`
  can fill a disk within max_bytes per call; exec allowlist can't constrain flags
  beyond prefix (allow `["rg"]` and any rg flags are fair game — write tighter
  prefixes or wrap in scripts); `net` matches host literally, so it can't express
  "any subdomain of x" and does nothing about a matched host resolving to an internal
  IP (pin IPs in the allowlist for SSRF-sensitive targets); audit log is unsigned.

## 5. HTTP API (v0)

```
POST /caps/<id>/invoke      Bearer <token>   {"op": …, …}         → result | 403
POST /caps/<id>/attenuate   Bearer <token>   {"constraints":…, "name":…, "ttl_s":…} → {id, token}
POST /caps/<id>/escalate    Bearer <token>   {"want":…, "reason":…}                → {request_id}
GET  /caps/<id>             Bearer <token>                        → self-description + how
GET  /whoami                Bearer <token>                        → self-description (token-keyed; for holders whose env is only URL+token, SPEC 3.8)
GET  /requests/<rid>        Bearer <token of requesting cap>      → status [+ token]
GET  /_api/version                                                → {server, commit, pop_mode, schemes} (commit = CAPDEL_COMMIT env, else git)
POST /_event                Bearer <owner-secret>   {"name":…}                     → {event, closed[], count}   # trusted closure
```

Owner-secret checks on `/_tree`, `/_audit`, `/_gc`, and `/_event` use a constant-time
comparison; an unset owner secret refuses every owner endpoint.

fs invoke ops: `{"op":"list","path"}`, `{"op":"read","path"}`, `{"op":"write","path","content"}`,
`{"op":"stat","path"}`. exec invoke: `{"op":"run","argv":[…],"cwd"?,"stdin"?}` →
`{code, stdout, stderr, truncated}`. net invoke:
`{"op":"connect","host":…,"port":…,"send"?:<base64>}` → `{recv:<base64>, bytes, truncated}`
— one brokered TCP connection to an allowed `(host, port)`, optional bytes sent, reply
relayed back up to `max_bytes`, then closed. llm invoke: `{"op":"chat","model":…,"messages":[…],"max_tokens"?}`
→ OpenAI-shaped completion (broker injects `CAPDEL_LLM_KEY`; holder never sees it). secret
invoke: `{"op":"connect","host":…,"port":…,"send"?:<base64 body>}` → `{recv:<base64>, bytes, truncated}`
— same one-shot dial+relay+close as net, but the broker first writes `inject` with `{{secret}}`
substituted from the vault (TLS if `tls`); the holder's request never contains the key, and
no op returns the raw value.

Errors are always `{"error": …, "violated": …?}` with 4xx — no silent clamping;
a denied call names the constraint it hit so the agent can decide to escalate.

## 6. CLI (owner-side, local)

```
capdel serve [--bind 127.0.0.1:4571]
capdel tunnel --relay https://pod…/capdel-relay --broker-id NAME   # dial out to the pod relay (§3.7)
capdel mint fs   --root PATH --ops list,read [--ttl 4h] [--name …]     → prints id + token
capdel mint exec --allow "git status" --allow "ls" --cwd-root PATH …   → prints id + token
capdel mint net  --allow "api.github.com:443" --allow "10.0.0.5:*" …   → prints id + token
capdel mint llm --models gpt-4o,glm-4.6 [--base-url …] [--max-tokens …]      → prints id + token (broker injects CAPDEL_LLM_KEY)
  # any mint may add [--closes-on EVENT …]: trusted events that auto-revoke the cap
capdel vault --name openai --allow api.openai.com:443 \
             --inject 'GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer {{secret}}\r\nConnection: close\r\n\r\n' \
             [--no-tls] [--no-pop] [--ttl 4h] [--max-bytes N] [--timeout S]   # reads the value from STDIN; vaults it; prints id + token (issue #19)
capdel event NAME           # fire a trusted event; closes every cap whose --closes-on lists it
capdel tree | capdel audit [--cap ID] | capdel requests
capdel approve REQ [--ttl 1h] | capdel deny REQ | capdel revoke CAP
```

State: `$CAPDEL_HOME` (default `~/.capdel`), 0700: `caps/*.json`, `requests/*.json`,
`audit.jsonl`, and `secrets/*.bin` + `secrets/master.key` (0600) for `secret`-type caps.
CLI talks to the same state dir directly (no HTTP needed for owner ops).

## 7. Related work

- **oauth3** — same worldview (delegate a scoped revocable capability, never hand
  over the credential) applied to *web accounts/sessions*; capdel is the same move
  applied to *local OS authority* (files, processes, outbound network). Deliberately
  standalone.
- **AAuth** — the closest protocol-level neighbor; see §7.1.
- **UCAN / Biscuit** — offline-attenuable token formats; capdel v0 keeps attenuation
  online (broker-checked) for a smaller TCB, and could adopt Biscuit as the token
  engine later without changing the model (per the 2026-07-09 delegation-landscape
  survey).
- **MCP** — orthogonal: MCP describes tools to a model at session start; capdel is
  the authority behind a tool and is discoverable mid-flight (§3.5). A thin MCP
  server wrapping `invoke` is an obvious v0.2 so harnesses that only speak MCP can
  join — **shipped as `mcp_server.py`** (wraps `describe`/`invoke`/`attenuate`/
  `escalate`/`poll_request`; see README §“MCP harnesses”).

### 7.1 AAuth findings (researched 2026-07-11)

**AAuth** ("Agent Auth") is by **Dick Hardt** — editor of OAuth 2.0 (RFC 6749),
co-author of OAuth 2.1. Site: https://www.aauth.dev/ · repo:
https://github.com/dickhardt/AAuth · IETF individual draft
`draft-hardt-oauth-aauth-protocol-09` (updated 2026-07-04, not yet WG-adopted).
His framing matches ours: agents "assemble toolchains dynamically at runtime …
making authorization decisions mid-task," and "OAuth is not a good fit for MCP."

Core mechanics: every client gets a self-assertable identity
(`aauth:local@domain` + published JWKS; self-hosted agents self-issue), and every
request is signed with HTTP Message Signatures (RFC 9421) — proof-of-possession
throughout, no bearer tokens. Four incremental access modes: identity-based →
resource-managed (the *resource* returns a 401 challenge with a `resource_token`
describing what access it needs — inverting OAuth's pre-registered-client model) →
PS-asserted (a "Person Server" represents the user and grants after consent) →
federated. Optional "missions": scoped authorization contexts spanning multiple
resources, re-checked at every step.

Where it lands against our requirements:

| Ours | AAuth |
|---|---|
| R2/R3 dynamic scope generation | **Partial-good**: scopes are free strings requested at runtime; the resource itself declares requirements. The exploratory "R3 Rich Resource Requests" doc (vocabulary-based, content-addressed requests in MCP/OpenAPI schemas) is the closest thing to our dynamic-scopes thesis. |
| R2 attenuation | **Absent.** No token-side narrowing (no UCAN/Biscuit-style derivation); narrowing means going back to the PS for a new token. This is capdel's core primitive and AAuth's clearest gap. |
| R1 delegation chains | **Shallow by design**: call-chaining (§10.1, `upstream_token`) and sub-agents (§10.2) exist, but "sub-agents MUST NOT request authorization directly" and depth is capped at one level — the parent signs everything. capdel's arbitrary-depth attenuation chain is out of scope for them. |
| R4 remote exec on owner's machine | **Not addressed.** Nearest: self-hosted agent provider + exploratory "AAuth Events" (async notify without public endpoints). Nothing runs anything *back on the user's device*. |
| R5 mid-task escalation | **Their signature strength.** Pending is a first-class state (202 + poll, §12.4); step-up re-challenge on an already-authorized request (§6.6.4); and a "clarification chat" (§7.3) — a markdown Q&A channel between the consenting user and the agent *during* the consent decision. Worth stealing for capdel's escalation flow (our `reason` string is the degenerate form). |

Implementations exist (TS reference SDK `aauth-dev/packages-js`; Christian Posta's
Python/Go libs, Keycloak extension, Person Server, and full demo with Agentgateway
as enforcement point — blog.christianposta.com). No TEE/attestation story anywhere.

**Position**: AAuth is HTTP-service-to-service agent auth with excellent
consent/escalation UX; capdel is local-authority brokering with attenuation as the
primitive. Complementary, not competing: capdel's broker could speak AAuth on the
wire (RFC 9421 request signing would replace bearer tokens — the v0.2 "DPoP-style"
item is exactly this), and AAuth's clarification-chat + 202-pending pattern is the
model for capdel escalation v0.2. What capdel has that AAuth doesn't: token-side
attenuation, arbitrary-depth chains, exec/fs authority (not just HTTP APIs), and
the reverse direction (remote agent → owner's machine).

## 8. v0.2+ roadmap

From the 2026-07-11 subagent trials (both passed 7/7; these are their UX notes):
denials should report *all* violated constraints, not short-circuit on the first;
the approved-escalation poll response should include the new cap's constraints and
expiry inline; escalate should return poll-interval guidance (`Retry-After`); the
`want` shape deserves a worked example in the cap self-description.


Pod relay app + `capdel tunnel` (§3.7) — the concrete R4 build: a Deno oauth3 app
that muxes remote HTTP to a laptop broker over a dial-out WSS, with the pod's own
scoped-token gate in front. DPoP-style holder-bound tokens (§4), promoted from
"tracked" to "needed" the moment tokens cross that relay — **now implemented** as HMAC-PoP
(`--pop` / `CAPDEL_POP=require`); the asymmetric Ed25519 slot (broker stores only a public
key, cannot forge for a holder) is reserved on the same framework. `net` capability
implementation (§3.1) beyond the spec — brokered CONNECT with per-connection audit.
Guard scripts attached at attenuation time (arbitrary predicates beyond
subset-shaped constraints — the "attach scripts that restrict" idea; needs its own
sandbox story). Notification hooks for escalations (Matrix). HTML read-only
dashboard. MCP wrapper. Resource quotas (CPU/mem/disk for exec; the "lend a friend's
agent limited resources" case). Signed audit.

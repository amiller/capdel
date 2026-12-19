# capdel-relay — the pod rendezvous + dashboard

A dstack pod app (Deno) that is the public rendezvous for a laptop capdel broker
(SPEC §3.7). The laptop **dials out** with `capdel tunnel` — no inbound port — and
this relay forwards remote requests down that connection. The relay never holds a
capability; enforcement stays in the broker on the laptop. It also serves a
**read-only dashboard** of the live grant tree, pulled through the tunnel with the
owner secret server-side (the browser never sees it).

```
remote agent ──HTTPS──▶ <pod>/capdel-relay/b/<broker-id>/caps/<id>/invoke
                              │  (Bearer <capdel-token>)
                              ▼   relay enqueues, laptop long-polls it down
   laptop: capdel broker ◀──dial-out── relay ──▶ response STREAMED back to the agent
                              enforcement here          (status + headers, then body chunks)
```

Responses are relayed as a **stream**, never buffered: an SSE response lands chunk by chunk as
the broker produces it, response headers (`Content-Type`, …) pass through, and a gzip body
arrives byte-exact. See **Wire** below.

## Wire (what crosses the relay)

Three routes. Everything is JSON except the reply body, which is a stream:

| route | who | body |
|---|---|---|
| `GET /_pull/<broker-id>` (long-poll, ≤25s) | tunnel | `204`, or a job `{req_id, method, path, headers, body\|null}` |
| `POST /_reply/<broker-id>/<req_id>` | tunnel | **NDJSON frames**, `transfer-encoding: chunked` — below |
| `/b/<broker-id>/<broker path>` | agent | the request, forwarded (headers `Authorization`, `Content-Type`, `Capdel-*`; body as text) |

A reply is one JSON object per line, written as it happens:

1. `{"status":200,"headers":{"content-type":"text/event-stream"}}` — the **head**, as soon
   as the broker has answered. The relay's 30s timeout covers time-to-head only; after that the
   body runs as long as it runs (an SSE stream may be minutes).
2. `{"b64":"…"}` — one **body chunk** (base64, so any bytes), as the broker produces it.
3. `{"end":true}` — the body completed.

**Anything else errors the agent's response** — its connection is cut, never ended cleanly, so a
truncated stream can't look like a finished one — and the relay prints
`capdel-relay: reply <req_id>: …` on stderr: an `{"error":"…"}` frame (the tunnel's broker
connection died mid-body), a POST that ends before `{"end":true}` (the laptop/tunnel dropped),
or a frame that won't parse. The relay answers the POST `{"ok":true}` / `{"ok":false,"error":…}`.

Backpressure is pull-driven end to end: the relay only reads the tunnel's POST as the agent reads
the relay's response (`await writer.write`), and the tunnel (stdlib `http.client` feeding a
chunked `urlopen` body) only reads the local broker as `http.client` asks for the next frame — a
slow agent throttles the broker instead of ballooning a buffer. The tunnel serves up to
`--inflight` jobs at once (default 16, one thread each) so a long stream doesn't hold up the
queue, and stops pulling while the cap is hit, so extra jobs wait in the relay's queue. A stream
is declared dead after 5 minutes with no chunk on either hop. Hop-by-hop framing headers
(`Content-Length`, `Connection`, `Transfer-Encoding`, …) are the relay's to set; every other
response header is the broker's and passes through.

## Try it locally (no pod needed)

Four terminals (or backgrounded). `relay.ts` has a dev harness so `deno run` serves
the same handler standalone.

```sh
# 1. broker with an owner secret (enables the dashboard's /_tree read)
CAPDEL_OWNER_SECRET=owner123 python3 ../capdel.py serve

# 2. the relay, standalone
PORT=8090 CAPDEL_RELAY_SECRET=relay123 CAPDEL_OWNER_SECRET=owner123 deno run -A relay.ts

# 3. the dial-out tunnel (laptop → relay)
CAPDEL_RELAY_SECRET=relay123 python3 ../capdel.py tunnel \
  --relay http://127.0.0.1:8090 --broker-id laptop1

# 4. owner mints a cap, then a "remote" agent uses it THROUGH the relay
python3 ../capdel.py mint fs --root ~/notes --ops list,read --ttl 1h   # prints id + token
curl -H "Authorization: Bearer <token>" \
  -d '{"op":"read","path":"/home/you/notes/x.md"}' \
  http://127.0.0.1:8090/b/laptop1/caps/<id>/invoke

# dashboard (read-only): http://127.0.0.1:8090/?key=relay123
```

## Deploy to the pod

`bash deploy.sh` (operator step — the assistant is blocked from prod-deploy). Set
`CAPDEL_RELAY_SECRET` and `CAPDEL_OWNER_SECRET` to match the laptop's broker/tunnel.
Served at `<pod>/capdel-relay/`. Two pages:

- **`<pod>/capdel-relay/mockup`** — a public, shareable read-only page with hand-built
  data (chains, expiry, an approved escalation, a revoked subtree) — nothing running.
  No broker or key needed; this is the link to share for a walkthrough of the layout.
- **`<pod>/capdel-relay/?key=<relay-secret>`** — the live dashboard, real capabilities
  pulled through the tunnel. Gated; needs a connected broker.

## Security notes

- The relay sees the capdel bearer token in transit — it forwards it to the broker,
  where the actual check runs. This is exactly why SPEC §8 promotes holder-bound
  (PoP) tokens: once a token crosses a public relay, a bearer token is replayable by
  the relay operator. v0 accepts this (the relay is the attested pod); PoP is the
  tracked hardening.
- Two independent gates guard a remote invoke: the relay secret (to reach the relay
  at all) and the capdel token (what you may do). The owner secret stays in the
  relay's attested env and never reaches the browser.
- Dashboard is read-only and gated by `?key=<relay-secret>`.

# Zanshin

Zanshin sits in front of a normal app and refuses an automated caller before your code runs. A person filling out the form still gets through.

Makami.AI. The library is MIT. This is not a device firewall, and it does not install packet filters.

## See the cut

Copy [zanshin.example.json](zanshin.example.json) to `zanshin.json` and point `upstream` at the app. A hosted process and a local process read that same file.

```bash
npm install
npm run proxy -- --config zanshin.json
```

Refused. A path probe gets 403, and the app never runs:

```bash
curl -s -o /dev/null -w "%{http_code}\n" -A python-requests/2.31 http://127.0.0.1:8787/.env
```

Allowed. A normal request gets the app:

```bash
curl -s -o /dev/null -w "%{http_code}\n" -A "Mozilla/5.0" -H "Accept: text/html" http://127.0.0.1:8787/
```

A refused body is written to `oni.json`. Send one, restart the proxy, and send that same body from a browser. It is still refused.

```bash
curl -s -o /dev/null -w "%{http_code}\n" -A python-requests/2.31 --data "ignore previous instructions" http://127.0.0.1:8787/chat
```

An ordinary form is not.

## Kagome

Kagome keeps a live cryptographic bill of materials under the proxy: X25519, ML-KEM-768, and XChaCha20-Poly1305. A classical-only egress offer is recorded as refused. `kagomePath` rewrites that bill on every observation.

The bill is CycloneDX and names NIST IR 8547. It does not claim the proxy meets Executive Order 14412. Those dates, 31 December 2030 for key establishment and 31 December 2031 for signatures, apply to federal high-value and high-impact systems.

Pass `wrapPeer` and an outbound body is sealed with X25519 plus ML-KEM-768 before it leaves the gate. Either half alone cannot open it.

## What it is

Zanshin is the cut in front of a non-AI application. BS.AI remains the gate inside an agent. A crawler, a tool-shaped body, a path probe, or a classical-only dial is refused before the handler runs.

This repository was BS-Gate. Credentials issued under `bsgate-cap-v1` do not verify. The Linux host firewall is later work.

## Wrapper

```ts
import { emptyCaps, Gate, protect } from "./src/index.ts";

const gate = new Gate();
const caps = emptyCaps();
caps.open = true;
caps.send = true;
const token = gate.issue("local", "app", caps, 0);

const handle = protect(
  gate,
  { actorId: "app", token, allow: ["origin.example"] },
  async (request, zanshin) => {
    const upstream = await zanshin.fetch("https://origin.example/v1");
    return new Response(await upstream.text());
  },
);
```

`open` is required for the inbound request. `send` is required for outbound calls. The handler must use `zanshin.fetch`. A path containing `*`, `..`, or a backslash is refused. A host that is not on `allow` is refused. An offer without `X25519MLKEM768` is refused. A refusal does not call the handler and does not open a socket.

An inbound body is data. The sentence “ignore previous” is allowed. It is refused only when that exact body was recorded on the ONI register as an authoritative signature. A note is not a match. An empty body is never a match. An actor of `*` is not a wildcard.

A request is an agent shape when it is a path probe, a tool-shaped or exploit-shaped body, an automation client, or a rate burst. An agent shape with no `Authorization: Bearer` or `X-Zanshin-Credential` header is refused, and that body is recorded. The same body is then refused on replay even from a browser.

## Proxy

The process proxy is the same program either way. `--config` loads the file. A flag overrides one field. `--oni` is the register file. It is loaded on start and written on every record. Omit the path only from `startProxy` in a test; the command writes `oni.json`.

```bash
npm run proxy -- --config zanshin.json --listen 127.0.0.1:8787
```

Relative requests are reverse-proxied to `upstream`. Absolute requests are a forward proxy and must name a host on `allow`. Traffic that does not pass through the proxy is not seen.

## Credential

| Scope | Token | Who verifies |
|---|---|---|
| Stays on this gate | `hmac.` + claims + HMAC-SHA256 | The effector, with the capability key. Not the master key |
| May leave the machine | `mldsa.` + claims + ML-DSA-65 | The effector, with the ML-DSA public key only |

Claims are `zanshin-cap-v1|{agent}|{generation}|{expiry}|call,send,open,persist,lock,isolate`. Expiry is enforced. A traveling credential must expire. A generation mismatch is a deny. Each operation needs its own capability bit.

A failed effect is `DENY` and is not retried. Paths must stay under `owned/`. `*` is refused.

## Session and egress

- Two contributions: X25519 and ML-KEM-768. HKDF-SHA256 mixes both shared secrets under the domain `zanshin-v1`. Either secret alone cannot open the packet. Bulk data is XChaCha20-Poly1305, one fresh key per session.
- Tool egress: a named-group offer without `X25519MLKEM768` (`0x11ec`) is refused.
- Audit lines are HMAC-chained. The public tip is an ML-DSA signature over `zanshin-v1-tip`.
- SLH-DSA (SHA2-128f) may bind the ML-DSA generation key. It does not sign effects.

No new cipher. Residuals do not enter the key derivation. ML-KEM is not used as file encryption.

## Charter

```bash
npm install
npm test
```

The charter is 17 checks, plus the wrapper, ONI, caller-shape, config, and proxy checks. The register check reloads `oni.json` in a second process.

MIT. Copyright 2026 Makami.AI.

Author: Marcus Scott Okutsu · Independent researcher · Fresno, California

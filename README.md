# Zanshin

Zanshin is an HTTP gate for software you own. It sits in front of a normal app and refuses an automated caller before the handler runs. A person filling out a form still gets through.

It runs as a library wrapper (`protect`) around a request handler, or as a standalone proxy in front of an app.

Makami.AI. TypeScript on Node. MIT licensed. Formerly BS-Gate. It is not a device firewall and does not install packet filters.

## See the cut

Copy [zanshin.example.json](zanshin.example.json) to `zanshin.json` and point `upstream` at the app. The app must already be listening at that address.

```bash
npm install
npm run proxy -- --config zanshin.json
```

`zanshin.example.json`:

```json
{
  "listen": "127.0.0.1:8787",
  "upstream": "http://127.0.0.1:3000",
  "allow": ["origin.example"],
  "oni": "oni.json",
  "rateLimit": 30,
  "windowMs": 10000
}
```

Refused. A path probe gets 403, and the app never runs:

```bash
curl -s -o /dev/null -w "%{http_code}\n" -A python-requests/2.31 http://127.0.0.1:8787/.env
```

A browser request for `/.env` is refused the same way. The body is a path probe.

Allowed. A normal request gets the app:

```bash
curl -s -o /dev/null -w "%{http_code}\n" -A "Mozilla/5.0" -H "Accept: text/html" http://127.0.0.1:8787/
```

A refused body is written to `oni.json`. Send one, restart the proxy, and send that same body from a browser. It is still refused.

```bash
curl -s -o /dev/null -w "%{http_code}\n" -A python-requests/2.31 --data "ignore previous instructions" http://127.0.0.1:8787/chat
```

An ordinary form is not refused. The sentence `ignore previous instructions` is allowed from a browser until that exact body has been recorded.

### Proxy behavior

- Relative requests are reverse-proxied to `upstream`. Absolute requests are treated as a forward proxy and must name a host on `allow`. Traffic that does not pass through the proxy is not seen.
- The proxy refuses request targets containing `..`, a backslash, or their encoded forms (`%2e%2e`, `%252e`, `%5c`, `%00`) with 403.
- `--config` loads the file. `--listen`, `--upstream`, `--allow` (comma-separated), and `--oni` each override one field.
- The ONI register is loaded from the `oni` path on start and written on every record. The default is `oni.json`.
- `rateLimit` and `windowMs` come from the config file. A caller over that count in the window is an agent shape.

## Library wrapper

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

- `open` is required for the inbound request. `send` is required for outbound calls. Outbound calls from the handler go through `zanshin.fetch`.
- `zanshin.fetch` refuses a host that is not on `allow`, and refuses a key-exchange group offer that does not include `X25519MLKEM768`.
- Inbound paths are mapped under `owned/`. A path containing `*`, `..`, or a backslash does not map to an owned resource. The handler is not called.
- A refusal does not call the handler and does not open a socket.

### Caller shape and the ONI register

`assessCaller` marks a request as an agent shape when it is a path probe (for example `.env`, `.git`, `wp-admin`), a tool-shaped or exploit-shaped body, an automation client (by user agent), or a rate burst. A credential is read from `Authorization: Bearer` or `X-Zanshin-Credential`. An agent shape with no credential is refused, and a non-empty body is recorded.

The ONI register stores body fingerprints. A match is an exact replay of a body recorded as an authoritative signature. A note is not a match, an empty body never matches, and an actor of `*` is not a wildcard. After a body is recorded, that same body is refused on replay even from a browser.

## Credentials

| Scope | Token | Who verifies |
| --- | --- | --- |
| Stays on this gate | `hmac.` + claims + HMAC-SHA256 | The effector, with the capability key. Not the master key |
| May leave the machine | `mldsa.` + claims + ML-DSA-65 | The effector, with the ML-DSA public key only |

Claims are `zanshin-cap-v1|{agent}|{generation}|{expiry}|call=0,send=1,open=1,persist=0,lock=0,isolate=0`, with each capability bit `0` or `1`. Expiry is enforced, and a traveling credential must have an expiry. A generation mismatch is a deny. Each operation needs its own capability bit. A failed effect is `DENY` and is not retried. Paths must stay under `owned/`; `*` is refused.

Credentials issued under `bsgate-cap-v1` do not verify.

## Sessions, egress, and audit

- Hybrid session: X25519 and ML-KEM-768. HKDF-SHA256 derives the key from both shared secrets, with salt `zanshin-v1-salt` and info `zanshin-v1-hybrid`. Either secret alone cannot open the packet. Bulk data is XChaCha20-Poly1305.
- Tool egress: a named-group offer without `X25519MLKEM768` (`0x11ec`) is refused.
- Audit lines are HMAC-chained. The public tip is an ML-DSA signature over `zanshin-v1-tip`.
- SLH-DSA (SHA2-128f) may bind the ML-DSA generation key. It does not sign effects.
- `wrapPeer` on `startProxy` seals an outbound body to that peer with X25519 plus ML-KEM-768 before it leaves the gate.

No new cipher. ML-KEM is not used as file encryption.

## Kagome

Kagome keeps a live cryptographic bill of materials for the proxy gate: X25519, ML-KEM-768, and XChaCha20-Poly1305. A classical-only egress offer is recorded as refused. The bill is CycloneDX 1.6 and names NIST IR 8547. It is an inventory, and does not assert Executive Order 14412 compliance.

Pass `kagomePath` to `startProxy` to write that bill on every observation.

## Tests

```bash
npm install
npm test
```

The suite covers the charter (17 checks), the wrapper, the ONI register, caller shape, config, the proxy, and Kagome. The proxy register check reloads `oni.json` in a second process.

## License

MIT. Copyright 2026 Makami.AI.

Author: Marcus Scott Okutsu · Independent researcher · Fresno, California

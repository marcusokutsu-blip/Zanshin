# Zanshin

Post-quantum gate for software you own. Makami.AI.

Zanshin is the remaining mind of Bohei-Shield: the cut that sits in front of an effect. The kernel decides. Shakujo, the effector, performs that effect once or the call is denied. A signature feed cannot allow a call.

This repository was BS-Gate. The claim grammar, hybrid domain, and audit tip now use the Zanshin prefixes below. Credentials issued under `bsgate-cap-v1` do not verify.

It is not a device firewall. It does not install packet filters, and it does not scan files against a vendor list. A program that never presents a credential is outside the gate.

Zanshin is the layer for a non-AI application facing an AI intruder. BS.AI remains the gate inside an agent. A crawler, a tool-shaped body, a path probe, or a classical-only dial is refused before the handler runs. An ordinary form is not. The Linux host firewall is later work.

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

A non-TypeScript app points at the process proxy. This is not a machine firewall. Traffic that does not pass through it is not seen.

```bash
npm run proxy -- --listen 127.0.0.1:8787 --upstream http://127.0.0.1:3000 --allow origin.example
```

Relative requests are reverse-proxied to `--upstream`. Absolute requests are a forward proxy and must name a host on `--allow`.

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

The charter is 17 checks, plus the wrapper, ONI, caller-shape, and proxy checks.

MIT. Copyright 2026 Makami.AI.

Author: Marcus Scott Okutsu · Independent researcher · Fresno, California

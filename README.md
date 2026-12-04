# BS-Gate

Post-quantum gate for software you own. Makami.AI.

Bohei-Shield stays the kernel. Shakujo stays the effector. This tree is the cut that drops the long inter-agent charter (lanes, sibling bus, hop cap, Minuteman) and keeps one allow bit in front of an effect.

It is not a firewall for devices or programs that never present a credential.

## Credential

| Scope | Token | Who verifies |
|---|---|---|
| Stays on this gate | `hmac.` + claims + HMAC-SHA256 | Effector, with the cap key. Not the master key |
| May leave the machine | `mldsa.` + claims + ML-DSA-65 | Effector, with the ML-DSA public key only |

Claims are `bsgate-cap-v1|{agent}|{generation}|{expiry}|call,send,open,persist,lock,isolate`. Expiry is enforced. A traveling credential must expire. Generation mismatch is a deny. Each operation needs its own cap bit.

A failed effect is `DENY` and is not retried. Paths must stay under `owned/`. `*` is refused.

## Session and egress

- Two gates: X25519 and ML-KEM-768, HKDF-SHA256 over both shared secrets, domain `bs-gate-v1`. Either secret alone cannot open the packet. Bulk data is XChaCha20-Poly1305, one fresh key per session.
- Tool egress: a named-group offer without `X25519MLKEM768` (`0x11ec`) is refused.
- Audit lines are HMAC-chained. The public tip is an ML-DSA signature.
- SLH-DSA (SHA2-128f) may bind the ML-DSA generation key. It does not sign effects.

No new cipher. Residuals do not enter the KDF. ML-KEM is not used as file encryption.

## Run the charter

```bash
npm install
node --experimental-strip-types --test src/gate.test.ts
```

The charter is 17 checks: forgery, expiry, caps, one-shot effector failure, generation, the hybrid split, egress, the audit tip, and the cold root.

MIT. Copyright 2026 Makami.AI.

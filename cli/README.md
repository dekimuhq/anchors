# @dekimuhq/anchors-cli

Offline / third-party verifier CLI for the **Anchored Receipts** family.

```
anchors verify <file...> [--json] [--trusted-keys <file>]
```

Routes any receipt to its family verifier by `claim_type` — no network, no
trust in the Dekimu SaaS. The signing key travels inside the receipt as the
`iss_key` fingerprint, so a third party can verify a receipt entirely offline.

## Install

```bash
npm i -g @dekimuhq/anchors-cli
```

## Usage

```bash
# Self-certifying: verify the signature against the receipt's embedded key.
# Exits 3 (signature holds, issuer NOT established), never 0.
anchors verify receipt.json

# Require a known issuer: exit 0 only if iss_key is bound to the receipt's iss.
anchors verify receipt.json --trusted-keys trusted.json

# Machine-readable output.
anchors verify *.json --json
```

Each file is a single receipt envelope **or** a JSON array of envelopes.

`--trusted-keys` takes a JSON array. Each entry binds a key to the issuer it may sign for:

```json
[
  { "key": "ed25519:0pQ…", "iss": "did:web:example.com" },
  { "key": "ed25519:Xy9…", "iss": "did:web:example.org" }
]
```

A receipt passes with exit 0 only when its `iss_key` matches an entry **and** that entry's `iss` equals the receipt's `iss` exactly. A key trusted for issuer A does not pass a receipt claiming issuer B (exit 1).

A bare fingerprint string (`"ed25519:0pQ…"`) is still accepted as a legacy, **unbound** entry: the key is known but not tied to an issuer, so the run exits 3, never 0. Any other entry shape exits 2.

**Migration (from 0.1.x):** rewrite each fingerprint as `{ "key": "<fingerprint>", "iss": "<issuer>" }`, and update scripts that gate on exit 0: self-certified receipts and legacy entries now exit 3.

### Verification modes

| Mode | Flag | What a PASS proves |
|------|------|--------------------|
| Self-certifying | _(default)_ | The receipt is internally consistent and signed by the key it **claims** — not who owns that key. Exit 3. |
| Trusted-keys | `--trusted-keys` | The above **and** the signing key is one you listed as trusted for the receipt's `iss`. Exit 0 only for bound entries. |

> Offline verification checks the signature, envelope structure, and body
> schema. It does **not** check Merkle inclusion against the transparency log
> (that needs the log) — use `verify.dekimu.com` for full log-anchored
> verification.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Every receipt valid and its key matched a trusted-keys entry bound to that receipt's `iss` |
| `1` | At least one receipt invalid or undispatched, its key not trusted, or a bound entry's issuer differs from `iss` |
| `2` | Usage error, a malformed trusted-keys entry, an unreadable / malformed input file, or an input file with no receipts |
| `3` | Every signature verifies, but at least one receipt was only self-certified or matched only an unbound legacy entry, so the issuer is not established |

Each receipt's line (and `--json` outcome, as `issuer_binding`) says `issuer=bound`, `unbound`, `self-certified`, `mismatch` or `untrusted`; `--json` also carries top-level `issuer_established`. "bound" means the receipt's key matches an entry in your trusted-keys file for that iss. The CLI does not check who controls that key or that issuer identifier; the file is your trust decision.

## Programmatic use

```ts
import { verifyAnchor, selfCertifyingResolveKey } from "@dekimuhq/anchors-cli";

const outcome = await verifyAnchor(receipt, { resolveKey: selfCertifyingResolveKey });
// { ok, claim_type, family, result }
```

`supportedClaimTypes()` lists every discriminator the CLI can route.

## License

Apache-2.0.

# @dekimuhq/did-web-resolver

`did:web` key resolver for the Anchored Receipts protocol family. Fetches
`/.well-known/dekimu-keys.json` from an issuer's domain and returns the
public key bytes matching an `iss_key` fingerprint.

## Install

```
npm install @dekimuhq/did-web-resolver
```

## Usage

```ts
import { resolveDidWebKey } from "@dekimuhq/did-web-resolver";

const pub = await resolveDidWebKey({
  iss: "did:web:competitor.com",
  iss_key: "ed25519:abc123...",
});
```

Returns `Uint8Array` (SPKI DER). Throws `DidWebResolveError` on fetch,
parse, no-matching-key, or out-of-validity-window failures.

## Convention

Issuers publish at `https://<domain>/.well-known/dekimu-keys.json`:

```json
{
  "version": 1,
  "keys": [{
    "iss_key": "ed25519:<base64url-fingerprint>",
    "public_key_der_base64": "<base64-of-SPKI-DER>",
    "valid_from": "2026-05-17T00:00:00Z",
    "valid_until": null
  }]
}
```

Multiple keys per issuer (rotation). `valid_until: null` = no expiry yet.

## Issuer trust

`verifyIssuerKey` resolves the key and, given a `trustedIssuers` source, decides whether the issuer is trusted. Accept a receipt as trusted only on `outcome === "valid_trusted"`; `matched_record` is also set on some `valid_untrusted` results.

- Pass the receipt's `claim_type`. The issuer's `families` must hold it, or its noun.
- A record's `list_valid_until` must not be in the past, unless `effectiveTime` proves the receipt existed before then. Never pass the receipt's own `iat`, `anchor.log_time` or `tsa.issued_at` without verifying the proof behind them. A custom source sets `list_valid_until` to a date, or `null` for a list with no expiry.
- A revocation applies whatever the scope or time.

`makeVerifyIssuerTrust` reads `claim_type` from the envelope. The ACR and ARR v1 verifiers reject only a revoked or unresolvable issuer and do not surface `valid_untrusted`.

## License

Apache-2.0.

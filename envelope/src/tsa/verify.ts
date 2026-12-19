/**
 * TSA response verifier — Phase B Task 10, path validation per GHSA-7g2r-pq22-cf34.
 *
 * Implements the trust-chain verification for a parsed RFC 3161 TimeStampResp:
 *   1. Status must be 0 (granted).
 *   2. TSTInfo.messageImprint must match the caller-supplied imprint.
 *   3. The CMS SignerInfo (RFC 5652 §5.4/§5.6) must verify: signedAttrs carry
 *      content-type id-ct-TSTInfo, a matching message-digest and an ESS
 *      signing-certificate attribute (RFC 3161 §2.4.1 / RFC 5816). The signer
 *      is the embedded cert matching BOTH the SignerInfo sid and the ESS
 *      certHash, and the signature must verify under that cert's key.
 *   4. A certificate path is built FROM that signer, each link verified under
 *      its issuer's key, every non-anchor issuer a CA, ending at a pinned
 *      trust anchor. An anchor merely present somewhere in the embedded set
 *      proves nothing; it must be where the signer's path terminates.
 *   5. The terminal anchor must not be expired at referenceTime and must
 *      advertise timeStamping in the catalog.
 *   6. The signer cert must carry exactly one extended key usage,
 *      id-kp-timeStamping, marked critical (RFC 3161 §2.3).
 *   7. Every cert on the path must be within its validity period at genTime.
 *   8. The TST genTime must be within driftToleranceSec of referenceTime.
 *
 * Not checked (residual): revocation (CRL/OCSP), name constraints and path
 * length constraints. Anchors are expected to be TSA roots pinned by hash.
 */

import { constants, createHash, verify as cryptoVerify, X509Certificate } from "node:crypto";
import { parseTimeStampResp } from "./response.ts";
import { readTLV, decodeOID, readInteger } from "./asn1.ts";
import type { SignerInfo } from "./types.ts";
import type { TrustAnchor } from "./anchors.ts";

// ── Types ─────────────────────────────────────────────────────────────────────

export type TsaReason =
  | "tsa_verified"
  | "tsa_unrecognised_anchor"
  | "tsa_imprint_mismatch"
  | "tsa_signature_invalid"
  | "tsa_signed_attrs_invalid"
  | "tsa_cms_signature_invalid"
  | "tsa_anchor_expired"
  | "tsa_anchor_not_timestamping"
  | "tsa_signer_not_timestamping"
  | "tsa_cert_not_valid"
  | "tsa_drift_exceeded"
  | "tsa_status_not_granted"
  | "tsa_malformed";

/**
 * Full TSA state surfaced on a verify result — a superset of `TsaReason` (the
 * outcomes of verifying a present TSA block) plus the no-block and per-event
 * mandate states:
 *   - `"tsa_absent"`      — receipt carries no TSA block.
 *   - `"tsa_required"`    — a MANDATORY mandate found no TSA block (hard fail).
 *     A MANDATORY mandate also hard-fails when a block is present but did
 *     not verify — with `reason: "tsa_unverified"` (timestamp not confirmed)
 *     — and `tsa_state` then keeps the real `TsaReason` (e.g.
 *     `"tsa_malformed"`) rather than this value.
 *   - `"tsa_recommended"` — a RECOMMENDED mandate found no TSA block (advisory).
 *
 * Mandate states are assigned by the shared pipeline's mandate steps (the
 * profile-keyed `tsa_mandate` and the body-keyed `body_tsa_mandate` hook
 * declared by ABR/AIR/AAR/ANR), which run after its TSA dispatch.
 */
export type TsaState =
  | "tsa_absent"
  | "tsa_required"
  | "tsa_recommended"
  | TsaReason;

export interface TsaVerifyResult {
  verified: boolean;
  reason: TsaReason;
  anchorName?: string;
  listed: boolean;
  genTime?: string;
  /**
   * TSA policy OID extracted from the parsed TSTInfo. Populated on every code
   * path past the `tsa_status_not_granted` early-return — i.e. wherever the
   * TST itself was successfully parsed, regardless of imprint/anchor/drift
   * outcome. Consumed by profile validators (e.g. ACR `esig.accept@qes`,
   * which requires the eIDAS BTSP policy OID `0.4.0.2023.1.1`).
   */
  policy_oid?: string;
}

export interface TsaVerifyOpts {
  anchors: TrustAnchor[];
  driftToleranceSec: number;
  referenceTime: Date;
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Verify a DER-encoded TimeStampResp against a caller-supplied imprint and
 * a set of trusted anchors. Returns a structured TsaVerifyResult — never throws.
 *
 * @param tsr     Raw DER bytes of the full TimeStampResp.
 * @param imprint The SHA-256 hash of the datum that was time-stamped.
 * @param opts    Anchors, drift tolerance, and reference clock.
 */
export function verifyTsa(
  tsr: Uint8Array,
  imprint: Uint8Array,
  opts: TsaVerifyOpts,
): TsaVerifyResult {
  // The `tsa` block is outside the envelope signature, so anyone can attach
  // bytes that do not parse (DER, X.509). That is a TSA outcome, not a
  // verifier crash: report it and leave the signature result alone.
  try {
    return verifyParsedTsa(tsr, imprint, opts);
  } catch {
    return { verified: false, reason: "tsa_malformed", listed: false };
  }
}

function verifyParsedTsa(
  tsr: Uint8Array,
  imprint: Uint8Array,
  opts: TsaVerifyOpts,
): TsaVerifyResult {
  const parsed = parseTimeStampResp(tsr);
  if (!parsed.granted) {
    return { verified: false, reason: "tsa_status_not_granted", listed: false };
  }

  // From here on, the TST was successfully parsed — surface its policy OID on
  // every return path. Profile validators (e.g. ACR `esig.accept@qes`) require
  // this regardless of whether the trust-chain check ultimately succeeded.
  const policyOid = parsed.tstInfo.policy;

  // Step 1 — imprint must match TSTInfo.messageImprint
  // `imprint` is already a SHA-256 hash (32 bytes); compare directly. Do NOT re-hash — plan body's template had a double-hash bug.
  if (Buffer.compare(Buffer.from(parsed.tstInfo.hashedMessage), Buffer.from(imprint)) !== 0) {
    return { verified: false, reason: "tsa_imprint_mismatch", listed: false, policy_oid: policyOid };
  }

  // Real TSA tokens embed 1–4 certs. The cap bounds the path search below
  // (each candidate link costs a signature check) on an unsigned, attacker-
  // supplied set.
  if (parsed.signerInfo.certChainDer.length > MAX_EMBEDDED_CERTS) {
    return { verified: false, reason: "tsa_malformed", listed: false, policy_oid: policyOid };
  }
  const certChain = parsed.signerInfo.certChainDer.map((d) => new X509Certificate(Buffer.from(d)));
  if (certChain.length === 0) {
    return { verified: false, reason: "tsa_unrecognised_anchor", listed: false, policy_oid: policyOid };
  }

  // Step 2 — CMS SignerInfo signature over the TSTInfo eContent (RFC 5652
  // §5.4/§5.6 + RFC 3161 §2.4.2). Identifies the signer cert; everything
  // below hangs off it. Without this, a genuine TSA cert chain paired with a
  // fabricated TSTInfo would verify true.
  const cms = verifyCmsSignerInfo(parsed.signerInfo, parsed.tstInfoDer, certChain);
  if (!cms.ok) {
    return { verified: false, reason: cms.reason, listed: false, policy_oid: policyOid };
  }
  const signer = cms.signer;

  // Step 3 — path from the signer to a pinned anchor. The anchor must be the
  // TERMINAL of the signer's own path: GHSA-7g2r-pq22-cf34 was an anchor
  // embedded at index 0 of a set it never issued, with the token signed by
  // an attacker key further down.
  const built = buildPathToAnchor(signer, certChain, opts.anchors);
  if (built === null) {
    return { verified: false, reason: "tsa_unrecognised_anchor", listed: false, policy_oid: policyOid };
  }
  const matchedAnchor = built.anchor;

  // Step 3a — anchor must not be expired. Written as !(>=) so an unparseable
  // valid_until or referenceTime (NaN) fails closed instead of passing.
  if (!(new Date(matchedAnchor.valid_until).getTime() >= opts.referenceTime.getTime())) {
    return {
      verified: false,
      reason: "tsa_anchor_expired",
      listed: matchedAnchor.eutl_listed,
      policy_oid: policyOid,
    };
  }

  // Step 3b — anchor must advertise timeStamping key usage
  if (!matchedAnchor.key_usage.includes("timeStamping")) {
    return {
      verified: false,
      reason: "tsa_anchor_not_timestamping",
      listed: matchedAnchor.eutl_listed,
      policy_oid: policyOid,
    };
  }

  // Step 4 — the signer cert itself must be a timestamping cert: exactly one
  // EKU purpose, id-kp-timeStamping, critical (RFC 3161 §2.3). The catalog's
  // `key_usage` above describes the anchor, never the signer.
  if (!hasSoleCriticalTimestampingEku(new Uint8Array(signer.raw))) {
    return {
      verified: false,
      reason: "tsa_signer_not_timestamping",
      listed: matchedAnchor.eutl_listed,
      policy_oid: policyOid,
    };
  }

  // Step 5 — every cert on the path must be valid at genTime. !(a && b) so
  // an unparseable date (NaN) fails closed.
  const gen = new Date(parsed.tstInfo.genTime);
  for (const cert of built.path) {
    // The Date getters, not `new Date(cert.validFrom)`: the string form loses
    // GeneralizedTime years 0000–0099 (0030 parses as 2030).
    const from = cert.validFromDate.getTime();
    const to = cert.validToDate.getTime();
    if (!(from <= gen.getTime() && gen.getTime() <= to)) {
      return {
        verified: false,
        reason: "tsa_cert_not_valid",
        listed: matchedAnchor.eutl_listed,
        genTime: parsed.tstInfo.genTime,
        policy_oid: policyOid,
      };
    }
  }

  // Step 6 — drift check between TST genTime and caller's reference clock
  const driftSec = Math.abs(gen.getTime() - opts.referenceTime.getTime()) / 1000;
  // !(<=) so a NaN drift (unparseable genTime or referenceTime) fails closed.
  if (!(driftSec <= opts.driftToleranceSec)) {
    return {
      verified: false,
      reason: "tsa_drift_exceeded",
      listed: matchedAnchor.eutl_listed,
      genTime: parsed.tstInfo.genTime,
      policy_oid: policyOid,
    };
  }

  return {
    verified: true,
    reason: "tsa_verified",
    anchorName: matchedAnchor.name,
    listed: matchedAnchor.eutl_listed,
    genTime: parsed.tstInfo.genTime,
    policy_oid: policyOid,
  };
}

// ── Certificate path (signer → pinned anchor) ────────────────────────────────

/** Longest path accepted, signer included. Real TSA paths are 2–3 certs. */
const MAX_PATH_LENGTH = 8;
/** Most certs a token may embed (see the cap in verifyParsedTsa). */
const MAX_EMBEDDED_CERTS = 16;

function certFingerprint(cert: X509Certificate): string {
  return "sha256:" + createHash("sha256").update(cert.raw).digest("hex");
}

/**
 * Build a path from `signer` up to a pinned anchor. Issuers come from the
 * embedded set and from the anchors' own catalog certs, so a token that
 * omits its root still validates against the pinned copy.
 *
 * A link `cur → issuer` holds only when OpenSSL's issuer check passes (names,
 * AKID/SKID, keyCertSign when keyUsage is present) AND `cur` verifies under
 * the issuer's key AND the issuer is a CA (basicConstraints CA:TRUE) or is
 * itself a pinned anchor. The path ends at the first cert whose DER hash is
 * pinned. Returns null when no such path exists.
 *
 * Breadth-first over a pool deduplicated by DER hash, with one visited set
 * for the whole search: each cert is expanded at most once, so the work is
 * bounded by pool² link checks. (A depth-first walk over every simple path was
 * exponential: ten same-name CA certs that all "issue" each other took 35 s.)
 * BFS returns the shortest path; if that one fails a later check (validity),
 * a longer valid one is not searched for. That fails closed.
 */
function buildPathToAnchor(
  signer: X509Certificate,
  embedded: X509Certificate[],
  anchors: TrustAnchor[],
): { path: X509Certificate[]; anchor: TrustAnchor } | null {
  const anchorFor = (cert: X509Certificate): TrustAnchor | undefined => {
    const fp = certFingerprint(cert);
    return anchors.find((a) => a.cert_sha256_der === fp);
  };
  const pool = new Map<string, X509Certificate>();
  for (const a of anchors) {
    try {
      const c = new X509Certificate(a.cert_pem);
      const fp = certFingerprint(c);
      // A catalog entry whose PEM does not match its own pin is not an anchor.
      if (fp === a.cert_sha256_der && !pool.has(fp)) pool.set(fp, c);
    } catch {
      // unparseable catalog PEM: skip, it can still match by embedded hash
    }
  }
  for (const c of embedded) {
    const fp = certFingerprint(c);
    if (!pool.has(fp)) pool.set(fp, c);
  }

  const visited = new Set<string>([certFingerprint(signer)]);
  const queue: X509Certificate[][] = [[signer]];
  for (let head = 0; head < queue.length; head++) {
    const path = queue[head]!;
    const cur = path[path.length - 1]!;
    const anchor = anchorFor(cur);
    if (anchor !== undefined) return { path, anchor };
    if (path.length >= MAX_PATH_LENGTH) continue;
    for (const [fp, issuer] of pool) {
      if (visited.has(fp)) continue;
      if (!issuer.ca && anchorFor(issuer) === undefined) continue;
      if (!cur.checkIssued(issuer)) continue;
      if (!cur.verify(issuer.publicKey)) continue;
      visited.add(fp);
      queue.push([...path, issuer]);
    }
  }
  return null;
}

const OID_EXT_KEY_USAGE = "2.5.29.37";
const OID_KP_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";

/**
 * True when the certificate carries exactly one extKeyUsage extension, marked
 * critical, whose only KeyPurposeId is id-kp-timeStamping (RFC 3161 §2.3; the
 * same rule OpenSSL applies for X509_PURPOSE_TIMESTAMP_SIGN).
 *
 *   TBSCertificate ::= SEQUENCE { ..., extensions [3] EXPLICIT Extensions OPTIONAL }
 *   Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
 */
function hasSoleCriticalTimestampingEku(certDer: Uint8Array): boolean {
  try {
    const cert = readTLV(certDer, 0);
    const tbs = readTLV(certDer, cert.contentStart);
    const tbsEnd = tbs.contentStart + tbs.length;
    let off = tbs.contentStart;
    let extsTlv: ReturnType<typeof readTLV> | undefined;
    while (off < tbsEnd) {
      const t = readTLV(certDer, off);
      if (t.tag === 0xa3) extsTlv = t;
      off = t.contentStart + t.length;
    }
    if (extsTlv === undefined) return false;
    const seq = readTLV(certDer, extsTlv.contentStart);
    const seqEnd = seq.contentStart + seq.length;
    let ekuCount = 0;
    let ok = false;
    off = seq.contentStart;
    while (off < seqEnd) {
      const ext = readTLV(certDer, off);
      const extEnd = ext.contentStart + ext.length;
      const idTlv = readTLV(certDer, ext.contentStart);
      const oid = decodeOID(certDer, idTlv.contentStart, idTlv.length);
      if (oid === OID_EXT_KEY_USAGE) {
        ekuCount++;
        let p = idTlv.contentStart + idTlv.length;
        let critical = false;
        const next = readTLV(certDer, p);
        if (next.tag === 0x01) {
          critical = next.length === 1 && certDer[next.contentStart] !== 0x00;
          p = next.contentStart + next.length;
        }
        const value = readTLV(certDer, p); // OCTET STRING wrapping SEQUENCE OF OID
        const purposes = readTLV(certDer, value.contentStart);
        const purposesEnd = purposes.contentStart + purposes.length;
        const oids: string[] = [];
        let q = purposes.contentStart;
        while (q < purposesEnd) {
          const o = readTLV(certDer, q);
          if (o.tag !== 0x06) return false;
          oids.push(decodeOID(certDer, o.contentStart, o.length));
          q = o.contentStart + o.length;
        }
        ok = critical && oids.length === 1 && oids[0] === OID_KP_TIMESTAMPING;
      }
      off = extEnd;
    }
    return ekuCount === 1 && ok;
  } catch {
    return false;
  }
}

// ── CMS SignerInfo signature verification (RFC 5652 §5.4/§5.6) ───────────────

const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
const OID_SIGNING_CERTIFICATE = "1.2.840.113549.1.9.16.2.12"; // ESS v1 (RFC 2634), SHA-1 certHash
const OID_SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47"; // ESS v2 (RFC 5035 / RFC 5816)
const OID_SHA256 = "2.16.840.1.101.3.4.2.1";

/** First ESSCertID of a signing-certificate attribute: which cert the TSA says it signed with. */
interface EssCertRef {
  hashName: string;
  certHash: Uint8Array;
}

/**
 * Parse the first ESSCertID (v1) / ESSCertIDv2 (v2) from an attribute value.
 *
 *   SigningCertificate   ::= SEQUENCE { certs SEQUENCE OF ESSCertID,   policies OPTIONAL }
 *   ESSCertID            ::= SEQUENCE { certHash OCTET STRING, issuerSerial OPTIONAL }
 *   SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, policies OPTIONAL }
 *   ESSCertIDv2          ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT sha256,
 *                                       certHash OCTET STRING, issuerSerial OPTIONAL }
 *
 * The first entry identifies the signer cert (RFC 2634 §5.4, RFC 5035 §3).
 * Returns null on any structural problem or an unknown hash algorithm.
 */
function parseEssCertRef(buf: Uint8Array, valueOffset: number, v2: boolean): EssCertRef | null {
  const sc = readTLV(buf, valueOffset);
  if (sc.tag !== 0x30) return null;
  const certs = readTLV(buf, sc.contentStart);
  if (certs.tag !== 0x30 || certs.length === 0) return null;
  const id = readTLV(buf, certs.contentStart);
  if (id.tag !== 0x30) return null;
  let off = id.contentStart;
  let hashName = v2 ? DIGEST_OID_TO_HASH[OID_SHA256]! : "sha1";
  let first = readTLV(buf, off);
  if (v2 && first.tag === 0x30) {
    const algOid = readTLV(buf, first.contentStart);
    if (algOid.tag !== 0x06) return null;
    const name = DIGEST_OID_TO_HASH[decodeOID(buf, algOid.contentStart, algOid.length)];
    if (name === undefined) return null;
    hashName = name;
    off = first.contentStart + first.length;
    first = readTLV(buf, off);
  }
  if (first.tag !== 0x04) return null;
  return { hashName, certHash: buf.subarray(first.contentStart, first.contentStart + first.length) };
}

/** CMS/X.509 digest-algorithm OID → node:crypto hash name. */
const DIGEST_OID_TO_HASH: Record<string, string> = {
  "1.3.14.3.2.26": "sha1",
  "2.16.840.1.101.3.4.2.4": "sha224",
  "2.16.840.1.101.3.4.2.1": "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512",
};

const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const OID_RSASSA_PSS = "1.2.840.113549.1.1.10";
const OID_ED25519 = "1.3.101.112";

/** signature-algorithm OIDs that pin their own hash (RSA PKCS#1 v1.5 / ECDSA). */
const SIG_OID_TO_HASH: Record<string, { hash: string; kind: "rsa" | "ecdsa" }> = {
  "1.2.840.113549.1.1.5": { hash: "sha1", kind: "rsa" },
  "1.2.840.113549.1.1.14": { hash: "sha224", kind: "rsa" },
  "1.2.840.113549.1.1.11": { hash: "sha256", kind: "rsa" },
  "1.2.840.113549.1.1.12": { hash: "sha384", kind: "rsa" },
  "1.2.840.113549.1.1.13": { hash: "sha512", kind: "rsa" },
  "1.2.840.10045.4.1": { hash: "sha1", kind: "ecdsa" },
  "1.2.840.10045.4.3.1": { hash: "sha224", kind: "ecdsa" },
  "1.2.840.10045.4.3.2": { hash: "sha256", kind: "ecdsa" },
  "1.2.840.10045.4.3.3": { hash: "sha384", kind: "ecdsa" },
  "1.2.840.10045.4.3.4": { hash: "sha512", kind: "ecdsa" },
};

/**
 * Extract issuer Name DER + serial from a raw X.509 certificate.
 *
 *   Certificate ::= SEQUENCE {
 *     tbsCertificate SEQUENCE {
 *       version [0] EXPLICIT OPTIONAL, serialNumber INTEGER,
 *       signature AlgorithmIdentifier, issuer Name, ... }, ... }
 */
function certIssuerAndSerial(certDer: Uint8Array): { issuerDer: Uint8Array; serial: bigint } {
  const cert = readTLV(certDer, 0);
  const tbs = readTLV(certDer, cert.contentStart);
  let off = tbs.contentStart;
  const first = readTLV(certDer, off);
  if (first.tag === 0xa0) {
    off = first.contentStart + first.length; // skip [0] version
  }
  const serial = readInteger(certDer, off);
  const serialTlv = readTLV(certDer, off);
  const sigAlgTlv = readTLV(certDer, serialTlv.contentStart + serialTlv.length);
  const issuerStart = sigAlgTlv.contentStart + sigAlgTlv.length;
  const issuerTlv = readTLV(certDer, issuerStart);
  return {
    issuerDer: certDer.subarray(issuerStart, issuerTlv.contentStart + issuerTlv.length),
    serial,
  };
}

/**
 * Validate the mandatory signed attributes:
 *   - content-type must be id-ct-TSTInfo (RFC 5652 §11.1),
 *   - message-digest must equal hash(TSTInfo eContent) under `hashName` (§11.2),
 *   - an ESS signing-certificate attribute, v1 or v2, must be present
 *     (RFC 3161 §2.4.1, RFC 5816). Each one present is returned so the caller
 *     can bind it to the signer cert.
 * Returns the ESS refs only when all three are present and well-formed and
 * the first two are correct; otherwise null.
 */
function checkSignedAttrs(
  signedAttrsDer: Uint8Array,
  tstInfoDer: Uint8Array,
  hashName: string,
): EssCertRef[] | null {
  const outer = readTLV(signedAttrsDer, 0);
  const end = outer.contentStart + outer.length;
  let off = outer.contentStart;
  let contentTypeOk = false;
  let messageDigestOk = false;
  let sawContentType = false;
  let sawMessageDigest = false;
  let sawEssV1 = false;
  let sawEssV2 = false;
  const ess: EssCertRef[] = [];

  while (off < end) {
    // Attribute ::= SEQUENCE { attrType OID, attrValues SET OF AttributeValue }
    const attr = readTLV(signedAttrsDer, off);
    if (attr.tag !== 0x30) return null;
    const typeTlv = readTLV(signedAttrsDer, attr.contentStart);
    if (typeTlv.tag !== 0x06) return null;
    const attrType = decodeOID(signedAttrsDer, typeTlv.contentStart, typeTlv.length);
    const valuesTlv = readTLV(signedAttrsDer, typeTlv.contentStart + typeTlv.length);
    if (valuesTlv.tag !== 0x31) return null;

    if (attrType === OID_CONTENT_TYPE) {
      if (sawContentType) return null; // RFC 5652 §5.3: only one instance
      sawContentType = true;
      const valueTlv = readTLV(signedAttrsDer, valuesTlv.contentStart);
      contentTypeOk =
        valueTlv.tag === 0x06 &&
        decodeOID(signedAttrsDer, valueTlv.contentStart, valueTlv.length) === OID_TST_INFO;
    } else if (attrType === OID_MESSAGE_DIGEST) {
      if (sawMessageDigest) return null;
      sawMessageDigest = true;
      const valueTlv = readTLV(signedAttrsDer, valuesTlv.contentStart);
      if (valueTlv.tag !== 0x04) return null;
      const claimed = signedAttrsDer.subarray(
        valueTlv.contentStart,
        valueTlv.contentStart + valueTlv.length,
      );
      const actual = createHash(hashName).update(tstInfoDer).digest();
      messageDigestOk = Buffer.compare(Buffer.from(claimed), actual) === 0;
    } else if (attrType === OID_SIGNING_CERTIFICATE || attrType === OID_SIGNING_CERTIFICATE_V2) {
      const v2 = attrType === OID_SIGNING_CERTIFICATE_V2;
      if (v2 ? sawEssV2 : sawEssV1) return null; // one instance of each
      if (v2) sawEssV2 = true;
      else sawEssV1 = true;
      const ref = parseEssCertRef(signedAttrsDer, valuesTlv.contentStart, v2);
      if (ref === null) return null;
      ess.push(ref);
    }

    off = attr.contentStart + attr.length;
  }

  return contentTypeOk && messageDigestOk && ess.length > 0 ? ess : null;
}

/**
 * Verify raw signature bytes against one certificate's public key, per the
 * SignerInfo signatureAlgorithm OID. node:crypto only.
 */
function verifySignatureBytes(
  cert: X509Certificate,
  signatureAlgOid: string,
  digestHash: string | undefined,
  data: Uint8Array,
  signature: Uint8Array,
): boolean {
  const pinned = SIG_OID_TO_HASH[signatureAlgOid];
  if (pinned !== undefined) {
    return cryptoVerify(pinned.hash, data, cert.publicKey, signature);
  }
  if (signatureAlgOid === OID_RSA_ENCRYPTION) {
    // Bare rsaEncryption: hash comes from the SignerInfo digestAlgorithm.
    if (digestHash === undefined) return false;
    return cryptoVerify(digestHash, data, cert.publicKey, signature);
  }
  if (signatureAlgOid === OID_RSASSA_PSS) {
    // RSASSA-PSS: hash from the SignerInfo digestAlgorithm; salt length
    // recovered from the signature (RSA_PSS_SALTLEN_AUTO).
    if (digestHash === undefined) return false;
    return cryptoVerify(
      digestHash,
      data,
      {
        key: cert.publicKey,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: constants.RSA_PSS_SALTLEN_AUTO,
      },
      signature,
    );
  }
  if (signatureAlgOid === OID_ED25519) {
    return cryptoVerify(null, data, cert.publicKey, signature);
  }
  return false; // unknown algorithm — fail closed
}

type CmsResult =
  | { ok: true; signer: X509Certificate }
  | { ok: false; reason: "tsa_signed_attrs_invalid" | "tsa_cms_signature_invalid" };

/**
 * Verify the CMS SignerInfo signature over the TSTInfo eContent and identify
 * the signer cert.
 *
 * Returns the signer on success, or the fail-closed reason:
 *   - `"tsa_signed_attrs_invalid"` — signedAttrs absent or malformed; the
 *     content-type / message-digest / ESS signing-certificate attributes
 *     missing or wrong; or the ESS attribute names a cert other than the one
 *     the sid selects.
 *   - `"tsa_cms_signature_invalid"` — no embedded cert matches the sid,
 *     algorithm unsupported, or the signature bytes do not verify.
 *
 * Signature input per RFC 5652 §5.4: the DER of SignedAttributes with the
 * IMPLICIT [0] tag byte replaced by EXPLICIT SET OF (0x31). signedAttrs are
 * mandatory here: the eContentType is id-ct-TSTInfo, not id-data (§5.3).
 *
 * Signer cert selection: `issuerAndSerialNumber` is matched against each
 * chain cert's issuer DER + serial; for `subjectKeyIdentifier` every chain
 * cert is a candidate. Candidates are then narrowed to the certs every ESS
 * certHash names. The sid and the cert set are NOT covered by the signature;
 * the ESS attribute is, which is what makes the signer identity binding.
 */
function verifyCmsSignerInfo(
  signerInfo: SignerInfo,
  tstInfoDer: Uint8Array,
  certChain: X509Certificate[],
): CmsResult {
  try {
    const digestHash = DIGEST_OID_TO_HASH[signerInfo.digestAlg];

    // Signed bytes per RFC 5652 §5.4
    if (signerInfo.signedAttrsDer === undefined || digestHash === undefined) {
      return { ok: false, reason: "tsa_signed_attrs_invalid" };
    }
    const ess = checkSignedAttrs(signerInfo.signedAttrsDer, tstInfoDer, digestHash);
    if (ess === null) return { ok: false, reason: "tsa_signed_attrs_invalid" };
    const signedBytes = Uint8Array.from(signerInfo.signedAttrsDer);
    signedBytes[0] = 0x31; // IMPLICIT [0] → EXPLICIT SET OF

    // Candidate signer certs
    let candidates: X509Certificate[];
    if (signerInfo.sid.kind === "issuerAndSerialNumber") {
      const { issuerDer, serial } = signerInfo.sid;
      candidates = certChain.filter((cert) => {
        try {
          const info = certIssuerAndSerial(new Uint8Array(cert.raw));
          return (
            info.serial === serial &&
            Buffer.compare(Buffer.from(info.issuerDer), Buffer.from(issuerDer)) === 0
          );
        } catch {
          return false;
        }
      });
    } else {
      candidates = certChain;
    }
    if (candidates.length === 0) return { ok: false, reason: "tsa_cms_signature_invalid" };

    // ESS binding: the signed signing-certificate attribute must name the cert.
    const named = candidates.filter((cert) =>
      ess.every(
        (ref) =>
          Buffer.compare(createHash(ref.hashName).update(cert.raw).digest(), Buffer.from(ref.certHash)) === 0,
      ),
    );
    if (named.length === 0) return { ok: false, reason: "tsa_signed_attrs_invalid" };

    for (const cert of named) {
      if (
        verifySignatureBytes(
          cert,
          signerInfo.signatureAlg,
          digestHash,
          signedBytes,
          signerInfo.signature,
        )
      ) {
        return { ok: true, signer: cert };
      }
    }
    return { ok: false, reason: "tsa_cms_signature_invalid" };
  } catch {
    return { ok: false, reason: "tsa_cms_signature_invalid" }; // any parse/verify throw — fail closed
  }
}

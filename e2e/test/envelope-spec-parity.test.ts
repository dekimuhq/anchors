/**
 * Parity between the public spec (anchors-spec, cloned as a sibling) and the
 * envelope implementation: the top-level field table, the policy-field matrix,
 * and the canonicalization known-answer vector.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import {
  CLAIM_TYPES,
  canonicalize,
  preSigCanonical,
  rejectUnknownFields,
  validatePolicyFields,
} from "@dekimuhq/anchors-envelope";
import type { Envelope } from "@dekimuhq/anchors-envelope";

const REPO = path.resolve(import.meta.dirname, "../..");
const SPEC = path.resolve(REPO, "../anchors-spec");

const read = (file: string): string => fs.readFileSync(file, "utf8");
const stripComments = (src: string): string =>
  src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");

interface SpecRow {
  presence: string;
  signature: string;
}

/** Rows of the "Top-level fields" table, keyed by field name. */
function specTable(): Map<string, SpecRow> {
  const page = read(path.join(SPEC, "envelope/README.md"));
  const section = page.split("#### Top-level fields")[1]?.split("\n####")[0];
  assert.ok(section, "envelope/README.md has no 'Top-level fields' section");
  const rows = new Map<string, SpecRow>();
  for (const line of section.split("\n")) {
    const cells = line.split(/(?<!\\)\|/).map((c) => c.trim());
    const name = /^`(\w+)`$/.exec(cells[1] ?? "")?.[1];
    if (!name) continue;
    assert.ok(!rows.has(name), `duplicate spec row: ${name}`);
    rows.set(name, { presence: cells[3] ?? "", signature: cells[4] ?? "" });
  }
  return rows;
}

/** Field names the implementation accepts (the set itself is not exported). */
function implFields(): string[] {
  const src = stripComments(read(path.join(REPO, "envelope/src/envelope.ts")));
  const list = /ALLOWED_TOP_LEVEL = new Set<string>\(\[([\s\S]*?)\]\)/.exec(src)?.[1];
  assert.ok(list, "ALLOWED_TOP_LEVEL not found in envelope.ts");
  return [...list.matchAll(/"(\w+)"/g)].map((m) => m[1]!);
}

/** `name` → "optional" | "required", from the `Envelope` interface. */
function implPresence(): Map<string, string> {
  const src = stripComments(read(path.join(REPO, "envelope/src/envelope-types.ts")));
  const body = /export interface Envelope \{([\s\S]*?)\n\}/.exec(src)?.[1];
  assert.ok(body, "Envelope interface not found");
  return new Map(
    [...body.matchAll(/^ {2}(\w+)(\??):/gm)].map((m) => [m[1]!, m[2] ? "optional" : "required"] as const),
  );
}

/** What `preSigCanonical` does to a field that carries a value. */
function signatureHandling(field: string): string {
  const out = JSON.parse(preSigCanonical({ [field]: "x" } as unknown as Envelope));
  if (!(field in out)) return "excluded";
  return out[field] === null ? "zeroed" : "signed";
}

test("spec field table lists exactly the fields the implementation accepts", () => {
  const spec = [...specTable().keys()].sort();
  assert.deepStrictEqual(spec, implFields().sort());
  assert.deepStrictEqual(spec, [...implPresence().keys()].sort());
  for (const field of spec) {
    assert.strictEqual(rejectUnknownFields({ [field]: null }), null, field);
  }
  assert.strictEqual(rejectUnknownFields({ field_root: null }), "unknown_field:field_root");
});

test("spec field table states presence and signature handling correctly", () => {
  const presence = implPresence();
  for (const [field, row] of specTable()) {
    assert.strictEqual(row.presence, presence.get(field), `presence of ${field}`);
    assert.strictEqual(row.signature, signatureHandling(field), `signature handling of ${field}`);
  }
});

/** How the implementation treats the policy triple for one claim type. */
function policyRule(claim_type: Envelope["claim_type"]): string {
  const check = (policy_hash: string | null): boolean =>
    validatePolicyFields({
      claim_type,
      policy_uri: policy_hash && "https://example.com/p",
      policy_hash,
      policy_version: policy_hash && "1",
    }).ok;
  if (!check(null)) return "all three required";
  if (!check("sha256:00")) return "forbidden";
  return claim_type === "ar.batch.v1" ? "not checked" : "optional";
}

test("spec policy-field matrix matches the implementation", () => {
  const page = read(path.join(SPEC, "envelope/README.md"));
  const section = page.split("#### Policy fields")[1]?.split("\n####")[0];
  assert.ok(section, "envelope/README.md has no 'Policy fields' section");
  const spec = new Map<string, string>();
  for (const line of section.split("\n")) {
    const [, rule = "", types = ""] = line.split("|").map((c) => c.trim());
    for (const m of types.matchAll(/`(ar\.[a-z_]+\.v\d+)`/g)) {
      assert.ok(!spec.has(m[1]!), `listed twice: ${m[1]}`);
      spec.set(m[1]!, rule);
    }
  }
  assert.deepStrictEqual([...spec.keys()].sort(), [...CLAIM_TYPES].sort());
  for (const claimType of CLAIM_TYPES) {
    const rule = policyRule(claimType);
    assert.ok(spec.get(claimType)!.startsWith(rule), `${claimType}: spec "${spec.get(claimType)}", impl "${rule}"`);
  }
});

test("known-answer vector 06: canonicalization", () => {
  const { input, expected } = JSON.parse(
    read(path.join(SPEC, "security/test-vectors/06-jcs-canonicalization.json")),
  );
  const canonical = canonicalize(input);
  assert.strictEqual(canonical, expected.canonical_string);
  assert.strictEqual(
    `sha256:${crypto.createHash("sha256").update(canonical, "utf8").digest("hex")}`,
    expected.sha256,
  );
});

#!/usr/bin/env node
/**
 * `anchors verify` — offline / third-party verifier CLI for Anchored Receipts.
 *
 * Reads one or more receipt JSON files (each a single envelope OR a JSON array
 * of envelopes), routes every receipt to its family verifier by `claim_type`,
 * and reports a per-receipt verdict. No network, no trust in the Dekimu SaaS:
 * by default the issuer key is taken from the receipt's embedded `iss_key`
 * (self-certifying) and the run exits 3, not 0: the signature holds but the
 * issuer is not established. Pass `--trusted-keys <file>` (a JSON array of
 * `{ "key": "ed25519:<base64url>", "iss": "<issuer>" }` entries; bare
 * fingerprint strings are accepted but unbound) to require a known issuer.
 *
 * The work is split so it is testable without spawning a process:
 *   - `runCli(argv, deps)` is pure-ish — `deps.readFile` is injected and it
 *     returns `{ exitCode, stdout, stderr }` instead of writing/exiting.
 *   - The `#!` entry at the bottom wires real fs + process and runs it.
 *
 * Exit codes: 0 = every receipt valid and its key bound to its `iss` · 1 = at
 * least one invalid/undispatched/untrusted/issuer-mismatch · 2 = usage error or
 * unreadable/invalid input file · 3 = every signature valid but at least one
 * receipt only self-certified or matched an unbound legacy entry.
 */

import { realpathSync } from "node:fs";
import { readFile as fsReadFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import type { FamilyVerifyOptions } from "@dekimuhq/anchors-envelope";
import {
  verifyAnchor,
  supportedClaimTypes,
  type AnchorVerifyOutcome,
} from "./dispatch.ts";
import {
  selfCertifyingResolveKey,
  makeTrustedKeysResolveKey,
} from "./resolve-key.ts";

/** How (whether) a receipt's issuer was established. */
export type IssuerBinding =
  | "bound" // key matched a trusted-keys entry bound to this receipt's `iss`
  | "unbound" // key matched only a legacy string entry (no issuer binding)
  | "self-certified" // no --trusted-keys; embedded iss_key only
  | "mismatch" // key is trusted, but only for a different issuer
  | "untrusted"; // key not in the trusted-keys file

export interface CliOutcome extends AnchorVerifyOutcome {
  issuer_binding: IssuerBinding;
}

interface TrustedEntries {
  /** key -> set of issuers it is bound to. */
  bound: ReadonlyMap<string, ReadonlySet<string>>;
  /** Legacy bare-fingerprint entries (accepted, never yield exit 0). */
  legacy: ReadonlySet<string>;
}

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface CliDeps {
  /** Read a UTF-8 file. Throws on missing/unreadable file. */
  readFile: (path: string) => Promise<string>;
}

interface ParsedArgs {
  files: string[];
  json: boolean;
  trustedKeysFile: string | null;
  help: boolean;
}

const USAGE = `anchors verify — offline verifier for Anchored Receipts

Usage:
  anchors verify <file...> [--json] [--trusted-keys <file>]

Options:
  --json                  Emit machine-readable JSON instead of human lines.
  --trusted-keys <file>   JSON array of { "key": "ed25519:<base64url>", "iss": "<issuer>" }
                          entries binding a key to an issuer. Receipts signed by
                          any other key, or claiming another iss, fail. A bare
                          fingerprint string is accepted but unbound (exit 3).
                          Omit for self-certifying mode (embedded iss_key, exit 3).
  -h, --help              Show this help.

Each file is a single receipt envelope or a JSON array of envelopes.
Exit: 0 all valid + issuer bound · 1 any invalid/untrusted · 2 usage/IO error ·
      3 all signatures valid but issuer not established (self-certified/unbound).`;

function parseArgs(argv: readonly string[]): ParsedArgs | { error: string } {
  const files: string[] = [];
  let json = false;
  let trustedKeysFile: string | null = null;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;
    if (arg === "--json") json = true;
    else if (arg === "-h" || arg === "--help") help = true;
    else if (arg === "--trusted-keys") {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("-")) {
        return { error: "--trusted-keys requires a file path" };
      }
      trustedKeysFile = next;
      i++;
    } else if (arg.startsWith("-")) {
      return { error: `unknown option: ${arg}` };
    } else {
      files.push(arg);
    }
  }
  return { files, json, trustedKeysFile, help };
}

/** Parse a receipts file into a list of envelopes (single object or array). */
function parseReceipts(raw: string): unknown[] {
  const parsed: unknown = JSON.parse(raw);
  return Array.isArray(parsed) ? parsed : [parsed];
}

function loadTrustedEntries(raw: string): TrustedEntries {
  const parsed: unknown = JSON.parse(raw);
  const shapeErr = (): Error =>
    new Error(
      'trusted-keys file must be a JSON array of fingerprint strings or { "key": "<fingerprint>", "iss": "<issuer>" } objects'
    );
  if (!Array.isArray(parsed)) throw shapeErr();
  const bound = new Map<string, Set<string>>();
  const legacy = new Set<string>();
  for (const entry of parsed as unknown[]) {
    if (typeof entry === "string" && entry.length > 0) {
      legacy.add(entry);
      continue;
    }
    if (typeof entry === "object" && entry !== null && !Array.isArray(entry)) {
      const { key, iss, ...extra } = entry as Record<string, unknown>;
      if (
        typeof key === "string" && key.length > 0 &&
        typeof iss === "string" && iss.length > 0 &&
        Object.keys(extra).length === 0
      ) {
        const set = bound.get(key) ?? new Set<string>();
        set.add(iss);
        bound.set(key, set);
        continue;
      }
    }
    throw shapeErr();
  }
  return { bound, legacy };
}

function readStr(envelope: unknown, field: "iss" | "iss_key"): string | null {
  if (typeof envelope !== "object" || envelope === null) return null;
  const v = (envelope as Record<string, unknown>)[field];
  return typeof v === "string" && v.length > 0 ? v : null;
}

function classifyTrusted(t: TrustedEntries, receipt: unknown): IssuerBinding {
  const key = readStr(receipt, "iss_key");
  if (key === null) return "untrusted";
  const issuers = t.bound.get(key);
  const iss = readStr(receipt, "iss");
  if (issuers !== undefined && iss !== null && issuers.has(iss)) return "bound";
  if (t.legacy.has(key)) return "unbound";
  if (issuers !== undefined) return "mismatch";
  return "untrusted";
}

interface FileReport {
  file: string;
  outcomes: CliOutcome[];
}

function humanLine(
  file: string,
  index: number,
  total: number,
  o: CliOutcome
): string {
  const mark = o.ok ? "PASS" : "FAIL";
  const label = total > 1 ? `${file}[${index}]` : file;
  const fam = o.family ?? "?";
  const ct = o.claim_type ?? "(no claim_type)";
  const reason = o.ok
    ? ""
    : `  reason=${o.result?.reason ?? o.reason ?? "unknown"}`;
  return `${mark}  ${label}  ${fam}  ${ct}${reason}  issuer=${o.issuer_binding}`;
}

export async function runCli(
  argv: readonly string[],
  deps: CliDeps
): Promise<CliResult> {
  // Peel the subcommand. `verify` is the only command today; a bare
  // `--help`/`-h` (or no args) prints usage.
  const [command, ...rest] = argv;
  if (command === undefined || command === "-h" || command === "--help") {
    return {
      exitCode: command === undefined ? 2 : 0,
      stdout: command === undefined ? "" : `${USAGE}\n`,
      stderr: command === undefined ? `error: no command\n\n${USAGE}\n` : "",
    };
  }
  if (command !== "verify") {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `error: unknown command "${command}"\n\n${USAGE}\n`,
    };
  }

  const parsed = parseArgs(rest);
  if ("error" in parsed) {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `error: ${parsed.error}\n\n${USAGE}\n`,
    };
  }
  if (parsed.help) {
    return { exitCode: 0, stdout: `${USAGE}\n`, stderr: "" };
  }
  if (parsed.files.length === 0) {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `error: no input files\n\n${USAGE}\n`,
    };
  }

  // Build the issuer-key resolver (self-certifying or allowlist).
  let resolveKey: FamilyVerifyOptions["resolveKey"];
  let trusted: TrustedEntries | null = null;
  if (parsed.trustedKeysFile !== null) {
    try {
      trusted = loadTrustedEntries(
        await deps.readFile(parsed.trustedKeysFile)
      );
    } catch (err) {
      return {
        exitCode: 2,
        stdout: "",
        stderr: `error: cannot read --trusted-keys ${
          parsed.trustedKeysFile
        }: ${errMsg(err)}\n`,
      };
    }
    // Resolve any listed key (bound or legacy); the per-receipt issuer check
    // happens in classifyTrusted below.
    resolveKey = makeTrustedKeysResolveKey(
      new Set([...trusted.bound.keys(), ...trusted.legacy])
    );
  } else {
    resolveKey = selfCertifyingResolveKey;
  }
  const opts: FamilyVerifyOptions = { resolveKey };

  const reports: FileReport[] = [];
  for (const file of parsed.files) {
    let receipts: unknown[];
    try {
      receipts = parseReceipts(await deps.readFile(file));
    } catch (err) {
      return {
        exitCode: 2,
        stdout: "",
        stderr: `error: cannot read ${file}: ${errMsg(err)}\n`,
      };
    }
    // `[]` would make every all-receipts check below vacuously true and exit 0
    // having verified nothing; a script gating on exit 0 would accept it.
    if (receipts.length === 0) {
      return {
        exitCode: 2,
        stdout: "",
        stderr: `error: ${file} contains no receipts\n`,
      };
    }
    const outcomes: CliOutcome[] = [];
    for (const receipt of receipts) {
      const binding: IssuerBinding =
        trusted === null ? "self-certified" : classifyTrusted(trusted, receipt);
      const outcome = await verifyAnchor(receipt, {
        ...opts,
        // A key trusted only for a different issuer must not verify.
        resolveKey:
          binding === "mismatch" ? () => null : opts.resolveKey,
      });
      outcomes.push({ ...outcome, issuer_binding: binding });
    }
    reports.push({ file, outcomes });
  }

  const allOk = reports.every((r) => r.outcomes.every((o) => o.ok));
  const allBound = reports.every((r) =>
    r.outcomes.every((o) => o.issuer_binding === "bound")
  );
  // 1 = something failed; 3 = all signatures hold but an issuer is not
  // established (self-certified / unbound); 0 only when every key is bound.
  const exitCode = !allOk ? 1 : allBound ? 0 : 3;

  if (parsed.json) {
    const payload = {
      ok: allOk,
      issuer_established: allOk && allBound,
      mode:
        parsed.trustedKeysFile !== null ? "trusted-keys" : "self-certifying",
      files: reports,
    };
    return {
      exitCode,
      stdout: `${JSON.stringify(payload, null, 2)}\n`,
      stderr: "",
    };
  }

  const lines: string[] = [];
  if (parsed.trustedKeysFile === null) {
    lines.push(
      "mode: self-certifying (embedded iss_key — proves signature, NOT issuer identity; valid receipts exit 3)"
    );
  } else {
    lines.push(`mode: trusted-keys (${parsed.trustedKeysFile})`);
  }
  for (const r of reports) {
    r.outcomes.forEach((o, i) =>
      lines.push(humanLine(r.file, i, r.outcomes.length, o))
    );
  }
  return { exitCode, stdout: `${lines.join("\n")}\n`, stderr: "" };
}

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

// Re-exported for callers embedding the CLI surface.
export { supportedClaimTypes };

// ── Executable entry ──────────────────────────────────────────────────────────
// Compared by realpath: installed as a bin, argv[1] is the node_modules/.bin
// SYMLINK while import.meta.url is the real dist/cli.js, so a URL equality check
// is false and `npx @dekimuhq/anchors-cli …` exits 0 having done nothing.
function isEntryPoint(): boolean {
  const invokedPath = process.argv[1];
  if (invokedPath === undefined) return false;
  try {
    return realpathSync(invokedPath) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}
const isMain = isEntryPoint();

if (isMain) {
  runCli(process.argv.slice(2), { readFile: (p) => fsReadFile(p, "utf8") })
    .then((r) => {
      if (r.stdout) process.stdout.write(r.stdout);
      if (r.stderr) process.stderr.write(r.stderr);
      process.exit(r.exitCode);
    })
    .catch((err) => {
      process.stderr.write(`fatal: ${errMsg(err)}\n`);
      process.exit(2);
    });
}

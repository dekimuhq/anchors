/**
 * CLI surface tests — `runCli` with injected file reads (no process spawn).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { runCli } from "../src/cli.ts";
import { mintAsrReceipt, fakeReadFile, KP } from "./_helpers.ts";
import { base64UrlEncode } from "@dekimuhq/anchors-envelope";

test("verify: self-certified valid receipt -> exit 3 (issuer not established), PASS line", async () => {
  const receipt = await mintAsrReceipt();
  const deps = { readFile: fakeReadFile({ "r.json": JSON.stringify(receipt) }) };
  const r = await runCli(["verify", "r.json"], deps);
  assert.equal(r.exitCode, 3);
  assert.match(r.stdout, /PASS/);
  assert.match(r.stdout, /issuer=self-certified/);
  assert.match(r.stdout, /ASR/);
  assert.match(r.stdout, /self-certifying/);
});

test("verify: tampered receipt -> exit 1, FAIL line", async () => {
  const receipt = await mintAsrReceipt();
  const tampered = { ...receipt, subject: "sha256:" + "0".repeat(64) };
  const deps = { readFile: fakeReadFile({ "r.json": JSON.stringify(tampered) }) };
  const r = await runCli(["verify", "r.json"], deps);
  assert.equal(r.exitCode, 1);
  assert.match(r.stdout, /FAIL/);
});

test("verify: array of receipts -> per-receipt lines", async () => {
  const receipt = await mintAsrReceipt();
  const deps = { readFile: fakeReadFile({ "r.json": JSON.stringify([receipt, receipt]) }) };
  const r = await runCli(["verify", "r.json"], deps);
  assert.equal(r.exitCode, 3);
  assert.equal((r.stdout.match(/PASS/g) ?? []).length, 2);
  assert.match(r.stdout, /r\.json\[0\]/);
});

test("verify: --json emits structured outcome", async () => {
  const receipt = await mintAsrReceipt();
  const deps = { readFile: fakeReadFile({ "r.json": JSON.stringify(receipt) }) };
  const r = await runCli(["verify", "r.json", "--json"], deps);
  assert.equal(r.exitCode, 3);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.issuer_established, false);
  assert.equal(parsed.files[0].outcomes[0].issuer_binding, "self-certified");
  assert.equal(parsed.mode, "self-certifying");
  assert.equal(parsed.files[0].outcomes[0].family, "ASR");
});

const FP = `ed25519:${base64UrlEncode(KP.publicKey)}`;
const ISS = "did:web:test.example.com";

async function runTrusted(trusted: unknown, receipt?: Record<string, unknown>, extra: string[] = []) {
  const rcpt = receipt ?? (await mintAsrReceipt());
  const deps = {
    readFile: fakeReadFile({
      "r.json": JSON.stringify(rcpt),
      "keys.json": JSON.stringify(trusted),
    }),
  };
  return runCli(["verify", "r.json", "--trusted-keys", "keys.json", ...extra], deps);
}

test("verify: bound key with matching iss -> exit 0", async () => {
  const r = await runTrusted([{ key: FP, iss: ISS }]);
  assert.equal(r.exitCode, 0);
  assert.match(r.stdout, /trusted-keys/);
  assert.match(r.stdout, /issuer=bound/);
  const j = JSON.parse((await runTrusted([{ key: FP, iss: ISS }], undefined, ["--json"])).stdout);
  assert.equal(j.issuer_established, true);
  assert.equal(j.files[0].outcomes[0].issuer_binding, "bound");
});

test("verify: bound key but receipt claims a different iss -> exit 1", async () => {
  const r = await runTrusted([{ key: FP, iss: "did:web:dekimu.com:autonomy" }]);
  assert.equal(r.exitCode, 1);
  assert.match(r.stdout, /FAIL/);
  assert.match(r.stdout, /issuer=mismatch/);
});

test("verify: legacy string entry -> exit 3 (unbound)", async () => {
  const r = await runTrusted([FP]);
  assert.equal(r.exitCode, 3);
  assert.match(r.stdout, /PASS/);
  assert.match(r.stdout, /issuer=unbound/);
});

test("verify: unrelated bound key -> exit 1 (untrusted)", async () => {
  const other = `ed25519:${base64UrlEncode(new Uint8Array(32))}`;
  const r = await runTrusted([{ key: other, iss: ISS }]);
  assert.equal(r.exitCode, 1);
  assert.match(r.stdout, /issuer=untrusted/);
});

test("verify: malformed trusted-keys entries -> exit 2", async () => {
  for (const bad of [
    [42],
    [{ key: FP }],
    [{ iss: ISS }],
    [{ key: FP, iss: ISS, extra: 1 }],
    [{ key: FP, iss: "" }],
    [[FP]],
    { key: FP, iss: ISS },
  ]) {
    const r = await runTrusted(bad);
    assert.equal(r.exitCode, 2, JSON.stringify(bad));
    assert.match(r.stderr, /trusted-keys/);
  }
});

test("verify: tampered receipt with bound key -> exit 1", async () => {
  const receipt = await mintAsrReceipt();
  const tampered = { ...receipt, subject: "sha256:" + "0".repeat(64) };
  const r = await runTrusted([{ key: FP, iss: ISS }], tampered);
  assert.equal(r.exitCode, 1);
});

test("verify: --trusted-keys rejects an unlisted issuer", async () => {
  const receipt = await mintAsrReceipt();
  const other = `ed25519:${base64UrlEncode(new Uint8Array(32))}`;
  const deps = {
    readFile: fakeReadFile({
      "r.json": JSON.stringify(receipt),
      "keys.json": JSON.stringify([other]),
    }),
  };
  const r = await runCli(["verify", "r.json", "--trusted-keys", "keys.json"], deps);
  assert.equal(r.exitCode, 1);
});

test("verify: empty receipt array -> exit 2, never a vacuous pass", async () => {
  const receipt = await mintAsrReceipt();
  const deps = {
    readFile: fakeReadFile({
      "empty.json": "[]",
      "r.json": JSON.stringify(receipt),
      "keys.json": JSON.stringify([{ key: receipt.iss_key, iss: receipt.iss }]),
    }),
  };
  for (const argv of [
    ["verify", "empty.json"],
    ["verify", "empty.json", "--json"],
    ["verify", "empty.json", "--trusted-keys", "keys.json"],
    // A good bound receipt next to an empty file must not pass either.
    ["verify", "r.json", "empty.json", "--trusted-keys", "keys.json"],
  ]) {
    const r = await runCli(argv, deps);
    assert.equal(r.exitCode, 2, argv.join(" "));
    assert.match(r.stderr, /contains no receipts/);
  }
});

test("verify: missing file -> exit 2", async () => {
  const deps = { readFile: fakeReadFile({}) };
  const r = await runCli(["verify", "nope.json"], deps);
  assert.equal(r.exitCode, 2);
  assert.match(r.stderr, /cannot read/);
});

test("no command -> exit 2, usage", async () => {
  const r = await runCli([], { readFile: fakeReadFile({}) });
  assert.equal(r.exitCode, 2);
  assert.match(r.stderr, /no command/);
});

test("unknown command -> exit 2", async () => {
  const r = await runCli(["frobnicate"], { readFile: fakeReadFile({}) });
  assert.equal(r.exitCode, 2);
  assert.match(r.stderr, /unknown command/);
});

test("--help -> exit 0, usage on stdout", async () => {
  const r = await runCli(["--help"], { readFile: fakeReadFile({}) });
  assert.equal(r.exitCode, 0);
  assert.match(r.stdout, /Usage:/);
});

test("verify with no files -> exit 2", async () => {
  const r = await runCli(["verify"], { readFile: fakeReadFile({}) });
  assert.equal(r.exitCode, 2);
  assert.match(r.stderr, /no input files/);
});

#!/usr/bin/env bash
# Fixture builder for the verifyTsa certificate-path tests (GHSA-7g2r-pq22-cf34).
#
# Run once from the repository root:  bash envelope/test/tsa/fixtures/_forge.sh
# Needs: openssl ≥ 3.0, node ≥ 24. Keys live only in a temp dir and are
# deleted on exit; only tokens and the test root certificate are written.
#
# Writes envelope/test/tsa/fixtures/forged/:
#   imprint.bin           32-byte SHA-256 imprint every token below stamps
#   root-index0.tsr       attack: [FreeTSA root, Y, Z], signed by attacker Z, where Y
#                         carries the FreeTSA root's public key and is signed by Z.
#                         Pinned anchor = the real FreeTSA root. No FreeTSA key used.
#   test-root.pem         self-signed test CA (CA:TRUE) used as a test-only anchor
#   ok-leaf-only.tsr      leaf (critical EKU timeStamping) under test root; root NOT embedded
#   ok-with-root.tsr      same leaf; chain [leaf, root]
#   no-eku.tsr            leaf without any EKU; chain [leaf, root]
#   eku-not-critical.tsr  leaf with non-critical EKU timeStamping; chain [leaf, root]
#   eku-extra.tsr         leaf with critical EKU timeStamping + serverAuth; chain [leaf, root]
#   nonca-intermediate.tsr  root -> intermediate (CA:FALSE) -> leaf; chain [leaf, int, root]
#   expired-leaf.tsr      leaf valid 2020-01-01..2021-01-01 (not valid at genTime); chain [leaf, root]
#   ess-swapped.tsr       ok-with-root.tsr with the signer cert replaced by a second cert
#                         for the same key, same issuer + serial (so sid still matches),
#                         different subject: the ESS signingCertificate names the original
#   ca-loop.tsr           path-search DoS (adversarial review of the fix): leaf under 10
#                         self-signed same-name CA certs sharing one key, so every CA
#                         "issues" every other one; no anchor. Must fail fast.
#   too-many-certs.tsr    ok leaf + 17 copies of the test root embedded (over the cap of 16)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/forged"
ROOT_JSON="$HERE/../../../data/freetsa-trust-anchor.json"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$OUT"
cd "$T"

# Same deterministic input as freetsa-sample: SHA-256 of 32 zero bytes.
head -c 32 /dev/zero | openssl dgst -sha256 -binary > imprint.bin
IMPRINT_HEX="$(xxd -p -c 64 imprint.bin)"
cp imprint.bin "$OUT/imprint.bin"

cat > ts.cnf <<'EOF'
[ tsa ]
default_tsa = tsa_config1
[ tsa_config1 ]
serial = ./tsaserial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
EOF
echo 01 > tsaserial

ec_key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }
query() { openssl ts -query -digest "$IMPRINT_HEX" -sha256 -cert -out q.tsq; }
reply() { # $1 signer cert, $2 signer key, $3 out, [$4 extra chain file]
  local chain=()
  [ -n "${4:-}" ] && chain=(-chain "$4")
  openssl ts -reply -config ts.cnf -queryfile q.tsq -signer "$1" -inkey "$2" "${chain[@]}" -out "$3" 2>/dev/null
}
query

# ── Attack: pinned root embedded at index 0 of a chain it did not issue ──────
node -e 'const p=require(process.argv[1]).anchors[0].cert_pem;process.stdout.write(p.endsWith("\n")?p:p+"\n")' "$ROOT_JSON" > freetsa-root.pem
ec_key z.key
openssl req -x509 -new -key z.key -out z.pem -days 30 -subj "/CN=Attacker TSA" \
  -addext "extendedKeyUsage=critical,timeStamping" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
openssl x509 -in freetsa-root.pem -pubkey -noout > root-pub.pem
ec_key t.key
openssl req -new -key t.key -out y.csr -subj "/CN=Y" 2>/dev/null
openssl x509 -req -in y.csr -CA z.pem -CAkey z.key -set_serial 7 -days 30 -force_pubkey root-pub.pem -out y.pem 2>/dev/null
cat freetsa-root.pem y.pem > attack-chain.pem
reply z.pem z.key natural.tsr attack-chain.pem
# Reorder the SignedData certificate set to root ‖ Y ‖ Z. The set is not covered
# by the CMS signature, so the token stays signature-valid.
node - natural.tsr "$OUT/root-index0.tsr" freetsa-root.pem y.pem z.pem <<'EOF'
const fs = require("node:fs");
const { X509Certificate } = require("node:crypto");
const [src, dst, ...pems] = process.argv.slice(2);
const buf = fs.readFileSync(src);
const ders = pems.map((p) => new X509Certificate(fs.readFileSync(p)).raw);
const offs = ders.map((d) => buf.indexOf(d));
if (offs.some((o) => o < 0)) throw new Error("cert not found in token");
const start = Math.min(...offs);
const total = ders.reduce((n, d) => n + d.length, 0);
const sorted = [...offs].sort((a, b) => a - b);
let pos = start;
for (const o of sorted) { if (o !== pos) throw new Error("certs not contiguous"); pos += ders[offs.indexOf(o)].length; }
Buffer.concat(ders).copy(buf, start, 0, total); // order = argv order: root, Y, Z
fs.writeFileSync(dst, buf);
EOF

# ── Test CA ──────────────────────────────────────────────────────────────────
ec_key root.key
openssl req -x509 -new -key root.key -out root.pem -days 7300 -subj "/CN=Anchors Test TSA Root" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
cp root.pem "$OUT/test-root.pem"

leaf() { # $1 name, $2 key, $3 extfile-content, [$4 issuer cert] [$5 issuer key] [$6 serial] [$7 CN]
  local ca="${4:-root.pem}" cakey="${5:-root.key}" serial="${6:-$RANDOM}" cn="${7:-Test TSA $1}"
  printf '%s\n' "$3" > "$1.ext"
  openssl req -new -key "$2" -out "$1.csr" -subj "/CN=$cn" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA "$ca" -CAkey "$cakey" -set_serial "$serial" -days 3650 \
    -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
EKU_OK=$'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\nextendedKeyUsage=critical,timeStamping'

ec_key ok.key
leaf ok ok.key "$EKU_OK" root.pem root.key 4242 "Test TSA ok"
reply ok.pem ok.key "$OUT/ok-leaf-only.tsr"
reply ok.pem ok.key "$OUT/ok-with-root.tsr" root.pem

# `openssl ts -reply` refuses a signer without a sole, critical timeStamping EKU,
# so these three re-sign ok-with-root's TSTInfo with `openssl cms -sign -cades`
# (signed attrs: content-type id-ct-TSTInfo, message-digest, ESS
# signingCertificateV2) and wrap the token as a granted TimeStampResp.
REPO="$HERE/../../../.."
node --experimental-strip-types -e '
  const fs = require("node:fs");
  const { parseTimeStampResp } = require(process.argv[1]);
  const p = parseTimeStampResp(new Uint8Array(fs.readFileSync(process.argv[2])));
  fs.writeFileSync(process.argv[3], p.tstInfoDer);
' "$REPO/envelope/src/tsa/response.ts" "$OUT/ok-with-root.tsr" tstinfo.der
cms_reply() { # $1 signer cert, $2 signer key, $3 out
  openssl cms -sign -binary -nodetach -cades -md sha256 -outform DER \
    -econtent_type 1.2.840.113549.1.9.16.1.4 -in tstinfo.der \
    -signer "$1" -inkey "$2" -certfile root.pem -out token.der
  node -e '
    const fs = require("node:fs");
    const tok = fs.readFileSync(process.argv[1]);
    const len = (n) => n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
    const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), len(body.length), body]);
    const status = tlv(0x30, Buffer.from([0x02, 0x01, 0x00])); // PKIStatusInfo { granted }
    fs.writeFileSync(process.argv[2], tlv(0x30, Buffer.concat([status, tok])));
  ' token.der "$3"
}

ec_key noeku.key
leaf noeku noeku.key $'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature'
cms_reply noeku.pem noeku.key "$OUT/no-eku.tsr"

ec_key noncrit.key
leaf noncrit noncrit.key $'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=timeStamping'
cms_reply noncrit.pem noncrit.key "$OUT/eku-not-critical.tsr"

ec_key extra.key
leaf extra extra.key $'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=critical,timeStamping,serverAuth'
cms_reply extra.pem extra.key "$OUT/eku-extra.tsr"

# Control for the cms_reply path itself: the GOOD leaf through the same path
# must verify, so a failure on the three above is the EKU and nothing else.
cms_reply ok.pem ok.key "$OUT/ok-cms.tsr"

ec_key int.key
leaf int int.key $'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyCertSign'
ec_key under.key
leaf under under.key "$EKU_OK" int.pem int.key
cat int.pem root.pem > int-chain.pem
reply under.pem under.key "$OUT/nonca-intermediate.tsr" int-chain.pem

# Expired leaf: `openssl ca` is the 3.0 way to set explicit validity dates.
ec_key exp.key
mkdir -p ca/newcerts && : > ca/index.txt && echo 1000 > ca/serial
cat > ca.cnf <<'EOF'
[ ca ]
default_ca = test
[ test ]
dir = ./ca
database = $dir/index.txt
new_certs_dir = $dir/newcerts
serial = $dir/serial
default_md = sha256
policy = any
unique_subject = no
copy_extensions = none
[ any ]
commonName = supplied
[ ext ]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = critical,timeStamping
EOF
openssl req -new -key exp.key -out exp.csr -subj "/CN=Test TSA expired" 2>/dev/null
openssl ca -batch -config ca.cnf -cert root.pem -keyfile root.key -in exp.csr -out exp.pem \
  -startdate 20200101000000Z -enddate 20210101000000Z -extensions ext -notext 2>/dev/null
reply exp.pem exp.key "$OUT/expired-leaf.tsr" root.pem

# ESS swap: a second cert for ok.key, same issuer + serial (4242) so the
# SignerInfo sid still matches, different subject. Retry until the DER length
# equals the original so the in-place swap keeps every outer length valid.
for i in $(seq 1 200); do
  leaf okx ok.key "$EKU_OK" root.pem root.key 4242 "Test TSA OK"
  a=$(openssl x509 -in ok.pem -outform DER | wc -c); b=$(openssl x509 -in okx.pem -outform DER | wc -c)
  [ "$a" = "$b" ] && break
done
node - "$OUT/ok-with-root.tsr" "$OUT/ess-swapped.tsr" ok.pem okx.pem <<'EOF'
const fs = require("node:fs");
const { X509Certificate } = require("node:crypto");
const [src, dst, a, b] = process.argv.slice(2);
const buf = fs.readFileSync(src);
const da = new X509Certificate(fs.readFileSync(a)).raw;
const db = new X509Certificate(fs.readFileSync(b)).raw;
if (da.length !== db.length) throw new Error("length mismatch; rerun");
const off = buf.indexOf(da);
if (off < 0) throw new Error("signer cert not found");
db.copy(buf, off);
fs.writeFileSync(dst, buf);
EOF

# ── Path-search DoS: 10 mutually-issuing same-name CAs, no anchor ────────────
cat > loop.cnf <<'EOF2'
[req]
distinguished_name=dn
x509_extensions=v3
prompt=no
[dn]
CN=Loop CA
[v3]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
EOF2
ec_key loopca.key
ec_key looptsa.key
: > loop-cas.pem
for i in $(seq 1 10); do
  openssl req -x509 -new -config loop.cnf -key loopca.key -set_serial $((1000 + i)) -days 3650 -out loopca$i.pem 2>/dev/null
  cat loopca$i.pem >> loop-cas.pem
done
leaf looptsa looptsa.key "$EKU_OK" loopca1.pem loopca.key 77 "Loop TSA"
reply looptsa.pem looptsa.key "$OUT/ca-loop.tsr" loop-cas.pem

# ── Over the embedded-cert cap ────────────────────────────────────────────────
: > many.pem
for i in $(seq 1 17); do cat root.pem >> many.pem; done
reply ok.pem ok.key "$OUT/too-many-certs.tsr" many.pem

ls -l "$OUT"

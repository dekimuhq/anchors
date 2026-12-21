#!/usr/bin/env bash
# Fixture builder for the pinned-checkpoint time-stamp tests in effective-time.test.ts.
# Run from transparency/anchors-transparency:  bash test/fixtures/pin-tsa/_forge.sh
# Needs openssl >= 3.0 and node >= 24. Keys live in a temp dir and are deleted on exit.
#
#   body.tsr       token over SHA-256 of the checkpoint body of the test tree (origin "L", size 5)
#   body-later.tsr the same imprint stamped about two seconds later
#   test-root.pem  the self-signed test CA the token chains to
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PKG="$HERE/../../.."
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

IMPRINT_HEX="$(cd "$PKG" && node --experimental-strip-types -e '
  const { createHash } = require("node:crypto");
  const { merkleRoot } = require("./src/tree.ts");
  const { leafHash } = require("./src/leaf.ts");
  const leaves = Array.from({ length: 5 }, (_, i) => Buffer.from(leafHash({ claim_type: "ar.consent.v1", n: i }).slice(7), "hex"));
  const body = `L\n5\n${merkleRoot(leaves).toString("base64")}\n`;
  process.stdout.write(createHash("sha256").update(body).digest("hex"));
')"
cd "$T"

cat > ts.cnf <<'CNF'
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
CNF
echo 01 > tsaserial

ec_key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }
ec_key root.key
openssl req -x509 -new -key root.key -out root.pem -days 7300 -subj "/CN=Anchors Pin Test TSA Root" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
ec_key leaf.key
openssl req -new -key leaf.key -out leaf.csr -subj "/CN=Anchors Pin Test TSA" 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\nextendedKeyUsage=critical,timeStamping\n' > leaf.ext
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -set_serial 4242 -days 3650 -extfile leaf.ext -out leaf.pem 2>/dev/null

openssl ts -query -digest "$IMPRINT_HEX" -sha256 -cert -out q.tsq 2>/dev/null
openssl ts -reply -config ts.cnf -queryfile q.tsq -signer leaf.pem -inkey leaf.key -chain root.pem -out "$HERE/body.tsr" 2>/dev/null
sleep 2
openssl ts -reply -config ts.cnf -queryfile q.tsq -signer leaf.pem -inkey leaf.key -chain root.pem -out "$HERE/body-later.tsr" 2>/dev/null
cp root.pem "$HERE/test-root.pem"
ls -l "$HERE"

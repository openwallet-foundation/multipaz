# AP2 interoperability check

`DelegateAp2InteropTest` answers AP2 delegation requests through a real OpenID4VP
presentment and writes each response to `build/ap2-interop/<scenario>.json`.
`verify_ap2_interop.py` runs every one through the verifier in AP2's own Python SDK
(`ap2.sdk.sdjwt.chain.verify_chain`), so "AP2's SDK verifies our responses" can be
re-run by anyone.

Every response must contain exactly one delegation hop and a non-empty list of
mandates. The script verifies the whole chain with the external SDK, checks the
hop's nonce and audience, recomputes the transaction hashes from the original
base64url transaction data, and compares the verified mandates with both the
request and the mandates supplied to consent. It checks their count and order.

The checkout schema ties `checkout_hash` to the exact serialized checkout JWT
and the carrying SD-JWT's `_sd_alg`, with SHA-256 as the default. The AP2 v0.2.0
checkout verifier compares an externally supplied expected hash. This script
computes that hash independently. The JVM verifies a SHA-384 checkout end to end.
The Python fixture checks its hashes and expects the pinned SDK to reject it
with `Invalid hash algorithm`, because `sd-jwt` 0.10.4 only accepts SHA-256.
The transaction-data hash and the disclosure digest are negotiated separately.
Requests targeting the pinned Python SDK should offer SHA-256.

The script exits nonzero on any failure. Its shape and transaction-hash unit
tests run without the AP2 SDK:

```bash
python3 -m unittest discover -s multipaz-utopia/scripts
```

This Python check is run by hand; no workflow invokes it. Running the Gradle
test generates the response files but does not run the external AP2 verifier.

```bash
# 1. Write the responses.
./gradlew :multipaz-utopia:jvmTest --tests '*DelegateAp2InteropTest' -Pdisable.web.targets=true

# 2. Check them against AP2 v0.2.0 (commit b4587ac1d055888a73b4b21750973cffba961793),
#    the release the schemas in src/jvmTest/resources/ap2-schemas come from.
git clone --depth 1 --branch v0.2.0 https://github.com/google-agentic-commerce/AP2.git /tmp/AP2
python3 -m venv /tmp/ap2-venv
/tmp/ap2-venv/bin/pip install cryptography==46.0.5 jwcrypto==1.5.6 pydantic==2.12.5 sd-jwt==0.10.4
PYTHONPATH=/tmp/AP2/code/sdk/python /tmp/ap2-venv/bin/python \
    multipaz-utopia/scripts/verify_ap2_interop.py multipaz-utopia/build/ap2-interop
```

The versions are those AP2 pins in its `pyproject.toml`.

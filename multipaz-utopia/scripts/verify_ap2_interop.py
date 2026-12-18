#!/usr/bin/env python3
"""Verifies the responses written by DelegateAp2InteropTest with AP2's own Python SDK.

`DelegateAp2InteropTest` answers AP2 delegation requests through a real OpenID4VP
presentment and writes each response to `multipaz-utopia/build/ap2-interop/<scenario>.json`.
This script feeds every one to the SDK's `verify_chain`, the verifier a merchant or an agent
runs, and checks that the mandates it resolves are the ones that were requested.

Usage (see the README next to this script):

    PYTHONPATH=<AP2>/code/sdk/python python3 verify_ap2_interop.py [build/ap2-interop]

Needs `cryptography`, `jwcrypto`, `pydantic` and `sd-jwt` (AP2's SDK dependencies). Exits
non-zero if any scenario fails, so it can gate a CI job.
"""

import base64
import hashlib
import json
import pathlib
import sys

COMPACT_JWT_PARTS = 3


def canonical_segment(segment: str, index: int, total: int) -> str:
    """Restores the trailing `~` that splitting on `~~` strips (as ap2.sdk.mandate does)."""
    if index == total - 1 or segment.endswith('~'):
        return segment
    if len(segment.rsplit('~', 1)[-1].split('.')) == COMPACT_JWT_PARTS:
        return segment
    return segment + '~'


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def resolve(value, disclosures: dict[str, list]):
    """Replaces RFC 9901 digests with what their disclosures reveal, as a verifier does."""
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, dict) and list(item) == ['...']:
                out.append(resolve(disclosures[item['...']][1], disclosures))
            else:
                out.append(resolve(item, disclosures))
        return out
    if isinstance(value, dict):
        out = {k: resolve(v, disclosures) for k, v in value.items() if k != '_sd'}
        for digest in value.get('_sd', []):
            _salt, name, revealed = disclosures[digest]
            out[name] = resolve(revealed, disclosures)
        return out
    return value


def decode_json(encoded: str):
    return json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))


def read_scenario(scenario: dict):
    """Checks the shape before passing the tokens to the external SDK."""
    segments = scenario['vp_token'].split('~~')
    if len(segments) != 2 or not all(segments):
        raise ValueError('AP2 delegation must contain exactly one hop')
    if not scenario['mandates']:
        raise ValueError('AP2 request must contain at least one mandate')
    compact_hop = segments[1].split('~', 1)[0]
    parts = compact_hop.split('.')
    if len(parts) != COMPACT_JWT_PARTS:
        raise ValueError('AP2 hop must contain a compact KB-SD-JWT')
    return segments, decode_json(parts[1])


def digest(algorithm: str, encoded: str) -> str:
    return b64url(hashlib.new(algorithm, encoded.encode('ascii')).digest())


def transaction_binding_problems(scenario: dict, hop: dict) -> list[str]:
    """Independently negotiates and hashes the original base64url transaction data."""
    encoded = scenario['transaction_data']
    if not encoded or any(not isinstance(item, str) or not item for item in encoded):
        raise ValueError('Expected non-empty encoded transaction data')
    offers = [decode_json(item).get('transaction_data_hashes_alg') for item in encoded]
    preferred = next((offer for offer in offers if offer is not None), None)
    accepted = [offer if offer is not None else ['sha-256'] for offer in offers]
    selection = None
    if preferred is not None:
        selection = next((alg for alg in preferred if all(alg in offer for offer in accepted)), None)
        if selection is None:
            raise ValueError('No common transaction-data hash algorithm')
    problems = []
    if hop.get('transaction_data_hashes_alg') != selection or (
        selection is None and 'transaction_data_hashes_alg' in hop
    ):
        problems.append('Incorrect transaction_data_hashes_alg')
    expected = [digest(selection or 'sha-256', item) for item in encoded]
    if hop.get('transaction_data_hashes') != expected:
        problems.append('Incorrect transaction_data_hashes')
    return problems


def verify(scenario: dict) -> list[str]:
    """Returns discrepancies in one fixture's binding, mandates, or expected SDK result."""
    from jwcrypto.jwk import JWK

    from ap2.sdk.sdjwt import chain
    from ap2.sdk.sdjwt.common import parse_token

    segments, hop = read_scenario(scenario)
    tokens = [
        parse_token(canonical_segment(segment, i, len(segments)))
        for i, segment in enumerate(segments)
    ]
    issuer_key = JWK(**scenario['issuer_jwk'])
    problems = transaction_binding_problems(scenario, hop)
    # The SDK checks nonce and audience only on a terminal hop.
    for claim, expected in (('nonce', scenario['expected_nonce']), ('aud', scenario['expected_aud'])):
        if hop.get(claim) != expected:
            problems.append(f"KB-SD-JWT '{claim}' is {hop.get(claim)!r}, expected {expected!r}")

    hop_algorithm = hop.get('_sd_alg', 'sha-256')
    disclosures = {
        digest(hop_algorithm, encoded): decode_json(encoded)
        for encoded in scenario.get('delegate_disclosures', [])
    }
    requested = [resolve(mandate, disclosures) for mandate in scenario['mandates']]
    if requested != scenario['consented_mandates']:
        problems.append('Requested mandates differ from the consent data')
    for mandate in requested:
        if 'checkout_jwt' in mandate and mandate.get('checkout_hash') != digest(
            hop_algorithm, mandate['checkout_jwt']
        ):
            problems.append('Incorrect checkout_hash for the hop digest')
    # The pinned sd-jwt dependency accepts only SHA-256. Keep the SHA-384 case
    # as a conformance check with an explicit expected SDK rejection.
    expect_digest_rejection = scenario.get('ap2_v020_rejects_digest', False)
    try:
        payloads = chain.verify_chain(
            tokens,
            lambda _token: issuer_key,
            expected_aud=scenario['expected_aud'],
            expected_nonce=scenario['expected_nonce'],
        )
    except ValueError as err:
        if not (expect_digest_rejection and hop_algorithm == 'sha-384' and str(err) == 'Invalid hash algorithm'):
            raise
    else:
        if expect_digest_rejection:
            problems.append('Expected the AP2 v0.2.0 SDK to reject the hop digest')
        # The SDK returns the issuer payload followed by the hop's mandates.
        if payloads[1:] != requested or payloads[1:] != scenario['consented_mandates']:
            problems.append('Verified mandates differ in cardinality, content or order')
    return problems


def main() -> int:
    directory = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else 'build/ap2-interop')
    files = sorted(directory.glob('*.json'))
    if not files:
        print(f'no responses in {directory}: run DelegateAp2InteropTest first', file=sys.stderr)
        return 2
    failed = 0
    for path in files:
        scenario = json.loads(path.read_text())
        try:
            problems = verify(scenario)
        except Exception as err:  # noqa: BLE001 (any rejection is a failure to report)
            problems = [f'{type(err).__name__}: {err}']
        suffix = ' (expected AP2 v0.2.0 digest rejection)' if scenario.get('ap2_v020_rejects_digest') else ''
        print(f'{"FAIL" if problems else "pass"}  {scenario["scenario"]}{suffix}')
        for problem in problems:
            print(f'      {problem}')
        failed += bool(problems)
    print(f'\n{len(files) - failed}/{len(files)} scenarios matched the expected AP2 SDK result')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())

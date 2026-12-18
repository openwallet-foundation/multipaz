import hashlib
import json
import unittest

from verify_ap2_interop import b64url, read_scenario, transaction_binding_problems


class InteropVerifierTest(unittest.TestCase):
    def setUp(self):
        self.transaction = b64url(json.dumps({
            'type': 'delegate',
            'transaction_data_hashes_alg': ['sha-384', 'sha-256'],
        }).encode())
        self.hop = {
            'transaction_data_hashes_alg': 'sha-384',
            'transaction_data_hashes': [b64url(hashlib.sha384(self.transaction.encode()).digest())],
        }
        self.scenario = {
            'vp_token': 'issuer~~header.' + b64url(json.dumps(self.hop).encode()) + '.signature~',
            'mandates': [{'vct': 'mandate.checkout.1'}],
            'transaction_data': [self.transaction],
        }

    def test_one_hop_and_nonempty_mandates_required(self):
        self.assertEqual(self.hop, read_scenario(self.scenario)[1])
        with self.assertRaisesRegex(ValueError, 'exactly one hop'):
            read_scenario({**self.scenario, 'vp_token': self.scenario['vp_token'] + '~~extra'})
        with self.assertRaisesRegex(ValueError, 'at least one mandate'):
            read_scenario({**self.scenario, 'mandates': []})

    def test_checks_transaction_hash_algorithm_and_digest(self):
        self.assertEqual([], transaction_binding_problems(self.scenario, self.hop))
        self.assertEqual(['Incorrect transaction_data_hashes'], transaction_binding_problems(
            self.scenario, {**self.hop, 'transaction_data_hashes': ['wrong']},
        ))
        self.assertEqual(['Incorrect transaction_data_hashes_alg'], transaction_binding_problems(
            self.scenario, {**self.hop, 'transaction_data_hashes_alg': 'sha-256'},
        ))


if __name__ == '__main__':
    unittest.main()

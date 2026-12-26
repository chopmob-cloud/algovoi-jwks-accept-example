import json
import unittest

from jwks_accept.data import fixture_key
from jwks_accept.negotiation import MAX_ACCEPT_CHARS, parse_accept, signal_profile
from jwks_accept.processing import (
    InvalidJWKSet,
    MAX_PAYLOAD_BYTES,
    NoEligibleKey,
    process_jwks,
    select_key,
    verify_with_jwks,
)


class NegotiationHardening(unittest.TestCase):
    def test_only_rfc_qvalues_activate(self):
        for header in (
            "application/jwks+json;q=1e-9",
            "application/jwks+json;q=nan",
            "application/jwks+json;q=inf",
            "application/jwks+json;q=-0.1",
            "application/jwks+json;q=1.1",
            "application/jwks+json;q=0.1234",
            "application/jwks+json;q=.5",
            "application/jwks+json;q=0,",
            'application/jwks+json;q="0.5"',
            "application/jwks+json;q=0;q=0.5",
            "application/jwks+json;q=0;q=1",
            'application/jwk-set+json; processing=per-key; q="0.5"',
            "application/jwk-set+json; processing=per-key; q=0; q=0.5",
            "application/jwks+json;q",
            "application/jwks+json;q=0.5;q",
            "application/jwks+json;q;q=0.5",
            "application/jwks+json;q=0.5;Q",
            "application/jwks+json;q:0.5",
            "application/jwk-set+json; processing=per-key; q",
        ):
            with self.subTest(header=header):
                self.assertIsNone(signal_profile(header))
        for q in ("0.001", "0.5", "1", "1.000"):
            with self.subTest(q=q):
                self.assertEqual(signal_profile(f"application/jwks+json;q={q}"), "draft")

    def test_oversized_accept_is_not_a_signal(self):
        header = "application/jwks+json" + (" " * MAX_ACCEPT_CHARS)
        self.assertEqual(parse_accept(header), [])
        self.assertIsNone(signal_profile(header))


class ProcessingHardening(unittest.TestCase):
    def test_duplicate_json_member_refused(self):
        raw = '{"keys":[],"keys":[]}'
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks(raw)
        self.assertEqual(ctx.exception.code, "duplicate_member")
        key = fixture_key("classic-ed25519-1")
        raw_key = '{"keys":[{"kid":"a","kid":"b","kty":"OKP","crv":"Ed25519","x":"' + key["x"] + '"}]}'
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks(raw_key)
        self.assertEqual(ctx.exception.code, "duplicate_member")

    def test_deep_nesting_refused_as_invalid_json(self):
        raw = '{"keys":' + ("[" * 20000) + ("]" * 20000) + "}"
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks(raw)
        self.assertEqual(ctx.exception.code, "invalid_json")

    def test_nonstandard_json_constants_refused(self):
        for raw in ('{"keys":[],"x":NaN}', '{"keys":[],"x":Infinity}', '{"keys":[],"x":-Infinity}'):
            with self.subTest(raw=raw):
                with self.assertRaises(InvalidJWKSet) as ctx:
                    process_jwks(raw)
                self.assertEqual(ctx.exception.code, "invalid_json")

    def test_oversized_payload_refused(self):
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks(b" " * (MAX_PAYLOAD_BYTES + 1))
        self.assertEqual(ctx.exception.code, "payload_too_large")
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks(" " * (MAX_PAYLOAD_BYTES + 1))
        self.assertEqual(ctx.exception.code, "payload_too_large")
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks(b"\xff" * (MAX_PAYLOAD_BYTES + 1))
        self.assertEqual(ctx.exception.code, "payload_too_large")
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks("\ud800")
        self.assertEqual(ctx.exception.code, "invalid_utf8")

    def test_private_material_refused_per_key(self):
        for name in ("classic-ed25519-1", "classic-p256-1"):
            key = fixture_key(name)
            key["d"] = "AQIDBA"
            payload = {"keys": [key, fixture_key("classic-ed25519-1")]}
            processed = process_jwks(payload)
            self.assertEqual(processed.skipped[0].reason, "private_material")
            self.assertIn("classic-ed25519-1", processed.usable_kids)

    def test_key_ops_must_allow_verify_when_present(self):
        key = fixture_key("classic-ed25519-1")
        key["key_ops"] = ["verify"]
        self.assertEqual(list(process_jwks({"keys": [key]}).usable_kids), ["classic-ed25519-1"])
        for bad in (["sign"], "verify", ["verify", 1], [], {"verify": True}):
            bad_key = fixture_key("classic-ed25519-1")
            bad_key["key_ops"] = bad
            processed = process_jwks({"keys": [bad_key]})
            self.assertEqual(processed.usable_kids, ())
            self.assertEqual(processed.skipped[0].reason, "unsupported_key_ops")

    def test_invalid_kid_refused(self):
        for bad_kid in (
            "bad\nkid",
            "bad\rkid",
            "bad\x00kid",
            "bad\x80kid",
            "bad\x85kid",
            "bad\x9fkid",
            "bad\ud800kid",
            "x" * 257,
        ):
            key = fixture_key("classic-ed25519-1")
            key["kid"] = bad_kid
            processed = process_jwks({"keys": [key]})
            self.assertEqual(processed.usable_kids, ())
            self.assertEqual(processed.skipped[0].reason, "invalid_kid")
        key = fixture_key("classic-ed25519-1")
        raw = '{"keys":[{"kid":"bad\\ud800kid","kty":"OKP","crv":"Ed25519","x":"' + key["x"] + '"}]}'
        processed = process_jwks(raw)
        self.assertEqual(processed.usable_kids, ())
        self.assertEqual(processed.skipped[0].reason, "invalid_kid")

    def test_local_algorithm_policy_runs_before_verifier(self):
        payload = {"keys": [fixture_key("classic-ed25519-1")]}
        called = []

        def verifier(_key, _msg, _sig):
            called.append(True)
            return True

        with self.assertRaises(NoEligibleKey):
            verify_with_jwks(payload, "classic-ed25519-1", verifier, alg="ES256")
        self.assertEqual(called, [])
        result = verify_with_jwks(payload, "classic-ed25519-1", verifier, alg="EdDSA")
        self.assertTrue(result.verified)
        self.assertEqual(called, [True])
        with self.assertRaises(NoEligibleKey):
            select_key(process_jwks(payload), "classic-ed25519-1", alg="ES256")


if __name__ == "__main__":
    unittest.main()

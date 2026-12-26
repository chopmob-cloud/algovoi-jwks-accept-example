import json
import unittest

from jwks_accept.data import fixture_key, load_processing_vectors
from jwks_accept.processing import (
    AmbiguousKid,
    InvalidJWKSet,
    NoEligibleKey,
    process_jwks,
    select_key,
    verify_with_jwks,
)


class ProcessingVectors(unittest.TestCase):
    def _payload(self, names):
        return {"keys": [fixture_key(name) for name in names]}

    def test_vectors(self):
        vectors = load_processing_vectors()["cases"]
        self.assertGreaterEqual(len(vectors), 5)
        for case in vectors:
            with self.subTest(case=case["id"]):
                processed = process_jwks(self._payload(case["keys"]))
                self.assertEqual(list(processed.usable_kids), case["expect_usable"])
                got_skipped = [
                    {"index": s.index, "kid": s.kid, "reason": s.reason} for s in processed.skipped
                ]
                self.assertEqual(got_skipped, case["expect_skipped"])
                expectation = case["select"]
                if "error" in expectation:
                    error = AmbiguousKid if expectation["error"] == "ambiguous_kid" else NoEligibleKey
                    with self.assertRaises(error):
                        select_key(processed, expectation["kid"])
                else:
                    selected = select_key(processed, expectation["kid"])
                    self.assertEqual(selected["alg"], expectation["alg"])

    def test_set_error_vectors(self):
        for case in load_processing_vectors()["set_error_cases"]:
            with self.subTest(case=case["id"]):
                with self.assertRaises(InvalidJWKSet) as ctx:
                    process_jwks(case["payload"])
                self.assertEqual(ctx.exception.code, case["code"])

    def test_invalid_utf8(self):
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks(b"\xff\xfe")
        self.assertEqual(ctx.exception.code, "invalid_utf8")

    def test_non_json_input_type(self):
        with self.assertRaises(InvalidJWKSet) as ctx:
            process_jwks(123)  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.code, "invalid_root")

    def test_unknown_top_level_member_ignored(self):
        payload = self._payload(["classic-ed25519-1"])
        payload["custom"] = {"ignored": True}
        self.assertEqual(list(process_jwks(payload).usable_kids), ["classic-ed25519-1"])

    def test_processing_success_does_not_imply_verification(self):
        payload = self._payload(["pqc-mldsa65-1", "okp-missing-x"])
        processed = process_jwks(payload)
        self.assertEqual(processed.usable_kids, ())
        self.assertEqual(len(processed.skipped), 2)
        called = []

        def verifier(key, message, signature):
            called.append(key)
            return True

        with self.assertRaises(NoEligibleKey):
            verify_with_jwks(payload, "classic-ed25519-1", verifier)
        self.assertEqual(called, [])

    def test_verifier_false_is_not_verified(self):
        payload = self._payload(["classic-ed25519-1"])
        result = verify_with_jwks(payload, "classic-ed25519-1", lambda key, msg, sig: False)
        self.assertFalse(result.verified)
        self.assertEqual(result.kid, "classic-ed25519-1")

    def test_verifier_true_returns_selected_key(self):
        payload = self._payload(["classic-ed25519-1", "pqc-mldsa65-1"])
        seen = []
        result = verify_with_jwks(payload, "classic-ed25519-1", lambda key, msg, sig: seen.append(key["kid"]) or True)
        self.assertTrue(result.verified)
        self.assertEqual(seen, ["classic-ed25519-1"])
        self.assertEqual(result.skipped, 1)

    def test_bytes_and_string_inputs(self):
        payload = self._payload(["classic-ed25519-1"])
        text = json.dumps(payload)
        self.assertEqual(list(process_jwks(text).usable_kids), ["classic-ed25519-1"])
        self.assertEqual(list(process_jwks(text.encode()).usable_kids), ["classic-ed25519-1"])


if __name__ == "__main__":
    unittest.main()

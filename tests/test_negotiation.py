import unittest

from jwks_accept.data import fixture_key, load_negotiation_vectors
from jwks_accept.negotiation import (
    JWKS_MEDIA,
    JWK_SET_MEDIA,
    parse_accept,
    select_representation,
    signal_profile,
)


class NegotiationVectors(unittest.TestCase):
    def test_vectors(self):
        vectors = load_negotiation_vectors()["cases"]
        self.assertGreaterEqual(len(vectors), 10)
        for case in vectors:
            with self.subTest(case=case["id"]):
                representation = select_representation(
                    case["accept"],
                    [fixture_key("classic-ed25519-1"), fixture_key("classic-p256-1")],
                    [fixture_key("pqc-mldsa65-1")],
                )
                self.assertEqual(representation.profile, case["profile"])
                self.assertEqual(representation.content_type, case["content_type"])
                self.assertEqual([k["kid"] for k in representation.keys], case["kids"])
                self.assertTrue(representation.vary_accept)

    def test_wildcards_never_signal(self):
        self.assertIsNone(signal_profile("*/*"))
        self.assertIsNone(signal_profile("application/*"))
        self.assertIsNone(signal_profile("application/*, */*;q=0.9"))

    def test_q_zero_does_not_signal(self):
        self.assertIsNone(signal_profile("application/jwks+json;q=0"))
        self.assertIsNone(signal_profile("application/jwk-set+json; processing=per-key; q=0"))
        self.assertEqual(signal_profile("application/jwks+json;q=0.1"), "draft")

    def test_parameter_only_on_jwk_set_media_type(self):
        self.assertIsNone(signal_profile("application/json; processing=per-key"))
        self.assertEqual(signal_profile("application/jwk-set+json; processing=per-key"), "parameter")

    def test_parse_accept_missing_and_bad_q(self):
        self.assertEqual(parse_accept(None), [])
        self.assertEqual(parse_accept(""), [])
        ranges = parse_accept("application/jwks+json;q=bogus")
        self.assertEqual(ranges[0].q, 0.0)
        self.assertEqual(signal_profile("application/jwks+json;q=bogus"), None)

    def test_full_and_legacy_content_types(self):
        classical = [fixture_key("classic-ed25519-1")]
        modern = [fixture_key("pqc-mldsa65-1")]
        self.assertEqual(select_representation(f"{JWKS_MEDIA}", classical, modern).content_type, JWKS_MEDIA)
        self.assertEqual(select_representation(None, classical, modern).content_type, JWK_SET_MEDIA)


if __name__ == "__main__":
    unittest.main()

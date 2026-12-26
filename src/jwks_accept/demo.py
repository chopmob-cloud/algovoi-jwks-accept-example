"""Runnable demonstration of negotiation, per-key processing and the verify boundary."""
from __future__ import annotations

import http.client
import json
import threading
from urllib.parse import urlsplit

from .data import classical_keys, fixture_key, modern_keys
from .negotiation import JWKS_MEDIA, JWK_SET_MEDIA, select_representation
from .processing import NoEligibleKey, process_jwks, select_key, verify_with_jwks
from .server import make_server

DRAFT_ACCEPT = f"{JWKS_MEDIA}, {JWK_SET_MEDIA};q=0.9, application/json;q=0.8"
PARAM_ACCEPT = f"{JWK_SET_MEDIA}; processing=per-key, application/json;q=0.8"
LEGACY_ACCEPT = "application/json"


def _get(url: str, accept: str | None) -> tuple[int, dict, dict]:
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    try:
        headers = {"Accept": accept} if accept is not None else {}
        conn.request("GET", parts.path, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        body = json.loads(raw.decode("utf-8"))
        out = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, body, out
    finally:
        conn.close()


def run() -> int:
    server = make_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/jwks.json"
    checks: list[tuple[str, bool]] = []
    try:
        status, legacy, headers = _get(url, None)
        checks.append(("legacy-no-accept-200", status == 200))
        checks.append(("legacy-no-accept-two-keys", len(legacy["keys"]) == 2))
        checks.append(("legacy-vary-accept", headers.get("vary") == "Accept"))
        checks.append(("legacy-content-type", headers.get("content-type") == JWK_SET_MEDIA))

        status, draft, headers = _get(url, DRAFT_ACCEPT)
        checks.append(("draft-200", status == 200))
        checks.append(("draft-three-keys", len(draft["keys"]) == 3))
        checks.append(("draft-content-type", headers.get("content-type") == JWKS_MEDIA))
        checks.append(("draft-vary-accept", headers.get("vary") == "Accept"))
        processed = process_jwks(json.dumps(draft).encode())
        checks.append(("draft-usable-two", processed.usable_kids == ("classic-ed25519-1", "classic-p256-1")))
        checks.append(("draft-skips-akp", processed.skipped_reasons == (("pqc-mldsa65-1", "unsupported_kty"),)))
        selected = select_key(processed, "classic-ed25519-1")
        checks.append(("draft-selects-ed25519", selected["alg"] == "EdDSA"))
        verified = verify_with_jwks(draft, "classic-ed25519-1", lambda key, msg, sig: key["kid"] == "classic-ed25519-1")
        checks.append(("draft-verify-succeeds", verified.verified and verified.skipped == 1))

        status, param, headers = _get(url, PARAM_ACCEPT)
        checks.append(("parameter-200", status == 200))
        checks.append(("parameter-three-keys", len(param["keys"]) == 3))
        checks.append(("parameter-content-type", headers.get("content-type") == f"{JWK_SET_MEDIA}; processing=per-key"))
        checks.append(("parameter-vary-accept", headers.get("vary") == "Accept"))

        status, qzero, headers = _get(url, f"{JWKS_MEDIA};q=0, application/json")
        checks.append(("qzero-legacy-two-keys", len(qzero["keys"]) == 2))
        checks.append(("qzero-legacy-content-type", headers.get("content-type") == JWK_SET_MEDIA))

        no_eligible = {"keys": [fixture_key("pqc-mldsa65-1")]}
        processed_none = process_jwks(no_eligible)
        checks.append(("processing-succeeds-with-no-usable-key", processed_none.usable_kids == ()))
        try:
            verify_with_jwks(no_eligible, "classic-ed25519-1", lambda key, msg, sig: True)
            checks.append(("no-eligible-key-refused", False))
        except NoEligibleKey:
            checks.append(("no-eligible-key-refused", True))

        for name, ok in checks:
            print(f"{'PASS' if ok else 'FAIL'} {name}")
        failed = [name for name, ok in checks if not ok]
        print(f"SUMMARY {len(checks) - len(failed)}/{len(checks)} checks passed")
        return 0 if not failed else 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def main(argv: list[str] | None = None) -> int:
    return run()


if __name__ == "__main__":
    raise SystemExit(main())

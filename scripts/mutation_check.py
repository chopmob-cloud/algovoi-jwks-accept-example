#!/usr/bin/env python3
"""Negative controls for the example gate: each mutant must make tests fail."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTHON = sys.executable
MUTANTS = [
    (
        "signal-desactivation",
        "src/jwks_accept/negotiation.py",
        "    profile = signal_profile(accept)\n",
        "    profile = None\n",
    ),
    (
        "rfc-qvalue-strictness-removed",
        "src/jwks_accept/negotiation.py",
        "    if not _QVALUE.fullmatch(raw.strip()):\n        return 0.0\n    return float(raw.strip())\n",
        "    try:\n        return float(raw)\n    except ValueError:\n        return 0.0\n",
    ),
    (
        "oversized-accept-accepted",
        "src/jwks_accept/negotiation.py",
        "    if not header or not header.strip() or len(header) > MAX_ACCEPT_CHARS:\n",
        "    if not header or not header.strip():\n",
    ),
    (
        "vary-accept-removed",
        "src/jwks_accept/negotiation.py",
        "        profile=None,\n        content_type=JWK_SET_MEDIA,\n        keys=tuple(classical_keys),\n        vary_accept=True,\n",
        "        profile=None,\n        content_type=JWK_SET_MEDIA,\n        keys=tuple(classical_keys),\n        vary_accept=False,\n",
    ),
    (
        "akp-treated-as-supported",
        "src/jwks_accept/processing.py",
        "    if kty not in (\"OKP\", \"EC\"):\n",
        "    if kty not in (\"OKP\", \"EC\", \"AKP\"):\n",
    ),
    (
        "duplicate-member-allowed",
        "src/jwks_accept/processing.py",
        "            document = json.loads(\n                payload,\n                object_pairs_hook=_no_duplicate_members,\n                parse_constant=_reject_json_constant,\n            )\n",
        "            document = json.loads(\n                payload,\n                object_pairs_hook=None,\n                parse_constant=_reject_json_constant,\n            )\n",
    ),
    (
        "deep-nesting-uncaught",
        "src/jwks_accept/processing.py",
        "        except RecursionError as exc:\n            raise InvalidJWKSet(\"invalid_json\", \"JSON nesting is too deep\") from exc\n",
        "",
    ),
    (
        "payload-limit-removed",
        "src/jwks_accept/processing.py",
        "    if isinstance(payload, (bytes, bytearray)):\n        if len(payload) > MAX_PAYLOAD_BYTES:\n",
        "    if isinstance(payload, (bytes, bytearray)):\n        if False and len(payload) > MAX_PAYLOAD_BYTES:\n",
    ),
    (
        "private-material-accepted",
        "src/jwks_accept/processing.py",
        "    if PRIVATE_MEMBERS.intersection(jwk):\n        return None, \"private_material\"\n",
        "    if False and PRIVATE_MEMBERS.intersection(jwk):\n        return None, \"private_material\"\n",
    ),
    (
        "key-ops-ignored",
        "src/jwks_accept/processing.py",
        "    if key_ops is not None:\n",
        "    if False and key_ops is not None:\n",
    ),
    (
        "invalid-kid-accepted",
        "src/jwks_accept/processing.py",
        "        return None, \"invalid_kid\"\n",
        "        pass\n",
    ),
    (
        "missing-key-not-refused",
        "src/jwks_accept/processing.py",
        "    if not candidates:\n        raise NoEligibleKey",
        "    if not candidates and False:\n        raise NoEligibleKey",
    ),
    (
        "local-alg-policy-ignored",
        "src/jwks_accept/processing.py",
        "    key = select_key(processed, kid, alg=alg)\n",
        "    key = select_key(processed, kid)\n",
    ),
    (
        "repeated-accept-first-only",
        "src/jwks_accept/server.py",
        "            accept = \", \".join(accept_values) if accept_values else None\n",
        "            accept = accept_values[0] if accept_values else None\n",
    ),
    (
        "security-header-removed",
        "src/jwks_accept/server.py",
        "            self.send_header(\"X-Content-Type-Options\", \"nosniff\")\n",
        "",
    ),
]


def purge_cache() -> None:
    for path in (ROOT / "src").rglob("__pycache__"):
        shutil.rmtree(path, ignore_errors=True)
    for path in (ROOT / "tests").rglob("__pycache__"):
        shutil.rmtree(path, ignore_errors=True)


def run_tests() -> subprocess.CompletedProcess:
    purge_cache()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [PYTHON, "-m", "unittest", "discover", "-s", "tests", "-q"],
        cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )


def main() -> int:
    baseline = run_tests()
    if baseline.returncode != 0:
        print("BASELINE FAILED")
        print(baseline.stdout)
        print(baseline.stderr)
        return 1
    print("BASELINE PASS")
    for name, rel, old, new in MUTANTS:
        path = ROOT / rel
        original = path.read_bytes()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            print(f"MUTANT {name} UNAPPLIED anchor_count={text.count(old)}")
            return 1
        mutated = text.replace(old, new).encode("utf-8")
        try:
            compile(mutated, str(path), "exec")
        except SyntaxError as exc:
            print(f"MUTANT {name} BROKEN-MUTANT syntax={exc}")
            return 1
        path.write_bytes(mutated)
        try:
            result = run_tests()
            expected_kill = result.returncode != 0
            print(f"MUTANT {name} {'KILLED' if expected_kill else 'SURVIVED'} rc={result.returncode}")
            if not expected_kill:
                print(result.stdout[-2000:])
                return 1
        finally:
            path.write_bytes(original)
            if path.read_bytes() != original:
                print(f"RESTORE FAILED {rel}")
                return 1
            purge_cache()
    print("RESTORED BYTE-IDENTICAL")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

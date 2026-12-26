#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PYTHON=${PYTHON:-python3}
export PYTHONPATH=src
cd "$ROOT"
rm -rf dist
mkdir -p dist
"$PYTHON" -m compileall -q src tests
"$PYTHON" -m unittest discover -s tests -v
"$PYTHON" -m zipapp src -m "jwks_accept.demo:main" -o dist/jwks_accept_example.pyz
"$PYTHON" dist/jwks_accept_example.pyz

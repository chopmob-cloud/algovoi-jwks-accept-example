# algovoi-jwks-accept-example

A small, dependency-free example of two related behaviours from the JWKS
post-quantum transition discussion:

1. A producer negotiates a full JWK Set (including an illustrative AKP key)
   for a consumer that sends an explicit resilience signal, and serves a
   compatibility-conservative classical-only set to legacy requests.
2. A consumer processes the returned set per key, skipping unsupported or
   malformed entries, and does not treat successful set processing as
   successful signature verification.

It is an example, not a claim of IETF conformance or a production JOSE stack.
The source design references are:

- `draft-campbell-accept-jwks-00`, "Content Negotiation as a Transition Signal
  for HTTPS JSON Web Key Set (JWKS) Endpoints", dated 24 December 2026:
  https://datatracker.ietf.org/doc/html/draft-campbell-accept-jwks-00
- AlgoVoi's OAUTH-WG position of 26 December 2026, which prefers an optional
  parameter on `application/jwk-set+json` and an RFC 7517 update defining the
  processing rule and parameter together.

## Signals demonstrated

| Request Accept signal | Representation | Response Content-Type |
|---|---|---|
| Absent, `*/*`, `application/*`, `application/json`, or plain `application/jwk-set+json` | Classical keys only | `application/jwk-set+json` |
| Explicit `application/jwks+json` with `q > 0` (draft media type) | All active keys, including the illustrative AKP key | `application/jwks+json` |
| `application/jwk-set+json; processing=per-key` with `q > 0` | All active keys | `application/jwk-set+json; processing=per-key` |

Wildcards and explicit signals with `q=0` never activate the full set. Malformed
q parameters, including quoted, repeated or bare q tokens, are treated as `q=0`
and never activate it. Every `/jwks.json` response carries `Vary: Accept` because this producer varies its representation.
The parameter name `processing=per-key` is an illustrative candidate only. It is
not registered and is not presented as an agreed standard parameter.

## Quick start

No third-party packages are required. From the repository root, with Python
3.10 or newer:

```bash
PYTHONPATH=src python -m jwks_accept.demo
```

The demo starts an ephemeral local HTTP server, exercises legacy, draft media
type, parameter and `q=0` requests, processes the full set, and asserts that a
processed set with no eligible key refuses verification. It exits non-zero if
any check fails.

Run the test suite:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Build and run the self-contained zipapp:

```bash
python -m zipapp src -m "jwks_accept.demo:main" -o dist/jwks_accept_example.pyz
python dist/jwks_accept_example.pyz
```

Serve the endpoint for manual inspection:

```bash
PYTHONPATH=src python -m jwks_accept.server --port 8080
curl -s -H 'Accept: application/jwks+json' http://127.0.0.1:8080/jwks.json
curl -s -H 'Accept: application/json' http://127.0.0.1:8080/jwks.json
```

## What the example models

- `negotiation.py`: `Accept` parsing, explicit-signal detection, `q=0` and
  wildcard handling, and selection of the full or classical-only representation.
- `processing.py`: set-level validation, independent per-key evaluation, skip
  reasons, key selection by `kid`, duplicate-`kid` ambiguity, and a `verify`
  boundary that requires an eligible selected key before calling a caller-supplied
  verifier. The optional `alg` argument is an exact filter on a key's `alg`
  member, not an algorithm policy; when it is omitted, the caller's verifier
  remains responsible for enforcing algorithm policy.
- `server.py`: a stdlib HTTP server at `/jwks.json`, with `Vary: Accept`, plus
  `/healthz`.
- `data/`: fixture keys and vector definitions. The AKP public value is a
  synthetic placeholder, not a valid ML-DSA public key. No private key material
  is present.

The processing checks are structural: unpadded base64url encoding, member
requirements, supported key types and curves, and public-value lengths. The
example does not perform cryptographic public-key validation or signature
verification; the verifier callback is deliberately supplied by the caller. The
AKP key is skipped as an unsupported key type rather than parsed.

## Vectors and tests

The repository ships machine-readable vectors at
`src/jwks_accept/data/negotiation.json`, `processing.json` and `keys.json`.
The negotiation corpus has 18 cases, the per-key processing corpus has 9 cases
and 4 set-level refusal cases. The test suite has 34 unittest tests and the
demo asserts 20 checks. Every count in this paragraph is reproducible with the
commands above and from the committed vector files.

## Security and deployment limits

The example is intentionally small. The following are explicit limits, not
hidden assumptions:

- The HTTP server is for local demonstration only. It has no TLS,
  authentication, rate limiting, connection limit, or internet-facing
  hardening. Do not expose it to an untrusted network; run it behind an
  appropriately configured reverse proxy if you adapt it.
- An `Accept` header longer than 16 KiB is treated as carrying no signal. A JWK
  Set JSON bytes or text payload over 1 MiB is refused. Both limits fail closed
  toward the compatibility-conservative representation or refusal. A
  caller-supplied dict is not re-serialised and remains bounded by the caller's
  own input handling.
- Duplicate JSON object members are refused, not silently last-value-wins.
  Non-standard JSON constants (`NaN`, `Infinity`, `-Infinity`) are refused as
  `invalid_json`.
- A JWK carrying private key members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or
  `k`) is skipped as `private_material`. When `key_ops` is present it must be a
  list of strings containing `verify`.
- Key identifiers containing Unicode control or format characters, unpaired
  surrogates, or exceeding 256 characters are skipped as `invalid_kid`.
- `verify_with_jwks(..., alg=...)` filters candidate keys by their advertised
  `alg` member before invoking the callback. The `alg` argument is optional:
  when it is omitted, or when the selected key has no `alg` member, the caller
  remains responsible for enforcing its algorithm, key-use and assurance policy
  in the verifier. The Accept signal never selects or overrides that policy, and
  successful JWKS processing does not establish that an algorithm is acceptable.
- The structural checks do not prove that an EC point is on its curve. That is a
  disclosed limit; a production JOSE stack must perform full public-key
  validation and signature verification.

## Scope and limits

This example does **not** establish:

- IETF conformance or interoperability with any deployed JOSE or OpenID library;
- real PQC key parsing, AKP support, or cryptographic signature verification;
- validation of a real X.509, TLS, CDN or shared-cache deployment;
- that the illustrative parameter name is the right standards choice; the
  `application/jwks+json` media type is the draft-00 signal, while the parameter
  form is AlgoVoi's position under discussion;
- that a producer should always filter; draft-00 also permits a producer with
  confidence in its consumers to return all active keys unconditionally.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.

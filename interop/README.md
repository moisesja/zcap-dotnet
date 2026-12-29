# Live ZCAP interoperability tests

Run `bash interop/run-interop.sh` with .NET 10, Node.js, npm and jq installed.
The harness builds its CLI, installs pinned JavaScript dependencies when absent,
generates fresh signed documents, and verifies both directions with the real
`@digitalbazaar/zcap` 9.0.3 and `jsonld-signatures` 11.6.0.

## Baseline (12 assertions)

- Single-hop delegation, both directions.
- Tampered delegation action rejected, both directions.
- Two-level delegation with an embedded parent, both directions.
- Root/delegated DI application-document invocation, both directions.
- Tampered invocation action rejected, both directions.

The tamper checks pass only when the verifier refuses the document because its signature does not verify.

## Answers of the verify commands

`verify` and `verify-invocation` of the .NET CLI, and `js/verify.mjs` and `js/invoke-verify.mjs`, answer in the
same way:

| Exit code | First line | Meaning |
| --- | --- | --- |
| 0 | `PASS` | The document verified. |
| 1 | `FAIL` | The verifier refused the document. The second line is the reason: `<VerificationOutcome>: <message>` from .NET, the error messages from JavaScript. |
| 2 | `ERROR`, or a usage line on stderr | No answer: a crash, wrong usage, or `CouldNotVerify`, which .NET reports for a fault. |

Any other exit code or first line is not an answer either.

A negative check compares the whole reason, so a refusal by another check fails it, and so does a fault. Before
the checks, `run-interop.sh` feeds itself a fault from each stack and stops if one is taken for a refusal. One case
stays invisible: `jsonld-signatures` returns an error thrown inside a verification as a refusal, so such an error
with exactly the expected message would pass.

## Supported-profile matrix (#149)

`js/profile.mjs` independently signs exact, path and query target variants in both
stacks. It checks delegation, root invocation and delegated invocation with target
attenuation enabled and disabled, including `/`, `?`, `&` boundaries and invalid
prefixes. Its negative checks compare the reason in the same way.

Legacy built-in caveats trigger precise JavaScript JSON-LD safe-mode errors during
signing: an undefined `maxUses` property or a relative type reference. The harness
asserts those error details. Separately, JS signs and verifies recognized caveat
nodes in compact, absolute-IRI and `@nest` forms without enforcing their meaning.
.NET rejects those authentic documents. Altering a signed node then triggers a
specifically asserted JS signature failure. These are distinct checks.

The opt-in caveat extension profile ([docs/CAVEAT-PROFILE.md](../docs/CAVEAT-PROFILE.md))
is outside this harness: it is not interoperable by design, and the CLI runs the standard profile.
.NET also rejects unknown/empty/null caveats in either direct key spelling. Unit
tests cover scoped prefixes, inline aliases, other JSON-LD nesting, ancestors,
secondary proofs, and public signing/verification paths. Capability/proof contexts
are limited to zcap/v1 and the supported suites; application-document bodies remain
outside that restriction scan.

`AllowTargetAttenuation` / `allowTargetAttenuation` default to false. The target
API must enforce query semantics; the harness proves lexical policy compatibility.
.NET's additional literal path-traversal guard is tested in the unit suite.

All proofs in this harness use Ed25519Signature2020 and RDFC-1.0. The harness does
not establish HTTP-signature transport, P-256, distributed revocation, or full
v0.4 specification compliance. See [the compatibility report](../docs/ZCAP-LD-INTEROP-COMPATIBILITY-ANALYSIS.md).

The interop test project wraps this script for `.github/workflows/ci-interop.yml`.
Generated vectors and dependency/build directories are ignored by Git.

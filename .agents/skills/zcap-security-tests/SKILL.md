---
name: zcap-security-tests
description: How to write and check tests in zcap-dotnet that prove something is refused or that signed bytes are stable. Use when adding, changing or reviewing a denial, tampering, replay, revocation, attenuation, profile, golden-vector or compatibility test, when a fix needs a regression test, and when a signature test is flaky or a test that should fail stays green.
---

# Security tests

The verifier has many gates and most denials look alike from outside, so a test can pass because some other gate
refused the input. Most review findings on this repo's tests were that.

## A denial test must prove its own guard

1. **Remove the guard and watch the test fail.** Then restore it. Disable the guard the test names, not a neighbour.
2. **Build the test project for that run.** `dotnet test --no-build` after rebuilding only the library runs a stale
   copy of `ZcapLd.Core.dll` and gives a false pass. Omit `--no-build`.
3. **Hold every other gate passing.** Where two guards overlap, choose an input only the named one refuses. For
   example, a forged `urn:zcap:root:` id is also refused by the reserved-prefix check, so use a custom root id.
4. **Add a positive control** that differs from the attack in one field and verifies.
5. **Assert the specific `VerificationOutcome`** through the `…DetailedAsync` API, or the specific log message when
   the test is about a particular `catch`. A bare `false` proves nothing about which gate ran. `RevokeCapabilityAsync`
   returns only a bool, so there rely on the log message, the positive control and removing the guard.
6. **Test below a `catch` that hides the difference.** If the bug throws and the fix returns false, the public bool API
   cannot tell them apart. Make the helper `internal` and test it directly.
7. **Cover every path that has the guard**: chain, standalone proof, envelope invocation, Data Integrity invocation
   and revocation.

## Inputs

- **Use the wire shape.** Serialize, edit with `JsonNode`, and deserialize. An embedded parent arrives as a
  `JsonElement` and takes a different code path from the typed model. Cover proof arrays and an ancestor nested
  inside the parent's proof.
- **Send malformed JSON as raw strings.** A model or `JsonObject` cannot hold a duplicate key.
- **Sign as an attacker would.** `RawProofSigner` skips the issuer's checks and `LenientRdfcCanonicalizer` drops data
  as a lenient stack does. Assert zcap's own outcome, so the test still proves zcap's check runs before DataProofs'.
- **Keep unsupported vocabulary and tampering apart.** Sign the unsupported document properly and assert its
  outcome, then test tampering separately.
- **Proof sets:** put the bad proof first and last, repeat one level deeper, and include an all-bad case that fails.
- **Rate limits:** hold an injected clock still, alternate the holder's signed timestamps, then advance the clock.
- **Counting:** count the work itself, not a step in front of it: a key lookup does not show a second check with the same
  key. When exactly one caller may win, require exactly one, because "not more than one" also passes when none does.
- **Cancellation:** use a token that is really cancelled. For a timeout, use a real `HttpClient` with a short `Timeout`.

## Fixture traps

- A root id derives from `invocationTarget`. Two roots with one target overwrite each other in the in-memory resolver
  and fail as a controller mismatch. Give each root its own target.
- Bound a child's expiry by its parent's. `UtcNow + 1 day` on every link fails attenuation by milliseconds.
- `InMemoryDidProvider` also authorizes relationships and resolves roots. Passing it as the verifier's `didResolver`
  bypasses the resolver under test. To test `CompositeDidResolver`, use a real `DidKeyResolver` child and supply
  roots through `InMemoryRootCapabilityResolver`.
- A resolver test double must forward every interface the honest one implements. If it leaves out
  `IVerificationRelationshipResolver`, the verifier falls back to real did:key resolution and refuses synthetic DIDs
  at the wrong gate.
- When something that should verify does not, suspect the fixture's ids, expiries and resolvers first.

## Signed bytes

- A sign-then-verify round trip passes even when the payload is wrong, because both sides share the mistake. Pin
  bytes with a known answer (`ProofGoldenVectorTests`, `CanonicalizationGoldenVectorTests`) or the JavaScript peer.
- Compute a "byte-identical to version N" value from version N's code in a throwaway worktree, never from the new
  code or from memory.
- A test helper may differ from production in one deliberate way. Everything else goes through the production code, or
  the helper becomes a second implementation that drifts.
- For a flaky signature test, compare the signer's and verifier's payload bytes for each fixture in one process
  before guessing. Random fixture values can decide whether the bug shows.
- A pre-existing test that turns red is evidence about the design. Work out what it claims before changing it.

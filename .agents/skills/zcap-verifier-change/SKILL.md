---
name: zcap-verifier-change
description: Design and coding rules for zcap-dotnet's authorization code. Use before designing, changing or fixing anything in src/ that signs, verifies, canonicalizes, walks delegation chains, revokes, checks replay or freshness, enforces caveats, resolves DIDs or roots, or (de)serializes capabilities, and before proposing a protocol behaviour, wire term, store key or endpoint, even if the change looks small.
---

# Changing the verifier or signer

Read the section of `architecture.md` for the area first; it is the reference for current behaviour. The
rules below are the ones past changes broke.

## Before designing

- **Look up what the spec and the reference stack do, and lead with it.** Read the
  [ZCAP v0.4.0 text](https://w3c-ccg.github.io/zcap-spec/v0.4.0/) and the source of `digitalbazaar/zcap`,
  `ezcap-express` and `bedrock-zcap-storage` (`gh api repos/digitalbazaar/<repo>/contents/lib/<file>`). Quote
  both, and say where the spec is silent. The owner picks the reference behaviour unless it is shown to be
  unsafe here, so a departure needs a concrete attack, not a preference. The same test applies to features we
  already have: the revocation status GET was removed because neither source defines one.
- **Bring a removed feature back in its old shape.** Start from the removed API and wire form
  (`git show <removal>^:<path>`), change only what security forces, and list those differences.
- **Open a real signed document before writing "X is not available on this path".** Each embedded parent
  carries its own proof, which embeds its parent, so more is recoverable than the top level suggests.
- **Have a fresh agent attack the design before you write authorization code.** For the caveat profile this found gaps in
  proof sets and envelope signing that the new feature would have inherited.
- **Check that the semantics match before reusing a check.** Invocations are short-lived and need a lower
  freshness bound. Delegations are durable, and the same bound would reject every old capability.

## What may decide authorization

- **Only signed fields.** RDFC signs what the active context defines. It drops undefined terms and malformed
  IRIs and rewrites other IRIs. For every field the verifier reads, make the context define it, refuse the
  input otherwise, and add a test that edits the field after signing. It signs statements, not layout: before you
  read a value because of where it sits, such as the top-level `id`, show that the statements fix that position.
- **Shape is not authentication.** A `verificationMethod` read from an unverified proof is attacker input, even
  when the prefix, parent id and embedding are all consistent. Take a delegator or a revocation scope only from
  a proof that verified, on a link whose parent controller authorized the key, up to a trusted root. For each
  field ask who else could have produced those bytes.
- **Signed by the holder is not chosen by the resource.** An `ICaveatHandler` takes its clock, bucket, cost and
  expiry from the resource (an injected `TimeProvider`, the signed action and target), never from `Created` or
  `InvocationId`. An exhausted bucket stays exhausted when an earlier period is presented again.
- **The relying party states what it expects.** A verify API without an expected action and target approves
  whatever the proof claims, so do not add one.

## Proof candidates are independent

Within the 16-candidate search limit, a proof that fails to verify must never veto a valid one. A candidate is the
whole pipeline: parse, authenticate, check revocation, apply policy. The rule holds at every recursion depth, and
three review rounds each found it one level short.

Three limits on the rule are deliberate, so keep them:

- **The search is bounded.** The chain walk tries at most `MaxChainCandidates` (16) chains, so it refuses a genuine
  proof in 17th place, and `ManyJunkProofs_StopAtTheCandidateLimit` requires that. The standalone path tries every
  leaf proof but keeps at most 16 ancestor routes per level, and stops after 16 key lookups that raise
  `OperationCanceledException`. Past any bound, verification fails closed. Without them, a holder chooses how much work
  the verifier does.
- **Unsupported content refuses the whole capability.** `CapabilityProfile` runs before the candidates and refuses
  unsupported vocabulary, a proof's own `@context` or an unbindable `verificationMethod` in any proof-set member.
- **Every proof counts towards the work limit.** Added proofs can push a capability over it. A copy without them still
  verifies.

Look for:

- a `return` outside the candidate loop, or an "unusable" result that escapes a recursive call;
- a list, set or cache shared by sibling candidates;
- any step that merges alternatives before deciding, such as one revocation read over all routes.

A signed revocation asks the opposite question: could any candidate still verify? There, a fault is not a refusal, and
one candidate's answer must not stand for another's.

`VerifyBuiltChainAsync` and the chain walk that calls it already have the right shape. Mirror them stage for
stage.

## Failing closed

- **Log by who can cause it.** Input an attacker controls logs at Debug. Configuration and infrastructure faults
  log at Warning. Otherwise one hostile client buries the real fault. If one exception type covers both, retype
  the input case where it is thrown.
- **Decide cancellation from the caller's token** (`ct.IsCancellationRequested`). `HttpClient.Timeout` also raises
  `OperationCanceledException`, and that is a fault, not a cancellation.
- **Map every parse failure at an unauthenticated boundary to a 400.** The exception depends on the target type: a
  duplicate key raises `JsonException` for a typed model and `ArgumentException` for a `JsonObject`.
- **Keep a pre-check inside the fail-closed `try`**, with the same acceptance rules as the verified path.
- **Do not skip what you cannot serve.** A supported suite or context that fails to load is a build defect, so
  throw. Add a test that loads it through the production path and signs end to end.
- **Size work limits for the largest valid input:** a ten-entry chain, array-form proofs, long action lists.
  Report an exhausted limit separately from unsupported vocabulary.
- **Count work, not size.** A new member, term, context or canonicalization needs a charge in
  `CanonicalizationBudget`. A check that canonicalizes comes after the cheaper ones, and a second walk over the same
  proofs repeats their cost.
- **Read a time again after a wait.** A date that was checked before a lookup or a store call may have passed when the
  answer comes. Check it again before you rely on it, and decide what happens if it passed.
- **Finish every check that needs no signature before you call `IDidSigner`.** It may be a remote and audited key
  service. Count its calls in the test of the refusal.

## Keeping the contract true

- Apply a new profile rule to both the typed model and raw wire JSON, at issuance as well as verification, on
  every path: chain, standalone proof, envelope invocation, Data Integrity invocation, revocation.
- Before adding a call to a resolver or store, search its interface docs for "only when" and "never". Update the
  contract and test the new failure mode.
- Every sentence promised in an API doc gets a test that fails when the sentence is false.
- A new `JsonSerializer` call in `src/` takes a `JsonTypeInfo`: from `ZcapJsonOptions.TypeInfo<T>()` in general, from the
  registration for a caveat (it carries the strict options), from `ZcapAspNetCoreJsonOptions` in the adapter, and from
  the `options` passed in inside a converter. A new wire type goes into `ZcapJsonContext` (or
  `ZcapAspNetCoreJsonContext`) and the byte-identity tests.

Next: write the tests with `zcap-security-tests`, then run `zcap-red-team` before the PR.

---
name: zcap-red-team
description: Adversarial review of zcap-dotnet code before it goes to a PR. Use when a change to logic in src/, or to example code that verifies, enforces or handles requests, is ready for review or about to become a PR, when NetCrypto, NetDid, DataProofs or NetCid is bumped, when the owner asks for an adversarial, exploit or red-team pass, and after fixing a security finding from any reviewer. Holds the briefing rules and the attack list built from this repo's real findings.
---

# Red-team pass

Required before opening a PR that changes logic in `src/`, changes example code that verifies, enforces or handles
requests, or bumps NetCrypto, NetDid, DataProofs or NetCid. Reviewers found a resettable rate limit and an
unauthenticated 500 in the examples, which people copy. Working tests and a green interop run show that the code
works, not that it cannot be abused: the first pass on the invocation verifier found a critical forgery with every
test green. Docs, a version number or any other dependency do not need one.

## Running it

1. Commit the work first. An agent told to review `git diff origin/main...HEAD` sees nothing uncommitted.
2. Give one fresh agent the goal, the commit range, the relevant part of `architecture.md` and this file. State which
   paths changed. Do not say you believe the change is safe.
3. Require proof. Each finding needs a runnable probe against the real verifier with real signatures, the observed
   outcome, and the same probe on the base commit in a separate `git worktree`, so regressions and old behaviour
   are told apart.
4. Leave the checkout alone while the agent reads it: no `git stash`, no branch switch.
5. Try to refute each finding yourself before acting on it. A plausible but wrong bypass wastes a review.

One agent is the default. Offer a multi-agent workflow for a large change, with its rough cost, and let the owner
decide.

## Attack list

**Hide a restriction from the verifier**
- Rewrite `allowedAction`, `expires`, `invocationTarget` or `capabilityAction` after signing.
- Restate a signed term where the model does not read it: `@nest`, `@included`, `@graph`, a full-IRI or prefixed key,
  an inline alias, a nested object with the capability's own id.
- Do the same to an embedded ancestor, and to the leaf and its ancestor together.
- Swap positions: where a capability describes a second capability that refers back to it, write the second at the top
  and nest the first.
- Put `@context` on a proof, or leave a required context off the document.
- Put another node of the signed graph on top: `@included`, `@reverse`, and a reference cycle, which needs no keyword.
  Compare canonical bytes first; if they match, only zcap's own check can refuse it.

**Identifiers**
- Ids and targets with `[`, `]`, a second `#`, spaces, non-ASCII, encoded or literal dot segments, a default port,
  uppercase scheme or host, a trailing invisible character. Check that each yields the expected triple or is refused.
- A forged copy of a victim's id under the same root, under another trusted root, and on another verifier that
  shares the store.
- Another spelling of a DID as delegator, as recipient and as an extra listed controller.

**Proof sets and ancestry**
- Strip, swap, reorder or duplicate a proof, or its `verificationMethod`, at the leaf and one level deeper.
- Respell a genuine proof without touching a signed statement: an id as `{"id": …}`, a term as its IRI, an array of
  one, a null in an array, a blank node identifier as `id`, an embedded parent without its `@context`. Then ask what
  the verifier no longer sees.
- A proof that leads to two chains, the first refused for good. What the second one says must still count.
- A forged leaf proof below an ancestor or a root that cannot be looked up, and a genuine one there. Only the
  signature tells them apart, and the walk ends before it.
- A resolver that throws on what a junk proof names. What is remembered from it must not decide for a genuine signer.
- A junk proof beside a valid one, in both positions. The valid one must still pass, unless the junk is unsupported
  content, which refuses the whole capability by design.
- Enough expired proofs to fill the 16-chain limit before the valid one, at the leaf and in an embedded parent.
- The same with whatever one path follows and another does not. One junk proof in front, whose embedded parent repeats
  its own proof 15 times in another spelling, costs verification one chain and a more lenient reader all sixteen.
- A revoked ancestor re-presented with its proof removed or re-signed, and one revoked under only one co-signer.

**Invocation and revocation**
- Replay the request at another target, action, root or verifier (confused deputy).
- Replay after the nonce expires, with `created` at each edge of the window and in the future. Do the same with each
  lookup, and the store itself, slower than the time that is left, and with a proof's own `expires`. For a revocation,
  look at what was recorded and not only at the answer.
- Dates .NET reads but XSD does not (a time alone, a date alone, a space for the `T`, a month name) in the capability's
  `expires`, a proof's `created` and a proof's own `expires`, at the leaf, on an ancestor and on one co-signer. Look
  for a path that skips a date it cannot read. Such a capability must stay revocable.
- Alternate holder-chosen fields (`created`, invocation id) to reset a caveat handler's budget.
- Revoke with a root the caller supplies, and with a root unrelated to the capability.
- A revocation that returns `true` while a copy with any subset of the presented proofs verifies, now or once an
  outage ends: a co-signer, a second parent copy or a root that cannot be looked up, 17 chains, a record that lapses.
- The reverse: a holder or an outsider who keeps a revocation from ever returning `true`.
- A store that pauses between its read and its return, with a write in the pause. Look for a read followed by a delete
  or a write by key: it acts on whatever the key holds by then.
- A store that loses, delays, reorders, rounds or replays a write while the key already holds a lapsed or shorter record.
  "A record is there" does not mean that this one is.

**Malformed input** (raw strings, in Development and in Production; expect a 4xx with a fixed message and no exception detail)
- A duplicate key at the top level and nested, `[]`, `{}`, `null` members, wrong JSON types, a lone surrogate, an
  oversized body, nesting past the limit.
- The largest valid chain with array-form proofs, which must still verify.
- Input whose cost grows faster than its size: measure CPU time at two sizes, on every path, with one proof and with
  sixteen.
- Long and distinct strings, to see what a cache keeps.

**Faults**
- A resolver, store or handler that throws, times out or returns something unrelated. Expect a denial, and a fault for
  one controller must not stop the check of the next.
- Faults in a proof set: on a link that two valid chains share, failing once and then working; beside a revoked
  chain; in more proofs than the search limit; and a quiet one in front of one that deserves a Warning. Count the
  lookups and the Warnings that one call costs.
- A resolver that wraps its failure, or reports it as metadata (`internalError`), beside one that throws it.
- A value that makes a check throw, placed below a revoked link. Attenuation runs before revocation, so a fault there
  hides `Revoked`. Include the holder who adds the caveat to a capability that had none, and caveat converters that
  keep the options or JSON of an earlier call, serialize while they read, check what they wrote, use their own thread,
  or call back into the library.

Ask of every "exceptions are handled" claim which ones are exempt and whether production can raise them.

**Calls into application code**
- Trace every call the change makes into getters, converters, `Validate`, `IsAttenuationOf`, handlers and stores, and
  compare the number, the order and the ambient state (`AsyncLocal`, ambient options) with the base. Do it alone and
  from inside another call, because application code may call the library back. An extra read of a getter can change an
  answer, however harmless the getter looks.

## After a finding

- Re-run the original attack and its variants: strip, swap, reorder, duplicate, one level deeper, both orders. Several
  first fixes here closed only the case that was shown.
- Add a regression test under `zcap-security-tests`, and add the attack to this list if it is new.
- Fix it or file an issue. When you document a limitation instead, probe the obvious generalizations and state the
  widest reach you could reproduce, not the first example.

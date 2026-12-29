# Plan — #176: honour a proof's own `expires`

Branch: `176-proof-expires`. Approved by the owner on 2026-12-28, as recommended.

Owner's intent: a proof signed with a past or malformed `expires` must not verify. Release 7.0.0 carries the
change.

## Context

Data Integrity lets a signer put `expires` on a proof, separate from the capability's. zcap keeps it as
extension data and the signature covers it, but the verifier never read it. On the base, a past or `"garbage"`
value was `Valid` on every path. DataProofs checks it only in its pipeline, which zcap does not use.

A holder cannot remove or change a signed `expires`, but could add `"expires": null` to a proof: null makes no
RDF statement, so the signature still verified.

## Decisions

- **A.** Enforce it.
- **B.** Delegation proof: passed is `Expired`, malformed is `InvalidProofTime`. Invocation proof: both are
  `StaleProof`.
- **C.** Compare with the verifier's current time, without skew. Never with the invocation's `created`, which the
  invoker could backdate.
- **D.** An expired or malformed date fails that proof alone. A null member or wrong JSON type refuses the whole
  capability.
- **E.** A revocation request's own `expires` is enforced. The delegation proofs of the presented chain are exempt,
  for chain authorization and for the co-signers recorded. The standalone path's ancestor walk enforces.
- **F.** Null proof members are refused on every proof path.
- **G.** The owner decided on 2026-12-29: the last read of a capability's own `expires` and of a delegation proof's `expires`
  stays where it is, after the delegators are resolved. Only the invocation's own `expires` is read later.
  `architecture.md` states the last read of all three.

Not included: the loose `ZcapTimestamps` parser, and null members on the capability itself.

## Steps

- [x] Tests that fail on the base: `ProofExpiryTests`, `NullProofMemberTests`
- [x] `VerificationService`: read `expires` for delegation, invocation and revocation proofs; revocation exemption
- [x] `CapabilityProfile`: refuse null extension members, typed and as wire JSON
- [x] Doc comments, `CHANGELOG.md`, `README.md`, `architecture.md`, requirements
- [x] Full build, tests, examples, interop and AOT
- [x] Each guard removed in turn, to see its test fail
- [x] Red-team pass
- [x] Rebased on #175: one null rule in `CheckProofMember`, shared by typed and wire proofs
- [x] Rebased on #179: `Revoked`, then `CouldNotVerify`, then the last failure; tests for each interaction
- [x] Everything run again, and a new red-team agent in two rounds, before and after the rebase on #179
- [x] PR #198
- [x] First review: the three points below, with tests, mutations, a red-team pass and every suite again

## Results

Before the review. The numbers after it are under "First review".

| Check | Result |
|---|---|
| New tests on the base (3ce76b2) | 87 of the first 172 cases fail; the rest are controls or were already refused |
| `dotnet build` / `dotnet test ZcapLd.sln` | No warnings; 1371 Core and 89 ASP.NET tests pass |
| `ZcapLd.Interop.Tests`, `run-interop.sh` | 1 test; 12 + 118 checks pass |
| Examples, demo walkthrough, file-based app | 18 checks, exit 0, 12 checks |
| Native AOT sample (osx-arm64) | 18 checks; no IL warnings from ZcapLd, DataProofs or NetCid |
| 21 guards removed or altered, one at a time | Each makes at least one new test fail |

**First red-team pass.** One agent, with probes on the branch and on the base. It found no way to authorize
something that should be refused.

1. *Regression, fixed.* Every chain under an expired proof counted toward the 16-chain search limit, so 16 lapsed
   proofs hid a valid one that 6.0.1 accepted. The search no longer follows a proof past its own `expires` while its
   set has a live one. Revocation still follows all of them. A denial now also names the live proof's reason, such
   as `Revoked`, in either proof order. The second pass showed that this was not enough.
2. *Follows from decision E, documented.* If a delegator reissues a parent under the same id without one of its
   controllers, that controller can still revoke a child of the new copy after the old copy's proof expired. Same
   result on the base. It needs two different documents with one id.
3. *Moved to #195.* A revocation request that presents a lapsed chain before a live one is recorded on the lapsed
   one only. On the base, one chain also survived when a capability verified on two. #195 fixes both, with its own
   plan and PR; until it merges, `architecture.md` describes the limit.

**Second red-team pass**, by a new agent. Again nothing was authorized that should be refused.

Round one, after the rebase on #175:

1. *Regression, fixed.* A junk proof whose `expires` is not valid UTF-8 made the chain search throw, so it vetoed a
   valid proof. Such text now counts as malformed.
2. *Regression, fixed.* Two copies of a parent and one expired proof were enough to reach the 16-chain limit and hide
   the renewed copy. A link whose proofs have all lapsed is no longer followed and does not count.
3. *Fixed.* The date was read only before the key lookups, so a slow DID host could carry a call past it. It is now
   read again after them.
4. *Not a regression, reported for #195.* Expired proofs still count when revoking, so they can stop the live chain's
   controller from revoking the full copy. The revocation returns false. One expired proof is enough when the links
   below it are co-signed. Revoking a copy trimmed to the live chain works.

Round two, after the rebase on #179 and these fixes. 2,000 random proof sets gave the outcome that the documented
order predicts.

1. *Regression, fixed.* Checking an id canonicalizes it, and lapsed chains no longer count, so 1,500 junk proofs
   cost 2.3 s where the limit used to stop them after 67 ms. The chain search no longer checks the ids that a chain
   lists; it already checks each link's own id, and a complete chain lists no others. Now 85 ms. The root's id is
   still checked before the resolver sees it.
2. *Documented.* The date is last read after the last delegator is resolved. It can still pass while the revocation
   store, the invoker's DID or a caveat handler answers, exactly like the capability's own `expires`.
3. *Accepted, documented.* Proofs that lapse while the search is running still count. A retry filters them out.

**Null inside `revocationMetadata`.** Allowed by the profile, because the metadata is one signed JSON literal and its
content is data. The revocation path then refuses the request, as for every metadata value that is not a string.

## First review

1. **A non-string `expires` got different answers typed and as wire JSON.** It failed one candidate on the wire, against
   decision D. `CheckProofMember`, which both forms share, now requires a string, after the null rule so that null keeps
   its own message. No other member changes. A malformed string still fails its own proof only.
2. **The invocation's own date was read at different times in the two formats.** Both now read it before the first
   lookup and again just before the nonce store is asked. An invocation that expires during a lookup is `StaleProof` and
   keeps its nonce. The early read makes the envelope report `StaleProof` before any failure of the chain, as the Data
   Integrity format already did. The order in which the envelope checks `created` and the proof purpose is unchanged.
3. **The 16-chain rule promised too much.** `architecture.md` and the changelog now say that a link's proofs are filtered
   once, when the search reaches the link, that proofs expiring during the search can still count, and that a retry can
   then succeed.

A new red-team agent looked at both invocation paths: slow lookups at every step, 24 concurrent calls with one nonce,
caveat handlers, 15 proof members with 14 JSON values each, and other spellings of the member. It found no defect in the
change. It found four inaccurate passages in the documentation, which are corrected.

| Check | Result |
|---|---|
| New cases on the reviewed code (1f247ee) | 15 of 23 fail; the other 8 are controls |
| `dotnet build` / `dotnet test ZcapLd.sln` (Release) | No warnings; 1394 Core and 89 ASP.NET tests pass |
| `ZcapLd.Interop.Tests`, `run-interop.sh` | 1 test; 12 + 118 checks pass |
| Examples, demo walkthrough, file-based app | 18 checks, exit 0, 12 checks |
| Native AOT sample (osx-arm64) | 18 checks; warnings only from Newtonsoft.Json |
| 11 guards removed or altered, one at a time | Each makes at least one new test fail |

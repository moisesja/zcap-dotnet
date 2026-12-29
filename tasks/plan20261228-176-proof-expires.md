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
- [ ] Everything run again, a second red-team pass over the final code, PR

## Results

| Check | Result |
|---|---|
| New tests on the base | 61 of the first 82 cases failed; the rest are controls or were already refused |
| `dotnet build` / `dotnet test ZcapLd.sln` | No warnings; 994 Core and 89 ASP.NET tests pass |
| `ZcapLd.Interop.Tests`, `run-interop.sh` | 1 test; 12 + 118 checks pass |
| Examples, demo walkthrough, file-based app | 18 checks, exit 0, 12 checks |
| Native AOT sample (osx-arm64) | 18 checks; no IL warnings from ZcapLd, DataProofs or NetCid |
| 14 guards removed or altered, one at a time | Each makes at least one new test fail |

**Red-team pass.** One agent, with probes on the branch and on the base. It found no way to authorize something
that should be refused.

1. *Regression, fixed.* Every chain under an expired proof counted toward the 16-chain search limit, so 16 lapsed
   proofs hid a valid one that 6.0.1 accepted. The search no longer follows a proof past its own `expires` while its
   set has a live one. Revocation still follows all of them. A denial now also names the live proof's reason, such
   as `Revoked`, in either proof order. What remains: when only the embedded parents' proofs expire, a child
   re-signed over seven or more renewed copies still reaches the limit.
2. *Follows from decision E, documented.* If a delegator reissues a parent under the same id without one of its
   controllers, that controller can still revoke a child of the new copy after the old copy's proof expired. Same
   result on the base. It needs two different documents with one id.
3. *Moved to #195.* A revocation request that presents a lapsed chain before a live one is recorded on the lapsed
   one only. On the base, one chain also survived when a capability verified on two. #195 fixes both, with its own
   plan and PR; until it merges, `architecture.md` describes the limit.

**Difference from decision D.** A non-string `expires` on a proof inside a wire-JSON parent fails that candidate
only, not the whole capability. It still never verifies.

**Null inside `revocationMetadata`.** Allowed by the profile, because the metadata is one signed JSON literal and its
content is data. The revocation path then refuses the request, as for every metadata value that is not a string.

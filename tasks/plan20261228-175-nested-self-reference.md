# Plan for #175: refuse a capability's own terms in a nested object

Branch: `175-nested-self-reference`. Approved by the owner on 2026-12-28, as recommended.

Owner's intent: close the authorization bypass in #175 before `core-v7.0.0` is tagged.

## Problem

The delegation proof covers RDF statements about the capability's id. The verifier reads the capability's top-level
members. When the delegator signed a member that refers to the capability's own id, a holder can move `allowedAction`
under that reference: the statements, and so the proof, are the same, but the verifier sees no action limit.

Found while reproducing on a818475, beyond the report:

- It works under every ID-typed term of zcap/v1 that the model does not read, in arrays, and at any depth. It also works
  under any term when the delegator signed the reference as an object (`{"id": …}`).
- A parent that limits actions is not a safe floor. If the parent refers to its own id too, the holder can alter both.
- The standalone proof check could be shown an expired link as current, by moving `expires`.
- **Swapped top level.** If the delegator signed a second, complete capability inside an extension member, and it refers
  back, a holder can write that one at the top and nest the first. It verified with its own actions.
- `controller`, `invocationTarget` and `parentCapability` moved the same way were already refused by other checks.
- A proof that refers to its own id does not verify: DataProofs requires that nothing points at the proof node.

## Decisions

1. **R1, when signing and verifying:** refuse a nested object that carries the id of the capability containing it.
2. **R2, when signing and verifying:** refuse `allowedAction`, `invocationTarget` or `parentCapability` in any object
   that is not a capability or a proof. Only R2 stops the swapped top level: there the nested object's id differs
   from the outer one. `expires` and `controller` are not on the list, because embedded key objects carry
   `controller`, and R1 already stops both from being hidden.
3. **R3, when signing only:** refuse a new capability that names its own id in an extension member, even as a plain
   string. 6.x verifiers accept altered copies, so not issuing the shape is the only protection there.
4. **Verification keeps accepting an unaltered plain-string self-reference.** It is harmless once altered copies are
   refused, and refusing it would also stop such a capability from being revoked with a signed request.

Not chosen: refusing every self-reference when verifying (breaks issued capabilities), refusing all nested objects in
extension members (breaks ordinary ones), and comparing the model with the canonical N-Quads (canonicalizes every link
again and does not stop the swapped top level).

The rules live in `CapabilityProfile`, so the existing exception applies: unsupported content in any proof-set member
refuses the whole capability.

## Steps

- [x] Rebase on `origin/main`.
- [x] Tests in `RestatedTermTests` that fail on the base.
- [x] R1 and R2 in `CapabilityProfile.Validate`; R3 in a helper that `SigningService.SignCapabilityAsync` calls.
      Leave the proof code in `CapabilityProfile` alone: #176 changes it.
- [x] CHANGELOG (inside 7.0.0), README, architecture.md, the requirements, the caveat profile, the red-team attack list.
- [x] Remove each guard and watch its test fail.
- [x] Solution, examples, demo walkthrough, interop, AOT publish, file-based app. Cover P-256 and a caveat registry.
- [x] Red-team pass on the commits.
- [x] PR that closes #175.

## Results

- **Tests.** 76 cases in `RestatedTermTests`, 10 of them older. On unmodified `main` (850adc9) 52 fail; the other
  24 are the older cases, controls, and pins of what DataProofs refuses. The cases cover the envelope and Data Integrity
  invocations, the chain, the standalone proof check, revocation, P-256 and a verifier with a caveat registry.
- **Guards.** With R1, R2, R3, the array path, the raw-ancestor path, the depth path or the caveat exemption removed in
  turn, at least one test failed each time.
- **Checks.** Solution build without warnings; 1027 core and 89 adapter tests; examples (18 checks); revocation demo
  walkthrough; file-based app (12 checks); interop harness after a clean `npm ci` (12 checks and 118 profile checks) and
  its test project; native AOT publish and run on osx-arm64 (18 checks).
- **Red-team pass.** One fresh agent found no authorization bypass in the change. Changes made after it:
  - The changelog said that revoking the original stops every altered copy on 6.x. That is false for the swapped top
    level, whose id is another one. Corrected.
  - 7.0.0 rejects a signed revocation of a capability that it refuses. Documented, with the operator record to use
    instead, and tested.
  - The rules also cover trusted roots, and a root from a resolver then gives `CouldNotVerify`. Documented and tested.
  - The signing check threw an undocumented exception type for a string that is not valid UTF-16. Fixed and tested.
- **Review of PR #191.** The typed path exempts a revocation proof's `revocationMetadata` from the member-name rules; the
  wire-JSON path did not, and R2 extended that older difference to three ordinary names. Both paths now share one check
  for a proof's extension members. `ProofMemberParityTests` compares them, and shows that metadata added to a delegation
  proof is still refused on every path. A second red-team pass found no wrong acceptance, but the exemption had taken
  metadata out of the inspection limits on the wire path. Its values now count in both forms.

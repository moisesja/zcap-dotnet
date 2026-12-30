# Plan — #185: read only `xsd:dateTime` in `ZcapTimestamps`

Branch: `185-strict-timestamps`, from `origin/main` @ c53954e. Approved by the owner on 2026-12-28, as recommended.

Owner's intent: a signed end date must end the capability. `expires: "23:59:59"` parsed as today at every check, so the
capability never expired, and a time-only `created` made a captured invocation replayable on another day.

## Decisions

1. **Refuse `2099-12-31` and `2099-12-31 00:00:00Z`** (owner). ZCAP v0.4.0 requires an `expires` "that expresses an XSD
   date-time", and neither value does. One rule is simpler, and it can be loosened later without another major version.
2. **Refuse a missing `expires` on the standalone path too** (owner). `VerifyCapabilityProofAsync` reported it as valid,
   at the leaf and at an embedded ancestor.
3. **Parser and verifier guard go in one commit.** The standalone path skipped its expiry check when the date was
   unreadable, so the parser alone turns `12/31/2020` from `Expired` into `Valid`.
4. **Not in `CapabilityProfile`.** The profile also runs before a revocation, so a check there would make the capability
   impossible to revoke. The guard is off for revocation authorization and for the co-signer sweep.
5. **Shape check, then the existing parser.** The accepted set only shrinks, and an accepted value keeps its instant.
   No offset still means UTC. `24:00:00`, the year 0000 and years without four digits stay refused, although XSD allows
   them.
6. **Signing refuses an unreadable `expires`**, and so do `ValidateCapabilityAsync` and delegating from such a parent.

## Steps

Part one, on c53954e:

- [x] `ZcapTimestamps`: shape check, exceptions documented.
- [x] `VerificationService`: refuse a null `ExpiresAt` in `VerifySingleDelegationProofAsync`, except for revocation.
- [x] `SigningService` and `CapabilityService`: the issuance checks.
- [x] `StrictTimestampTests` and `ZcapTimestampsTests`. Remove each guard and watch a test fail.
- [x] Solution tests (1,040 Core, 89 ASP.NET), `ZcapLd.Examples` and the revocation demo walkthrough.

Part two, after #175, #176 and #179 were merged:

- [x] Rebase on 295abbc and read the target files again. #176's reader of a proof's own `expires` goes through
      `ZcapTimestamps`, so it follows the stricter rule with its own outcomes: `InvalidProofTime` on a delegation proof,
      `StaleProof` on an invocation proof. No other date parser came in.
- [x] Rebase again on 7aaefbf, after #186. Its wrapper around caveat code stays; this change calls none.
- [x] One check for a missing `expires` instead of two. `VerifyBuiltChainAsync` had its own, which the new one in
      `VerifySingleDelegationProofAsync` makes unreachable.
- [x] Tests for a proof's own `expires`, and for two copies of one parent of which one has an unreadable date.
- [x] XML docs, `CHANGELOG.md` `[7.0.0]`, `README.md`, `architecture.md`, the requirements,
      `docs/REVOCATION-INTEGRATION.md`, and one attack for the `zcap-red-team` list.
- [x] Solution tests, examples, interop harness, `ZcapLd.Interop.Tests`, both AOT samples.
- [x] `zcap-red-team` on the rebased commit, and again on the corrections.
- [x] Pull request.

## Results

Part one:

- With the new tests on the base source, 104 of 141 fail. With the parser change and no guards, 53 fail.
- Each guard was removed on its own in a throwaway worktree, and tests failed every time. One mutation survives: `\d`
  for `[0-9]`, because .NET's date parser refuses non-ASCII digits itself.
- The replay was reproduced on the base with the test process's clock moved forward: `Replayed` in the same minute,
  `StaleProof` after an hour, `Valid` after a day, in both invocation formats. That probe needs a macOS clock shim, so
  the committed tests check that the value is refused instead.

Part two, on 7aaefbf:

| Check | Result |
| --- | --- |
| `dotnet build ZcapLd.sln -c Release --no-incremental` | no warnings |
| `dotnet test ZcapLd.sln -c Release` | 1846 Core and 89 ASP.NET tests pass |
| `ZcapLd.Examples`, demo walkthrough, file-based app | 18 checks, exit 0, 12 checks |
| `interop/run-interop.sh`, `ZcapLd.Interop.Tests` | 12 and 118 checks, 1 test |
| Native AOT publish and run (osx-arm64) | 18 checks; the only publish warnings come from Newtonsoft.Json |
| New tests with the source of `main` | 124 of 165 fail; the others are controls or were already refused |
| New tests with the parser change alone | 58 of 165 fail |
| 16 guards and parser rules, each removed or weakened alone | tests fail for 15; `\d` for `[0-9]` survives, as above |

Red team: no date got a capability, proof or request accepted that should be refused, and no `xsd:dateTime` that
chain verification accepts on `main` is refused. Its findings, all corrected:

- The test with two copies of a parent also passed without the guard, because one revocation covered both copies.
  Each copy now has its own signer.
- The advice to give an operator's revocation record the date of one copy could drop the record while another copy of
  the same id was still current. The guide now says to leave the date out, or to choose one after every copy's.
- Several sentences claimed too much. An empty `created` on a delegation proof counts as missing. An instant outside
  the UTC years 0001 to 9999 is refused as well. Issuance looks at the new capability and its direct parent only. A
  delegation without its own date copied the parent's string. The migration advice left out a proof's own `expires`
  and the outcomes of a proof set. A revocation record covers its delegator's copies only.
- The corrections had dropped the only assertion that the signed revocation path stores no retention date. It is back.

A P-256 pass over the same paths and fields found nothing. The red team saw the change on 295abbc. After the rebase on
7aaefbf, `git range-diff` shows the same changes under `src/`; only a neighbouring line differs, the caveat wrapper of
#186.

## External review of 57b0465

Four changes, in new commits on top of 57b0465:

1. **Refuse to issue a delegation without a date.** A root has no `expires` to inherit, so `DelegateCapabilityAsync`
   without the argument signed a capability that every verification path refuses. An explicit `expires` still wins, and
   a dated parent's is still inherited as written. With neither, the method throws before it resolves a key. So does
   `SignCapabilityAsync` for a capability with a `parentCapability`; one without a parent is signed as before.
2. **Seconds are 00 to 59 in the form itself**, as in XSD 1.1, so the answer does not depend on what .NET supports on a
   host. Not tested on Windows.
3. **A test for an empty `created`** that the signature covers: `Valid` by default, `InvalidProofTime` with
   `RequireDelegationProofCreated`.
4. **Migration text.** `VerifyCapabilityProofAsync` returns `false`; the detailed method reports the outcome. Finding
   capabilities that no longer verify and listing every date in another form are now separate steps, because a co-signed
   capability can be `Valid` through its other proof.

- [x] Issuing checks, with key lookups and signatures counted in the test. Two older tests issued an undated delegation
      through the service; they now sign it with the test fixture, so revoking one stays covered.
- [x] Seconds rule, tested on the pattern directly, because .NET refuses second 60 itself on the machine used here.
- [x] CHANGELOG, README, package README, architecture, requirements and XML docs. The examples, demo and interop code
      already pass a date.
- [x] Remove or weaken each new guard and watch a test fail.
- [x] `zcap-red-team` by a fresh agent on `57b0465..ec1c328`, then every suite on the corrected commit.

| Check | Result |
| --- | --- |
| `dotnet build ZcapLd.sln -c Release --no-incremental` | no warnings |
| `dotnet test ZcapLd.sln -c Release` | 1860 Core and 89 ASP.NET tests pass |
| `ZcapLd.Examples`, demo walkthrough, file-based app | 18 checks, exit 0, 12 checks |
| `interop/run-interop.sh`, `ZcapLd.Interop.Tests` | 12 and 118 checks, 1 test |
| Native AOT publish and run (osx-arm64) | 18 checks; the only publish warnings come from Newtonsoft.Json |
| Tests for dates and a missing `expires`, with the source of `main` | 131 of 177 fail, without the 5 that ask the new pattern itself |
| The same tests with the parser change alone | 59 of 182 fail |
| 23 guards and parser rules, each removed or weakened alone | tests fail for 22; `\d` for `[0-9]` survives, as above |
| The CHANGELOG's listing, run as published | right for clean, nested and co-signed capabilities, a proof's own `expires` and an empty `created` |

Red team: with `ParentCapability` and `Expires` in every combination of missing, empty, blank and real values, nothing
with a parent was signed without a date, and neither method resolved a key before it refused. 151,208 date strings
read the same as at 57b0465. Two unusual ways to issue a dated delegation are now refused, and stay so: an
application's own `ISigningService` that adds the date after `DelegateCapabilityAsync` has checked for one (the
CHANGELOG says so), and a draft with the date in an extension member instead of `Expires`. The red team also corrected
the migration notes: what to do with a listed date, which other members the listing includes, that an expired parent
can be reported first, and that 6.x issued capabilities without an `expires`.

## External review of 651cbf5

Two changes, in new commits on top of 651cbf5:

1. **A delegated parent without an `expires` is refused with and without a date for the child.** This replaces "an
   explicit `expires` still wins" above for such a parent: the child would embed a link that every verification path
   refuses. The message says to reissue the parent; "Pass expires" stays for a root. A parent is delegated if it has a
   `parentCapability` or a delegation proof, since a root has neither.
2. **Every missing `expires` can be listed.** Another copy of a parent can make the result `Valid`, so the migration
   notes now say to look at each embedded delegated copy, and the published code does.

Dates further up the chain stay with verification. A proof set can embed several copies of an ancestor, and a child
verifies through any good one, so a check of one copy would refuse valid flows. Following every proof would repeat the
verifier's chain search. The documents say to verify a parent from elsewhere first.
`Issuance_LeavesTheRestOfTheChainToTheVerifier` keeps such a flow working.

- [x] `DelegateCapabilityAsync`, with `Issuance_RefusesADelegationWithoutADate` extended: each undated parent with and
      without a child date, no key lookup and no signature, and the same date `Valid` under a root and a dated parent.
- [x] CHANGELOG, README, package README, architecture, requirements and XML docs.
- [x] Remove or weaken each guard and watch a test fail.
- [x] `zcap-red-team` by a fresh agent on `651cbf5..9879409`, then every suite on the corrected commit.

| Check | Result |
| --- | --- |
| `dotnet build ZcapLd.sln -c Release --no-incremental` | no warnings |
| `dotnet test ZcapLd.sln -c Release` | 1862 Core and 89 ASP.NET tests pass |
| `ZcapLd.Examples`, demo walkthrough, file-based app | 18 checks, exit 0, 12 checks |
| `interop/run-interop.sh`, `ZcapLd.Interop.Tests` | 12 and 118 checks, 1 test |
| Native AOT publish and run (osx-arm64) | 18 checks; the only publish warnings come from Newtonsoft.Json |
| The issuing checks, removed or weakened in 13 ways, one at a time | tests fail every time |
| The CHANGELOG's listing, run as published | right for clean, nested, co-signed and two-copy capabilities, in both proof orders |

Red team: every refusal came before a key was resolved, and following each message and each migration step gave a
capability that verifies. No realistic flow is newly refused; a root object that itself carries a `parentCapability` or
a delegation proof now counts as delegated. Its findings, all corrected:

- The message for a parent with an unreadable date did not say to reissue it. Editing the date breaks the signature.
- Nothing tested a proof set that starts with another kind of proof, or a root object with such a proof.
- Two sentences said that issuance does not look at the parent or its ancestors; it does not check their dates. The
  migration notes left out the order of revocation, and the introduction covered the direct parent only.

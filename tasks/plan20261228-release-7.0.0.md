# Release ZcapLd.Core and ZcapLd.AspNetCore 7.0.0

The owner asked to drive the release: one orchestrator agent for each open milestone issue, in parallel where possible,
each following `AGENTS.md`; an external reviewer for every PR; and this plan updated after each merge. The owner approved
this plan on 2026-12-28.

Branch: `release-7.0.0`, from `origin/main` @ a818475 with `--no-track`.

## Decisions

- **Version 7.0.0, not 6.0.1.** 6.0.1 has been on nuget.org for both packages since 2026-11-10, and a version number
  cannot be reused. `main` already holds the unreleased 7.0.0 (#174, PR #178). The owner confirmed 7.0.0 with the same
  five issues and moved them to the 7.0.0 milestone.
- **Fixes go in the `[7.0.0]` changelog section**, because `core-v7.0.0` is not tagged. The release PR checks the
  section as a whole, including its date.
- **Each issue's plan needs the owner's approval before its edits start.** #181 is the exception: one mechanical
  lockfile update with its acceptance criteria in the issue.
- **Review is external.** `gh` runs as the PR author, so GitHub refuses a formal approval. A review counts as approval
  only when it recommends merging at the PR's current head commit. A later push makes it stale. No agent posts reviews.
- **The driver merges a PR once it has that approval and its CI is green** (owner, 2026-12-28). Merges go one at a time,
  and the remaining branches rebase after each.
- **Checking a capability never deletes revocation records** (#195, owner, 2026-12-29). A lapsed record is only ignored, and
  each store removes its own. A check that deleted one could also remove a revocation written at the same moment.
- **A bad proof does not make verification refuse the capability** (#195, owner, 2026-12-29). A revocation records what it
  could confirm and returns `false` when it cannot be sure. The revocation guide says what to do then.
- **Expiry dates that pass during a call** (#176, owner, 2026-12-29). The capability's own `expires` and a delegation
  proof's are last read after the delegators' lookups, and stay that way. The invocation's own is read again just before
  the nonce is used, in both formats, as the review of PR #198 asked.
- **Only what must be fixed joins this release** (owner, 2026-12-29). Other older problems are filed without a milestone.
- **Four security fixes were prepared in a private fork** and merge together, with the release preparation in the same pull
  request, so that they do not sit on `main` for long before 7.0.0 is on nuget.org:
  - GHSA-g6wg-665g-gvxc: a Data Integrity document's `id` is bound to its signature.
  - GHSA-hphw-92vh-mr52: a nonce is kept for as long as the date of its request is accepted.
  - GHSA-pxrq-q69c-7pg3: the canonicalization work of a capability or document is limited. The owner accepted the CPU time
    that the largest accepted input still costs, and accepted shipping the limit without an independent adversarial pass.
  - GHSA-wcrh-8q7j-gw95: the IRI cache is limited in size.
- **Tagging is not covered.** It publishes to nuget.org for good and needs a separate go-ahead.

## Issues

| Issue | Subject | Branch | PR | State |
| --- | --- | --- | --- | --- |
| #175 | A nested object with the capability's own id hides `allowedAction` | `175-nested-self-reference` | #191 | Merged (f9e427c) |
| #176 | A proof's own `expires` is never read | `176-proof-expires` | #198 | Merged 2026-12-29 as 295abbc, approved at a5418f3 |
| #177 | `Jcs` accepts an unpaired surrogate beside case-colliding names | `177-jcs-netcid-overload` | #192 | Merged (0885f0f) |
| #179 | A permanently unresolvable invoker key reports `CouldNotVerify` | `179-invoker-key-outcome` | #194 | Merged (3ce76b2) |
| #181 | `undici` advisories in the JS interop harness | `181-undici-lockfile` | #182 | Merged (c53954e) |
| #183 | No vulnerability alerts for npm, and an out-of-date harness README | `183-interop-readme` | #184 | Merged (850adc9) |
| #185 | A time without a date in `expires` means today at every check | `185-strict-timestamps` | #201 | Merged 2026-12-29 as 25ac741, approved at 1a922ed after three reviews |
| #186 | Issuing a caveat replaces an unpaired surrogate and signs the changed value | `186-caveat-surrogate` | #200 | Merged 2026-12-29 as 7aaefbf, approved at 31de29e. The owner accepted the remaining limit for resolvers, stores and signers that reuse a converter's options |
| #188 | Interop check 12 does not test the .NET signature check, and two outdated comments | `188-interop-negative-checks` | #189 | Merged (3ab0b64) |
| #195 | A signed revocation can report success while the capability still verifies | `195-revocation-reports-success` | #205 | Merged 2026-12-30 as 11053f7, approved at c0b3f12 after two reviews |

#175 is the only authorization bypass. The review of PR #178 recommended holding the 7.0.0 tags until it is fixed.
Merge order from the plans: #175 before #176, because both change the same checks in `CapabilityProfile.cs`. #177 and
#179 can merge at any point.

## Steps

- [x] Confirm the version against nuget.org and the tags.
- [x] One branch and worktree for each issue, from `origin/main` @ a818475.
- [x] The owner approves the plans for #175, #176, #177 and #179.
- [x] #175 merged.
- [x] #176 merged.
- [x] #177 merged.
- [x] #179 merged.
- [x] #181 merged.
- [x] Dependabot alerts and security updates enabled in the repository settings (#183, 2026-12-28).
- [x] #183 merged (README).
- [x] The owner approves the plans for #185 and #186.
- [x] #185 merged.
- [x] #186 merged.
- [x] #188 merged.
- [x] #195 merged.
- [x] No open issue is left in the 7.0.0 milestone (2026-12-30).
- [x] Check again for new issues and advisories just before the release PR.
- [x] Read the whole `[7.0.0]` changelog section against the merged code, and set its date. Check the other
      current-version statements: `Directory.Build.props`, the requirements document, `README.md` and both
      `PACKAGE_README.md` files.
- [x] Preflight on the release branch (`docs/NUGET-RELEASE.md`): clean Release build with no warnings, both test
      projects, the interop harness and `tests/ZcapLd.Interop.Tests`, the native AOT sample, the file-based app,
      `examples/ZcapLd.Examples`, and the revocation demo's `--walkthrough`. Open both `.nupkg` files and check the
      version, the dependencies and the README.
- [x] The private pull request with the four fixes and this preparation is reviewed and merged. CI passes on `main`.
- [x] Publish the four advisories once 7.0.0 is on nuget.org.
- [x] **With the owner's go-ahead:** tag the merge commit `core-v7.0.0`, wait until nuget.org lists the package, then
      tag the same commit `aspnet-v7.0.0`.
- [x] "After Publishing" checks for both packages, from an empty package cache.

## Gaps found on the way

Each needs the owner's choice: fix it or file it.

- Found in #181, filed as #183 at the owner's request and added to this release: nothing reports a vulnerable npm
  dependency, and `interop/js/README.md` is out of date.
- Found in #179, now part of #179: a delegator's key lookup that throws a network error returns `CouldNotVerify` with nothing logged, and
  one wrapped in `CapabilityValidationException` becomes `InvalidDelegation`.
- Found in #179, now part of #179: the revocation demo's README (line 134) and `appsettings.Development.json` (line 5) say that
  `CouldNotVerify` logs at Warning, but an unobtainable root logs at Debug.
- Found in #179, upstream in NetDid: did:webvh reports a network outage as `notFound`.
- Found in #176, filed as #185 and added to this release: `ZcapTimestamps` accepts values that are not XSD dates. `23:59:59` parses as today at every check, so a
  capability that a root controller signs with that `expires` never expires. `Dec 31` rolls over each year.
- Found in #176, filed as #190 outside this release: a holder can add null members to the capability itself (`publicAlias`, `invoker`, `referenceId`) and it
  still verifies. They grant nothing.
- Found in #176, part of #190: `[]` and `[null]` can be added to a signed proof under some names, and at the leaf a wire member named
  `CreatedAt` on a proof or `ExpiresAt` on a capability is dropped without an error. Neither affects authorization.
- Found in #176's red team, and the same on the base. Filed as #195 and added to this release: when a capability's proofs name two different copies of a parent,
  a revocation can return true and record only one chain, which can be the lapsed one.
- Found in #177, filed as #186 and added to this release: `CaveatCodec.Write` turns a lone surrogate in a caveat's string parameter into U+FFFD, so the issuer
  signs a different value than the application supplied. A lone surrogate on the wire is already refused.
- Found in #183, filed as #188 and added to this release: check 12 of `interop/run-interop.sh` does not test the .NET signature check. It changes the action to
  `write`, but the .NET CLI still expects `read`, so the refusal is `ActionNotAllowed`. Passing `write` on line 125
  fixes it. The verifier itself returns `InvalidSignature` there.
- Found in #183, part of #188: the first example in the header of `interop/js/invoke-verify.mjs` fails, and the header of
  `interop/ZcapLd.Interop/Program.cs` still says that invocation is out of scope.
- Found in #186, filed as #187 outside this release: the same replacement happens outside caveats, in `allowedAction`, `capabilityAction`, string values of a
  Data Integrity application document built in memory, and a revocation's reason and metadata. Only the application's
  own input can cause it.
- Found in #177's red team, filed as #193 outside this release: a case-insensitive `JsonObject` with colliding member
  names makes invocation verification throw instead of refusing.
- Found in #175's red team, and the same on the base. Part of #195: a holder
  can move a co-signed parent's proof under a signed member of the leaf's proof, so that a revocation made from that copy
  records only one co-signer.
- Found in #179, part of #195: when a co-signer's key lookup fails during a revocation, other than by a timeout or cancellation, the
  revocation succeeds without that co-signer, and a copy with only their proof stays usable.
- Found in #179, filed as #196 outside this release: six older, fail-closed cases where a fault gives a less exact outcome, a missing log entry, or a
  Warning for each controller. The first five are in `tasks/plan20261228231011.md` on the #179 branch.
- Found in #175's review round, filed as #197 outside this release: a junk proof whose extension member holds a number too large for a
  double (`1e999`) makes the chain check return `CouldNotVerify` for a valid capability, while the standalone check
  returns `Valid`. Reproduced by the driver at c3c4007.
- Found in #175's review round, part of #197: a proof on the wire skips some checks that a typed proof gets, so
  the library signs a child over a parent that can never verify, and an ancestor that cannot be parsed gives
  `CouldNotVerify`. With a caveat registry, a wire proof whose `type` names a caveat type is refused and a typed one is not.
- Found in #177's review round, part of #197: `CaveatProfileFixtureTests.Fixtures_RegenerateIdentically` says it compares
  byte for byte, but it reads the published files as text, so an added byte-order mark passes.
- Found in #176's second red team, older and fail-closed, filed outside this release at the owner's request: a proof whose
  chain cannot be built gives `CouldNotVerify` and can hide `Expired` (added to #196); a junk proof with bytes that are
  not UTF-8 blocks a valid proof after it (added to #197); sixteen expired copies of a parent hide a renewed one (#199).
- Found while reviewing #176 and #186, older and low risk, filed outside this release at the owner's request: the first
  registration of a caveat class decides which parameters the default attenuation rule compares (#202); `GetCaveats`
  throws an undocumented exception for text that is not well formed (#203); the standalone check accepts a chain of
  eleven (#204); a document `id` that is not well formed makes invocation verification throw (added to #193).
- Found in #185 and #195, older. The owner decided on 2026-12-29 to file such problems and to fix only what this release
  absolutely needs:
  - **In this release, as part of #195:** an operator's revocation with an end date that is not in UTC could report success
    without stopping the capability.
  - **Filed outside it:** three rare cases in which the library issues a delegation that every check refuses (#206); a
    delegated capability with a trusted root's id (#207); an embedded parent whose `expires` is not text (added to #196);
    the standalone check does not read the date of an ancestor's proof (added to #204).
- Found in the review of #195, filed as #208 outside this release: two cases of a revocation with an unreadable proof
  `expires` have no test.

## Results

- **#181** merged as c53954e on 2026-12-28 (PR #182, head 3b0c8c8). `undici` is at 6.29.2 and `npm audit` is clean. The
  harness passed 12 of 12 cross-stack checks and 118 of 118 profile checks, and `ci-interop` passed on the PR. The merge
  was made from the owner's account, not by the driver, and GitHub shows no review on the PR.
- **#183** merged as 850adc9 on 2026-12-28 (PR #184, head 0d5fdc6). The first review asked for one correction, about which
  generated values are stable. The second review, at the head commit, has no remaining concerns. `interop/js/README.md` is
  the only file changed, and the harness passed 12 of 12 checks and 118 of 118 profile checks. Dependabot alerts and
  security updates are on.
- **#188** merged as 3ab0b64 on 2026-12-29 (PR #189, head 32761a0). The first review showed that a fault whose message
  contained the expected reason still passed as a refusal. The checks now compare the exit code, the answer and the whole
  reason. The second review, at the head commit, repeated the fault tests and has no remaining concerns. The harness
  passed 12 of 12 checks and 118 of 118 profile checks. Nothing in `src/` changed. The checks compare .NET messages, so
  rewording one in `src/` means updating the harness.
- **#177** merged as 0885f0f on 2026-12-29 (PR #192, head c3429ee). The first review found no problem in the production
  code and asked for one test to compare bytes instead of decoded text. The second review, at the head commit,
  recommends merging. All 1,007 solution tests passed, and on a local merge with `main` the interop harness did too.
- **#175** merged as f9e427c on 2026-12-29 (PR #191, head c3c4007). The first review found that a proof's
  `revocationMetadata` was checked differently as a typed object and as wire JSON. Both now share one check, which also
  limits how much metadata a revocation may carry. The second review, at the head commit, found no further blocker. The
  driver tested the exact merged tree first: no warnings, 1,038 Core and 89 ASP.NET tests, the examples, and 12 + 118
  interop checks. This was the only authorization bypass in the milestone.
- **#179** merged as 3ce76b2 on 2026-12-29 (PR #194, head 34dd9a2). The first review found three things: a warning that
  could name a co-signer who had been recorded, four tests that needed a native library, and a wrong log level in the
  changelog. The second review, at the head commit, found them resolved and no remaining blocker, and the owner asked
  for the merge. On a local merge with `main`, 1,247 Core and 89 ASP.NET tests passed, and interop, the examples and the
  AOT sample did too.
- **The four security fixes and the release preparation** merged as 024d148 on 2026-12-30, from a private fork (head
  4dd7ef7). The external reviewer asked for two changes in the first review, found both resolved at 5785b5d and
  recommended merging 4dd7ef7. One remark about the README's upgrade note was left for the change that adds these
  results. CI does not run in a private fork, so it ran on `main` after the merge: 4 of 4 workflows passed.
- **7.0.0 is published** from 024d148, with the owner's go-ahead. `core-v7.0.0` was tagged on 2026-12-30 at 15:47 UTC and
  listed at 16:05, `aspnet-v7.0.0` was tagged at 16:01 and listed at 16:19. The owner asked for the second tag before
  Core was listed. That did no harm, because Core was listed first. Both logs say `Your package was pushed`.
- **Checked from nuget.org**, each with an empty package cache: a delegate, invoke, replay and revoke round trip with
  `ZcapLd.Core`, for Ed25519 and P-256, and the revocation demo's walkthrough with `ZcapLd.AspNetCore`. The published
  6.0.1 and 7.0.0 verify each other's documents.
- **The four advisories are public.** GHSA-g6wg-665g-gvxc was published at 15:41 UTC, right after the merge and about 25
  minutes before Core was listed; the other three followed at 15:59. Next time, publish an advisory only when the package
  is on nuget.org. Publishing one also deletes its private fork, with the pull request and its reviews.
- **Filed after the release**, outside any milestone: #209 to #213.

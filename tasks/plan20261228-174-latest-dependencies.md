# Plan — #174: move every dependency to its latest release

Branch: `174-latest-dependencies`. Approved by the owner on 2026-12-28.

Owner's intent: #174 asked for NetCrypto 1.9.1; the owner noted that 2.0.0 exists and asked for the latest of
all dependencies.

## Context

#174 asks for NetCrypto 1.9.1. NetCrypto 2.0.0 shipped on 2026-12-15, and you asked for the latest of
everything. DataProofs 3.0.0, NetDid 5.0.0 and NetCid 1.7.0 were built on it, so all four move together.

It is also a security fix. Restoring `main` today reports three advisory warnings, two of them high severity
(CVE-2026-128145: `System.Formats.Cbor` 10.0.8, `Microsoft.Bcl.Cryptography` 10.0.2). After the upgrade
there are none.

## Already measured, in scratch copies

| Check | Result with every bump applied |
|---|---|
| Source changes needed in `src/` | None |
| Tests | 978 of 978 pass, same as `main` |
| Audit, transitive packages included | No vulnerable packages |
| Interop harness | 12 + 118 checks pass, with JS peer 9.0.1 and with 9.0.3 |
| Native AOT sample (osx-arm64) | 18 of 18, no IL warnings from ZcapLd, DataProofs or NetCid |
| Old and new builds verifying each other | Capabilities, 2-level chains and invocations all verify, both ways |

**One behaviour change found.** A `did:key` written in base64url, base32 or base36 used to resolve and be
authorized. NetDid 5.0.0 refuses it: only the `z` (base58btc) form is valid. This closes an alias that could
get past a DID deny list. A deployment that stored such a controller must rewrite it. Malformed P-256 and
Ed25519 keys give the same result before and after.

zcap has no BLS or BBS code, so the issue's BLS test step has nothing to run.

## Changes

1. **NuGet pins** in `src/`, `tests/`, `examples/` and `interop/` (the interop projects are outside the solution):

   | Package | From | To |
   |---|---|---|
   | NetCrypto | 1.7.1 | 2.0.0 |
   | DataProofsDotnet.Core, .Rdfc, .Legacy | 2.0.0 | 3.0.0 |
   | NetDid.Core, NetDid.Method.Key | 4.0.0 | 5.0.0 |
   | NetCid | 1.6.0 | 1.7.0 |
   | Microsoft.Extensions.Logging.Abstractions, Microsoft.Data.Sqlite | 11.0.0 | 11.0.1 |
   | Microsoft.SourceLink.GitHub | 10.0.403 | 11.0.101 |
   | Microsoft.AspNetCore.Mvc.Testing | 10.0.15 | **10.0.16** |
   | Microsoft.NET.Test.Sdk | 18.12.0 / 18.11.0 | 18.13.0 |
   | xunit.runner.visualstudio | 4.0.1 | 4.0.2 |
   | coverlet.collector | 10.1.0 | 10.1.1 |
   | FluentAssertions | 8.11.0 | 8.12.1 |

   Two are not the highest number on NuGet. Mvc.Testing 11.x supports only `net11.0`. `xunit` 2.9.3 is the
   newest `xunit`; v3 is a separate package and a test migration.

2. **`Directory.Build.props`: `FluentAssertionsSkill=false`.** FluentAssertions 8.12 copies an AI-agent
   `SKILL.md` into `.agents/skills/` at the repo root on each local build. This is its documented opt-out.
   Without it, builds outside a git checkout also fail (MSB4086).

3. **Non-NuGet dependencies**, because you said all:
   - `@digitalbazaar/zcap` 9.0.1 → 9.0.3 in `interop/js` (package.json and lockfile). The other JS pins are current.
   - `actions/upload-artifact` v4 → v7 in the four workflows that use it. The other actions are current.
     The CI workflows exercise it on the PR; the release workflows first run it at the next release.

4. **Regression tests** for the behaviour change, in
   `tests/ZcapLd.Core.Tests/Integration/NetDidIntegrationTests.cs`: each non-`z` spelling of an Ed25519 and a
   P-256 `did:key` is refused by `DidKeyResolver`, and a chain delegated by such a controller does not
   verify. I will confirm they fail on the old pins.

5. **Docs**
   - `CHANGELOG.md`, `[Unreleased]`: the bumps, the advisories, the `did:key` change, and that hosts need
     .NET runtime 10.0.16 or later (the same CVE affects the runtime's own `System.Text.Json`).
   - `README.md`, `PACKAGE_README.md`, `architecture.md`, `ci-aot.yml`: AOT dependency versions, the runtime
     note, and links to upstream issues that now return 404 because the repos moved to `OpaqAI`.
   - `interop/README.md` and the interop analysis: peer version 9.0.3.
   - `AGENTS.md`: only lines the upgrade makes wrong.
   - `tasks/plan20261228-174-latest-dependencies.md`: this plan, plus results.

## Not included

- **No release or version bump.** `ZcapLdVersion` stays 6.0.1. I recommend 7.0.0 when you release: consumers
  get NetCrypto 2.0.0, which removes public types, and one accepted input is now refused.
- **`Jcs` stays as it is.** NetCid 1.7.0 fixes the reason for that shim, but it feeds revocation keys, so
  removing it should be a separate change.

## Verification

1. Restore, build and run both test projects; `dotnet list package --vulnerable --include-transitive` and
   `--outdated` on the solution and both interop projects; confirm NetCrypto resolves to 2.0.0.
2. `interop/run-interop.sh` and `tests/ZcapLd.Interop.Tests` with the new JS peer.
3. AOT sample publish with CI's IL-warning gate, the file-based app, `ZcapLd.Examples`, and the revocation
   demo `--walkthrough`.
4. `dotnet pack` both packages and check the declared dependency versions.
5. One adversarial agent on the upgraded build, as the repo rules require: DID aliases, malformed keys,
   null or duplicate proof members, and proof contexts, comparing old and new pins.
6. `git status` clean of generated files, `.agents/` included.

Then I commit on the branch. I will push and open the PR only if you ask.

## Results (2026-12-28)

- [x] Pins, `FluentAssertionsSkill=false`, JS peer 9.0.3, `upload-artifact` v7.
- [x] Regression tests: 12 new cases. All 12 fail on the old pins and pass on the new ones. The denial is
  `InvalidDelegation`, not `UnauthorizedController` as first assumed: the verifier resolves the proof's key
  before it checks the controller.
- [x] Build: 0 warnings (`main`: 34). Tests: 990 of 990 (901 Core, 89 ASP.NET).
- [x] Audit: no vulnerable packages in the solution or the interop projects. NetCrypto resolves to 2.0.0.
  Only Mvc.Testing is listed as outdated, for the `net11.0` reason above.
- [x] Interop 12 + 118 checks, `ZcapLd.Interop.Tests`, AOT sample 18 of 18 with no IL warnings from
  ZcapLd, DataProofs or NetCid, file-based app 12 of 12, examples 18 of 18, revocation walkthrough.
- [x] Docs. `AGENTS.md` needed no change. Added to the plan: README's NetDid version and the `Jcs.cs` comments.
- [x] Adversarial review, about 48,000 outcomes compared between old and new pins: nothing newly accepted, no
  exception escapes a verify API, and the non-`z` did:key is the only legitimate input newly refused.

Not tested here: Linux, Windows, and the artifact upload in the workflows. CI covers Linux and the CI upload;
the release workflows' upload runs at the next release.

### Found by the review, already on `main`, not changed here

1. **A proof's own `expires` is ignored (#176).** A delegation proof signed with `expires` in the past, or with
   `"garbage"`, verifies as `Valid`. The capability's own `expires` is enforced.
2. **`Jcs` can turn a lone surrogate into U+FFFD (#177)** when the same node holds an object whose member names
   collide only under case-insensitive lookup. NetCid 1.7.0 fixed this in its own copy of the check. No
   current caller passes such a node.
3. **Null members added to a proof after signing still verify (noted in #176).** DataProofs 3.0.0 refuses them only in its
   pipeline, which zcap does not use. They grant no authority.

## 7.0.0 (2026-12-28)

The owner chose 7.0.0 and asked for tickets for the issues above. This replaces "No release or version bump".

- [x] `ZcapLdVersion` 7.0.0, dated changelog, README breaking-change note, `AGENTS.md` and the
  supported-profile target.
- [x] Preflight (`docs/NUGET-RELEASE.md`) on macOS arm64, SDK 10.0.405: clean Release build with 0 warnings,
  990 of 990 tests, both packages packed at 7.0.0 (the adapter depends on Core 7.0.0), examples, revocation
  walkthrough, interop 12 + 118, AOT sample 18 of 18, file-based app 12 of 12.
- [x] Push and open the PR (owner's go-ahead): #178.
- [x] Review fixes, below.
- [ ] **Decide on #175 before tagging.** A holder can hide `allowedAction` when the signed capability refers to
  its own id. The altered chain still verifies as `Valid` on this branch.
- [ ] After merge (owner's go-ahead): tag `core-v7.0.0`, wait for nuget.org, then `aspnet-v7.0.0`. Tags
  publish to nuget.org, and a version number cannot be reused.

## Review of PR #178 (2026-12-28)

The review asked for two fixes. Both findings reproduced, and the owner approved the fixes below.

- [x] **The tests covered only a delegator.** A chain does not resolve its last controller, so a grant to an
  alternate did:key spelling verifies as `Valid` and fails only when that recipient invokes. Six new cases pin
  the chain, envelope and Data Integrity outcomes; all six fail on the old pins. The changelog and README now
  say so, name the bundled `DidKeyResolver`, and tell users to check stored `controller` values.
- [x] **"10.0.16 or later" includes 11.0.0, which is vulnerable.** The README, package README and changelog now
  give 10.0.16+ on .NET 10 and 11.0.1+ on .NET 11.
- [x] Tests: 996 of 996 (907 Core, 89 ASP.NET). Still no library code changes.

Decision: `CouldNotVerify` for an invoker whose key cannot be resolved stays as it is in this PR. 6.0.1 returns
it too for a malformed did:key or an unsupported method. #179 covers a definite denial.

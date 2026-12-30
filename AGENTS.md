# Agent & Contributor Instructions

zcap-dotnet is a .NET 10 library for creating, delegating, invoking and verifying ZCAP-LD capabilities. It ships as
`ZcapLd.Core` and the ASP.NET adapter `ZcapLd.AspNetCore`. The supported profile targets the ZCAP v0.4.0 Community Group
draft.

This file holds what every task needs. For the rest:

- [architecture.md](architecture.md): how the code behaves and why. Read the section for the area you touch.
- [docs/ZCAP-LD-SPECIFICATION-REQUIREMENTS.md](docs/ZCAP-LD-SPECIFICATION-REQUIREMENTS.md): the supported profile and
  the tests behind each requirement.
- [docs/CAVEAT-PROFILE.md](docs/CAVEAT-PROFILE.md): custom caveats and the identifier rules.
- Skills in `.agents/skills/`: procedures for particular tasks, listed below.

## Working agreement

1. **Branch before the first edit**, whatever its size, from a fresh `main`:

   ```bash
   git fetch origin && git checkout --no-track -b <issue-number>-<short-slug> origin/main
   ```

   Never edit on `main`. Keep `--no-track`: with `origin/main` as upstream, a push can target `main`, depending on
   `push.default`. Fetch before you research too, since sibling issues often rewrite the same files: if `main` moves,
   rebase and read the target files again before editing. Check the branch again just before committing, because the
   owner also works in this checkout.
2. **Plan, then wait for approval**, when the work takes three or more steps or an architectural decision. Read as much
   as you like first, but edit nothing. "Address these findings" and "make the change" ask for a plan; they do not
   waive it. If the work goes off course, stop and plan again.
3. **Record the approved plan** in `tasks/plan<timestamp>.md` with the owner's intent, the decisions, checkable steps
   and, at the end, the results.
4. **Attack your own code before a PR.** Run `zcap-red-team` on a change to logic in `src/`, on example code that
   verifies, enforces or handles requests (people copy it), and on a bump of NetCrypto, NetDid, DataProofs or NetCid.
5. **Fix a gap you find, or file it.** Ask the owner which. A note in a plan disappears when the PR merges.
6. **Stage explicit paths.** If a file changed that you did not touch, ask about it instead of dropping or including it.
7. **Leave publishing to the owner.** Pushing, opening a PR, merging, tagging and running a release workflow each need
   their go-ahead. A version tag or a manual release run publishes to nuget.org for good.
8. **Turn a correction into a rule.** Update the skill or document that should have prevented the mistake, or this file
   if it applies to every task. State the rule and its reason, not the story.

## Invariants

Breaking one of these is a security defect, even when the tests pass.

- **Roots come from the verifier.** Use an explicit root or `IRootCapabilityResolver`, never a root the invoker
  supplies.
- **Only signed fields decide.** RDFC signs what the context defines and drops the rest. Refuse whatever it would drop,
  rewrite or let a holder restate, and do so before trusting the signature. A signature covers statements, not JSON
  positions: a top-level `id` counts only when the signed statements single it out.
- **Every link is verified** with the proof that named its parent, up to a trusted root, at most ten capabilities long.
  A child never widens actions, target or expiry.
- **A proof that fails to verify never hides or vetoes a valid chain**, with three deliberate limits. The chain
  search stops after 16 candidates and then fails closed; keep that bound on the work. The profile check refuses
  the capability when any proof-set member has unsupported content. And every proof counts towards the work limit, so
  added proofs can push a capability over it; a copy without them still verifies.
- **Keys for revocation, replay and budgets** use the id exactly as signed. A revocation is keyed by id and scope,
  never the bare id: `Root` for an unsigned trusted root, `Delegated(delegator)` for a delegated link. A signed
  revocation of a delegated capability records the delegator of every proof on it that verifies on a chain the
  revoker may revoke, within the search limit. With one record, a holder could drop that signer's proof and present
  another's. The signed path never writes `Unscoped`.
- **A nonce outlives the date that makes it necessary.** `GetNonceEntryEnd` is the only place that computes its end.
- **A revocation that returns `true` has stopped the capability**, whichever of the presented proofs a holder keeps,
  also when it was respelled without breaking its signature. A proof that could not be checked, a genuine one that
  could not be read or a chain out of the revoker's reach makes it `false`. A proof that can never verify does not, or
  junk could keep revocations from succeeding. An id of a trusted root means that root, whatever is presented with it.
- **Caveats exist only through the opt-in profile.** A `Caveat` narrows and never authorizes; a resource-owned
  `ICaveatHandler` authorizes, last. No `IsSatisfied` callback, context property bag, unsigned parameters or
  capability-supplied URLs.
- **Verification fails closed.** `CouldNotVerify` means a fault, not an answer. The library never fetches an ancestor, a
  context or a caveat or status URL that a capability names. Controllers do reach the application's DID resolver, which
  may use the network.
- **Work is limited before it is done.** Whatever an unsigned request can make the verifier canonicalize, resolve or keep
  in memory is charged or bounded first.
- **No cryptography, canonicalization or multibase code here.** NetCrypto, NetDid, DataProofs and NetCid own them. Core
  never stores private keys; the application supplies `IDidSigner`.
- **Signed bytes are stable.** Golden vectors pin them, and library code never uses the serializer's default options.
- **Claim only what is tested.** Never state a compliance percentage or general interoperability.

Settled, so do not reopen: no HTTP-signature invocation transport (#119), no binding of a revocation request to the
presented copy (#161), no revocation status GET, no suite migration because the v0.4 examples use newer ones.

## Commands

```bash
dotnet build ZcapLd.sln
dotnet test ZcapLd.sln
dotnet run --project examples/ZcapLd.Examples                              # self-checking; non-zero exit on a mismatch
dotnet run --project examples/ZcapLd.RevocationEndpointsDemo -- --walkthrough
bash interop/run-interop.sh                                                # needs Node.js and jq
dotnet publish examples/ZcapLd.AotSample -c Release -r <rid>               # native AOT, e.g. osx-arm64
dotnet run examples/ZcapLd.AotFileBasedApp/app.cs
```

- The solution leaves out `interop/ZcapLd.Interop`, `tests/ZcapLd.Interop.Tests` and the file-based app, so a green
  `dotnet test ZcapLd.sln` says nothing about them.
- When behaviour changes, run the examples as well. They have their own signer and resolver and have broken while every
  test passed.
- The build has no warnings, and trim, single-file and AOT diagnostics in `src/` are errors. Keep it that way.
- Update `CHANGELOG.md`, `README.md`, `architecture.md` and the requirements in the same change as the behaviour.

## Skills

| Skill | Use it for |
| --- | --- |
| [zcap-verifier-change](.agents/skills/zcap-verifier-change/SKILL.md) | Designing or changing signing, verification, chains, revocation, caveats, resolution or serialization |
| [zcap-security-tests](.agents/skills/zcap-security-tests/SKILL.md) | Tests that something is refused, or that signed bytes are stable |
| [zcap-red-team](.agents/skills/zcap-red-team/SKILL.md) | The adversarial pass before a PR, and after a security fix |
| [zcap-dependency-upgrade](.agents/skills/zcap-dependency-upgrade/SKILL.md) | Any package, JavaScript peer or action bump |
| [zcap-release](.agents/skills/zcap-release/SKILL.md) | Preparing or publishing a version |

Skills live in `.agents/skills/`, and `.claude/skills/` links to them for Claude Code. Edit the files in `.agents/`,
and add a link when you add a skill.

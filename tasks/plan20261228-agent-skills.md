# Turn AGENTS.md and the lessons into skills

Approved by the owner on 2026-12-28. Owner's request: turn lessons and AGENTS.md instructions into skills, and drop
what frontier models no longer need.

Branch: `agent-instructions-to-skills`, already created from `origin/main` (446c9ff). No files changed yet.

## Context

You asked which lessons and AGENTS.md instructions can become skills, and to drop what current models no longer
need. Today:

- `AGENTS.md` is 327 lines (22 KB) and loads in every session. Claude Code's docs recommend under 200 lines.
  Most of the design section repeats `architecture.md`.
- `tasks/lessons.md` is 437 lines (53 KB) in 34 entries. The rules say to review it at session start, whatever
  the task. Some entries describe removed code (`ICryptoSuite`, JCS signing payloads).
- One instruction is unsafe as written: the branch command is `git checkout -b`, but the 6.0.0 lesson says
  to use `--no-track` from `origin/main`, because the tracked branch put commits on `main` without a PR.

Outcome: a short `AGENTS.md` for what every task needs, and five skills that load only when relevant.

## Decisions to check

1. **Delete `tasks/lessons.md`.** Its live rules move to the skills and docs; git keeps the history. From then on
   a correction updates the skill or doc that should have prevented it.
2. **Skills live in `.agents/skills/`, with committed symlinks in `.claude/skills/`.** You use Codex as well.
   Claude Code scans only `.claude/skills/` but follows symlinks. This is the same pattern as
   `CLAUDE.md` -> `AGENTS.md`.
3. **Your process rules stay**, shortened: branch first, plan approval, adversarial review. They are your
   policy, not something a better model makes unnecessary, and plan approval was skipped three times.

## The five skills

| Skill | Loads when | Main content |
|---|---|---|
| `zcap-verifier-change` | Designing or changing signing, verification, chains, revocation, caveats, serialization | Read the spec and the Digital Bazaar source first. Only signed fields decide. Shape is not authentication. Each proof candidate stays independent at every depth and stage. Fail-closed and logging rules. Restore a removed feature in its old shape. |
| `zcap-security-tests` | Writing or reviewing a test that something is refused | Prove it by removing the guard. Hold every other gate passing. Test the raw wire shape. Fixture traps: root id collisions, child expiry, `InMemoryDidProvider`, stale DLL with `--no-build`. |
| `zcap-red-team` | Before a PR that changes logic in `src/` | Commit first, how to brief the agent, the probe list from past findings, retry variants after a fix, state a limitation by its widest reach. |
| `zcap-dependency-upgrade` | Bumping any package, JS peer or action | Projects outside the solution, the NetCrypto pin shared with interop, artifacts made with the old version, DID inputs in every role, patched version per release line. |
| `zcap-release` | Preparing or publishing a version | Points to `docs/NUGET-RELEASE.md`. Adds where versions are stated, Core before AspNetCore, your go-ahead before a tag, and a check of the package from nuget.org. |

Each is one `SKILL.md`, aimed at under 100 lines, with rules and reasons but no incident diary.

## New AGENTS.md (about 100 lines)

- **Overview**, and links to `architecture.md`, the requirements and the caveat profile.
- **Invariants**, about ten lines: trusted roots only, no crypto or private keys in Core, only signed fields decide,
  scoped revocation keys, caveats only through the profile, no compliance percentages, and what is already
  decided (#119, #161, no status GET).
- **Commands**, plus what is easy to miss: the interop projects and the file-based app are outside the solution.
- **Working agreement**: branch from fresh `origin/main` with `--no-track`; plan and wait for approval at three or
  more steps, even when told to "make the change"; adversarial review before a PR; a gap you find is fixed or
  filed as an issue; docs change with the code; run the examples when behaviour changes.
- **Skills index**, one line each, for tools that do not discover skills.

## Moved so nothing is lost

These are in AGENTS.md but missing from `architecture.md`, so they go there first:

- A proof may not carry `@context`, and why.
- `CanonicalIri.IsCanonical`, `IsSignedTarget` and `IsBindable`, and why not to predict RDFC's form from `System.Uri`.
- `urn:zcap-dotnet:revocation-context:v1`.
- What DataProofs itself refuses.
- `InvalidProofTime` versus `StaleProof` and `Expired`, the one-minute default skew, offsetless timestamps as UTC.
- The composite resolver's `methodNotSupported` and `internalError` codes, and the 1 MB revocation body cap.

`docs/NUGET-RELEASE.md` gains the post-publish check: confirm "Your package was pushed" (because
`--skip-duplicate` succeeds without uploading), then restore from nuget.org with an isolated `NUGET_PACKAGES`.

## Removed

- **Generic advice**: subagent strategy, "demand elegance", core principles, "no laziness", autonomous bug fixing
  (it also contradicts plan approval), the workflow how-to, and most of the directory tree.
- **Lessons that are general knowledge or tool quirks**: zsh word splitting, exit codes through a pipe, checking
  which repo you are in, harness batch failures, `gh issue create` being blocked.
- **Lessons already enforced or obsolete**: JCS payload shape, timestamp and encoder rules (now in
  `architecture.md` and pinned by golden vectors), `pack --no-build`, tag triggers, NuGet API keys.

## Steps

- [x] Save this plan as `tasks/plan20261228-agent-skills.md`.
- [x] Add the missing facts to `architecture.md` and `docs/NUGET-RELEASE.md`.
- [x] Write the five skills and the symlinks.
- [x] `.gitignore`: `.claude` becomes `.claude/*` plus `!.claude/skills/`, so settings and worktrees stay ignored.
- [x] Rewrite `AGENTS.md`, then delete `tasks/lessons.md`.
- [x] Delete the untracked `.agents/skills/fluentassertions/`. A build generated it, and #174 already opted out.
- [x] Outside the repo: trim my own project memory, which still describes removed types and points to `lessons.md`.
- [x] Commit on the branch with explicit paths. The two untracked review plans in `tasks/` stay untouched.
      I push and open a PR only if you ask.

No library code, tests or workflows change.

## Verification

1. **Nothing lost**: a separate agent gets the old `AGENTS.md` and `lessons.md` from git and the new files, and
   lists every rule that is neither kept nor in "Removed". I fix or justify each one.
2. **Nothing invented**: every type, path, command and issue number in the new files exists in the repo.
3. **Skills load**: a fresh `claude -p` session lists all five, and one sample task per skill picks the right one.
4. **Git**: symlinks are committed as links, `git status` shows only the intended files, and settings and
   worktrees are still ignored.
5. `dotnet build ZcapLd.sln` still passes and does not recreate `.agents/skills/fluentassertions/`.

## Results (2026-12-28)

| | Before | After |
|---|---|---|
| `AGENTS.md`, loaded every session | 327 lines | 98 lines |
| `tasks/lessons.md`, to be read every session | 437 lines | removed |
| Skills, loaded only when relevant | none | five, 45 to 85 lines each |

- **Skill selection**: fresh `claude -p` sessions list all five skills. An ordinary request for each task picked the
  right one, and a typo request picked none. The first red-team prompt described changes that did not exist, so it was
  repeated with a true premise and passed.
- **Audit for lost rules**: an independent agent compared old and new. All its findings were checked against the source
  and fixed. Restored: the profile check's exception to "a bad proof never vetoes", fetching before research, attacking
  a design before coding, how to assert on the bool-only revocation API, and why timestamps stay strings. Corrected:
  which `JsonTypeInfo` to use, that controllers do reach the DID resolver, what `IsBindable` checks, and that example
  code and bumps of the four crypto and resolution packages also need the red team.
- **Publishing rule made explicit**: pushing, opening a PR, merging, tagging and running a release workflow by hand each
  need the owner's go-ahead. The release workflows also publish through `workflow_dispatch`.
- **References**: every path, type and link named in the new text exists. `dotnet build ZcapLd.sln`: 0 warnings, and
  it no longer creates `.agents/skills/fluentassertions/`. Tests were not run, because no code changed.
- `.agents/skills/fluentassertions/.gitignore` had been committed in 33f39ca after this plan was written, so its
  removal shows in the diff.
- Codex was not run. Its documentation says it scans `.agents/skills` up to the repository root.

## Review of PR #180 (2026-12-28)

The review raised three issues and two smaller points. All five were checked against the source and were right. The
owner approved the fixes.

- [x] `.gitignore`: `**/.claude/*` plus `!/.claude/skills/`. The first version ignored local Claude state only at the
      repository root, so nested settings and worktrees could be committed.
- [x] Proof independence: `AGENTS.md`, `zcap-verifier-change` and `architecture.md` now state the bound of 16. The
      profile check had been called the only exception.
- [x] Revocation scope: `AGENTS.md` again separates `Root` from `Delegated(delegator)` and says that co-signers are
      recorded too.
- [x] `zcap-dependency-upgrade`: run `npm ci` before the interop harness, which skips the install when `node_modules`
      exists. Tried in a clone with 9.0.1 installed and 9.0.3 in the lockfile: the harness alone passed all its checks
      on 9.0.1, and the new command passed them on 9.0.3.
- [x] `--no-track`: a push "can target" `main`, depending on `push.default`. Git's default refuses it.

33f39ca ("PR plans") stays. It is the owner's commit, dropping it needs a force-push, and no other branch has its two
review plans.

`AGENTS.md` is now 103 lines and the longest skill 94.

The reviewer ran the 996 solution tests, which passed, and confirmed that Codex discovers the five skills.

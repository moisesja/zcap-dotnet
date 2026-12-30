---
name: zcap-dependency-upgrade
description: Upgrade procedure for zcap-dotnet dependencies. Use when bumping any NuGet package (NetCrypto, NetDid, DataProofsDotnet, NetCid, Microsoft.*, test packages), the JavaScript interop peer or a GitHub Action, when reviewing a Dependabot PR, when a pin in a csproj changed under you, or when a security advisory names a package or runtime this repo uses.
---

# Upgrading dependencies

The owner wants the latest stable versions as a standing goal. If a pin changed while you were working, ask before
leaving it out; it is probably theirs. NetCrypto, NetDid, DataProofsDotnet and NetCid carry the signing and
resolution behaviour, so a green test run is not enough for those four.

## Find every pin

- `ZcapLd.sln` does not include `interop/ZcapLd.Interop`, `tests/ZcapLd.Interop.Tests` or
  `examples/ZcapLd.AotFileBasedApp`. Run `dotnet list <project> package --outdated`, and
  `--vulnerable --include-transitive`, on the solution and on both interop projects.
- `interop/ZcapLd.Interop` pins NetCrypto and NetDid.Core itself. Move them in the same commit as
  `src/ZcapLd.Core`, or `ci-interop` fails restore with NU1605.
- The JavaScript peer in `interop/js/package.json` is the reference under test. Change it only when asked. "The latest
  of everything" includes it and the workflow actions.
- `Microsoft.AspNetCore.Mvc.Testing` stays on the major that matches the target framework.
- Check an API against the published package in `~/.nuget/packages/<id>/<version>`. A sibling checkout can be ahead of
  what was released.

## Prove compatibility

1. In a `git worktree` at the commit before the bump, generate signed artifacts: single and multi-level chains,
   envelope and Data Integrity invocations, a revocation, both suites, and a child of a parent that carries two
   proofs. That last shape broke once while every simple golden stayed green.
2. Verify the old artifacts on the new build and the new ones on the old build. Compare outcomes for refused inputs
   too, not only accepted ones.
3. If an algorithm changed, freeze one affected and one unaffected artifact as test fixtures. Regenerated fixtures hide
   the break, because the signer moves with the verifier.
4. Run the suite several times; a labelling defect showed on about half of the random fixtures. Search `tests/` for
   direct uses of a dependency's own dependencies, which will not get its fix.
5. When a DID or key input behaves differently, test it as delegator, as recipient and invoker, and as an extra listed
   controller, on the chain, envelope and Data Integrity paths. A chain does not resolve its last controller, so
   it can verify while every invocation of it fails.
6. Run `(cd interop/js && npm ci) && bash interop/run-interop.sh`. The harness installs only when `node_modules` is
   missing, so without `npm ci` it can pass on the old JavaScript peer after the lockfile has moved.
7. Run the native AOT sample, the file-based app and `examples/ZcapLd.Examples`.
8. After a DataProofs bump, measure the largest accepted input again and correct the times in the README. The charges in
   `CanonicalizationBudget` describe how its JSON-LD processor works.

Never write "no zcap document has this shape" without listing the shapes zcap signs.

## Write it down

- In `CHANGELOG.md`, name the outcome for each role that changes and the component that caused it, for example the
  bundled `DidKeyResolver` rather than "the verifier".
- Give the patched version for each release line an advisory lists, in every document that mentions it. "10.0.16 or
  later" also reads as covering 11.0.0, which was vulnerable.
- Consumers inherit the major versions of these packages, so a major there usually means a major here. Say so and let
  the owner choose the version.
- Run `zcap-red-team` when any of the four crypto and resolution packages moves, comparing old and new pins.

---
name: zcap-release
description: Prepare or publish a release of ZcapLd.Core and ZcapLd.AspNetCore. Use when asked to bump the version, prepare a release, tag, publish to NuGet, check whether a release went out, or fix a failed release workflow.
---

# Releasing

`docs/NUGET-RELEASE.md` is the runbook for commands, workflows, Trusted Publishing and the checks after publishing.
This file covers the decisions around it.

**Stop before publishing.** Pushing a `core-v*` or `aspnet-v*` tag publishes to nuget.org, and so does running either
release workflow by hand. A version number can never be reused. "Prepare a release" ends with a PR ready for the owner
to merge. Tag or run a workflow only after they say to publish.

## Prepare

1. Read what changed since the last tag and compare it with Semantic Versioning. If the owner asked for a version that
   does not fit, such as a patch that adds public API, say so in the reply and in the PR, then use their version.
2. Check open security issues. List any that affect the release and ask whether to ship with them.
3. Update every current-version statement:
   - `ZcapLdVersion` and its comment in `Directory.Build.props`, which sets both packages;
   - `CHANGELOG.md`: move `[Unreleased]` to `[x.y.z] - <date>` and leave a new empty `[Unreleased]`;
   - the implementation target in `docs/ZCAP-LD-SPECIFICATION-REQUIREMENTS.md`;
   - breaking-change notes in `README.md`, and both `PACKAGE_README.md` files, which nuget.org shows.

   Leave historical statements such as "since 6.0.0" alone.
4. Run the preflight in the runbook, plus both test projects, the interop harness, the native AOT sample, the
   file-based app, `examples/ZcapLd.Examples` and the revocation demo's `--walkthrough`. Open the packed `.nupkg`
   and check the version, the declared dependencies and the README.
5. With the owner's go-ahead, open the PR. Put the version concern and any open security issue in the description.

## Publish, once the owner says so

1. Tag the merge commit on `main` with `core-vX.Y.Z` and wait until nuget.org lists the package.
2. Tag the same commit with `aspnet-vX.Y.Z`.
3. Do the "After Publishing" checks in the runbook. Report a release as published only after they pass, not because
   the workflow was green.

## When a release run fails

- A tag runs the workflow file from its own commit, so a rerun repeats the old workflow. If nothing was uploaded, fix
  it on `main` and ask the owner before moving the tag. If something was uploaded, release a new version.
- For an authentication failure, fix the Trusted Publishing policy or the workflow. Do not create an API key.
- Keep `id-token: write` on the publish job only. It covers every step in its job, and the build job runs dependency
  code.

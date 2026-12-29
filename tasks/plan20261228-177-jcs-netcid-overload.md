# Plan — #177: remove the `Jcs` helper and call NetCid's `JsonNode` overload

Branch: `177-jcs-netcid-overload`. Approved by the owner on 2026-12-28.

Owner's intent: ship the 7.0.0 issues. For #177, an unpaired surrogate must be refused in every position, and no
stored revocation key, grant key or caveat context may change.

## Context

`Jcs` stood in for NetCid's `JsonNode` overload, which used reflection and failed under native AOT. NetCid 1.7.0
fixed that (OpaqAI/net-cid#65), so the helper has no reason left. It also copied a flaw from NetCid 1.6.0: when
enumerating one object throws, `Jcs.Validate` stopped checking the whole node, and `Utf8JsonWriter` then wrote an
unpaired surrogate elsewhere in it as U+FFFD.

No caller can pass such a node. `RevocationScope.KeyFor` and `CaveatCodec.GrantKey` build theirs from strings,
`CaveatTypeRegistration.BuildContextDocument` from checked ASCII names, and `CaveatCodec.Write` from
`SerializeToNode` with zcap's strict, case-sensitive options.

## Measured before the change

The base commit's `Jcs.cs` against NetCid 1.7.0, a fresh node for each:

| | Count |
|---|---|
| Inputs | 7,397,038 |
| Accepted by `Jcs` | 6,703,141 |
| Both accept, bytes differ | 0 |
| NetCid accepts, `Jcs` throws | 0 |
| `Jcs` accepts, NetCid throws | 387, all with U+FFFD in the output |

Where both throw, the type can differ: NetCid reports `JcsFormatException` for cases where `Jcs` let
`InvalidOperationException`, `NotSupportedException`, `JsonException` or `FormatException` through, and lets
`ObjectDisposedException` through where `Jcs` reported `JcsFormatException`. No caller can build those inputs.

## Decisions

- **Delete the helper, keep no wrapper.** Canonicalization belongs to NetCid, and nothing in the helper is specific to
  zcap.
- **Name the class in full** (`NetCid.JcsCanonicalizer`), so each call site is a one-line change.
- **Keep the test class name `JcsTests`.** JCS is the algorithm, not the helper, and the pinned values then show as
  unchanged in the diff.
- **`AGENTS.md` needs no edit.** Since #180 it no longer describes the call path.

## Steps

- [x] Pin the bytes of 21 nodes, computed with the base `Jcs.cs` and with the NetCid 1.6.0 overload 6.0.0 called.
- [x] Add the refusal tests and watch them fail against the helper.
- [x] Delete `src/ZcapLd.Core/Cryptography/Jcs.cs` and change its six call sites: `CaveatCodec` (3),
  `CaveatTypeRegistration`, `RevocationScope` and `VerificationService.CanonicalForComparison`.
- [x] Update `architecture.md` and the `[7.0.0]` section of `CHANGELOG.md`.
- [x] Full verification, below.
- [x] Red team, below.
- [x] PR #192.

## Results (2026-12-28, macOS arm64, SDK 10.0.405)

- [x] New refusal tests: 7 of 7 fail against the helper and pass on the branch. Every pinned value passes on both.
- [x] Mutation checks: case-insensitive strict caveat options fail only
  `CaveatMetadata_SerializesACaseInsensitiveParameterToACaseSensitiveNode`, a `GrantKey` that substitutes surrogates
  fails only `CaveatCodec_GrantKey_RejectsAnUnpairedSurrogate`, and dropping the 16 MiB comparison limit fails only
  `CapabilityOverOneMebibyte_StillVerifies`.
- [x] Build: 0 warnings. Tests: 1,007 of 1,007 (918 Core, 89 ASP.NET).
- [x] The four callers on 600,018 generated cases: identical output on the base and the branch, exceptions included.
- [x] Native AOT: the sample passes 18 of 18 and the file-based app 12 of 12, with no IL warnings from ZcapLd,
  DataProofsDotnet or NetCid.
- [x] Examples 18 of 18, revocation walkthrough, file-based app under JIT 12 of 12.
- [x] Interop after a clean `npm ci`: 12 + 118 checks. `ZcapLd.Interop.Tests`: 1 of 1.

Not tested here: Linux and Windows. CI covers Linux.

## Red team (2026-12-28)

One fresh agent reviewed the first commit against the base. It found no regression: bytes, accept or refuse,
`VerificationOutcome` and exception types agree in every probe, including revocation stores and caveat budgets shared
between the two builds. What it found in this change, all reproduced and fixed:

- [x] **The 16 MiB comparison limit had no test.** Dropping the argument on the `CanonicalForComparison` line left every
  test green, on the base too, while a valid 1.35 MB chain became `CouldNotVerify`. Added
  `CapabilityOverOneMebibyte_StillVerifies`.
- [x] **One test name claimed too much.** It checked the caveat metadata, not what `CaveatCodec.Write` passes on. Renamed
  to `CaveatMetadata_SerializesACaseInsensitiveParameterToACaseSensitiveNode`.
- [x] **Two imprecise sentences.** The changelog left out that the names must have been parsed case-insensitively, and a
  test comment said the helper was used "up to 6.0.1" when only 6.0.1 had it.

Observations outside this change went to the owner.

## Review of PR #192 (2026-12-29)

One non-blocking finding, reproduced and fixed. The review found no problem in the six call sites.

- [x] **`NetCidNodeOverload_BytesArePinned` compared decoded text.** Decoding turns an invalid byte into U+FFFD, so with one
  `FF` in place of `EF BF BD` all 21 rows still passed. It now compares bytes, and the same edit fails the U+FFFD row.
- [x] `CaveatCodec_Write_OmitsNullParametersAndRoundTrips` had the same pattern and compares bytes too. The other `Write`
  pins read `GetRawText()`, which throws on an invalid byte, so they stay as they are.
- [x] Release build with 0 warnings; 1,007 of 1,007 tests.

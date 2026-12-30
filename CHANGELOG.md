# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [7.0.0] - 2026-12-28

Every dependency moves to its latest release, on NetCrypto 2.0.0 (#174). Proof bytes and wire forms are
unchanged: 6.0.1 and 7.0.0 verify each other's delegations and invocations. A capability needs re-delegating
only in these cases (see Security):
- It names a did:key outside the base58btc form.
- It refers to its own id, or nests authority terms, in an extension member.
- A date in its chain is not an `xsd:dateTime`: the `expires` of a delegated capability, or the `created` of a
  delegation proof. Examples are `23:59:59`, `2099-12-31` and `2099-12-31 00:00:00Z`. zcap formats the dates
  you pass it correctly, but a delegation without a date of its own copied the parent's string.
- It, or a delegated capability above it, has no `expires`. 6.x issued one when you delegated from a root without
  a date. Chain verification already refused such a chain, but `VerifyCapabilityProofAsync` did not.
- A delegation proof in its chain carries its own `expires` that has passed or is not an `xsd:dateTime`. zcap
  never writes that member.

This is a major release for two reasons. Consumers inherit the major versions of NetCrypto, DataProofsDotnet
and NetDid, and NetCrypto 2.0.0 removes public types. And some input that 6.0.1 accepted is refused: other
did:key spellings, some nested objects in a capability, dates that are not an `xsd:dateTime`, and proofs that are
past their own `expires` or carry a null member. Delegating from a root without an `expires` throws, and so does
delegating from a delegated capability that has none.

### Security

- **A holder could remove the action limit from a capability that refers to its own id (#175).** The proof covers
  statements about the capability's id, not their position in the JSON. If the delegator signed an extension
  member that refers to that id, such as `"publicAlias": "<own id>"`, a holder could put an object with that id
  there and move `allowedAction` into it. The proof stayed valid, the verifier saw no limit, and the holder
  could invoke any action the parent allows. A limited parent did not help if it also referred to its own id.
  The standalone proof check could be shown an expired link as current in the same way. And if the delegator
  signed a second, complete capability inside an extension member, one that refers back to the first, a holder
  could present that one instead. 6.0.0 and 6.0.1 are affected; earlier versions were not tested. A capability
  whose extension members never mention its own id is not affected.

  Now, in every profile:
  - Signing and verification refuse a nested object that carries the id of the capability containing it.
  - Signing and verification refuse `allowedAction`, `invocationTarget` and `parentCapability` in any object
    nested in a capability or proof member. **This also refuses unaltered capabilities**, such as one with an
    extension member that describes another capability. The result is `MalformedCapability`. Trusted roots
    follow the same two rules; a root from an `IRootCapabilityResolver` that breaks one gives `CouldNotVerify`.
  - `SignCapabilityAsync` refuses a new capability that names its own id anywhere in its extension members, even
    as a plain string. Caveat parameters may still hold it.
  - A revocation's `metadata` counts towards the inspection limits (depth 64, 65,536 values), which it did not
    before. A request with more than about 65,500 entries is refused: `SignRevocationAsync` throws
    `CapabilityValidationException`, `RevokeCapabilityAsync` returns `false`, and the revocation endpoint answers
    403 (or 413, as before, for a body over 1 MB). The keys are still plain data, so one may be named
    `allowedAction`. Signed bytes do not change, and revocations already stored stay in force.

  An issued capability that names its own id as a plain string keeps working: it can be invoked, delegated and
  revoked. Only altered copies are refused, so present the original to revoke it.

  **6.x verifiers still accept altered copies.** Until each verifier runs 7.0.0, look for issued capabilities
  whose extension members contain their own id, re-delegate them without that reference, and revoke the old ones:
  - Revoking the old id also stops altered copies with that id, on 6.x too.
  - If an extension member describes a second capability, revoke that one's id as well. An altered copy can
    carry it, and revoking only the first id does not stop that copy.
  - 7.0.0 rejects a signed revocation request for a capability it refuses. If 6.x verifiers share the store,
    write [an operator record](docs/REVOCATION-INTEGRATION.md) with `IRevocationService.RevokeAsync` instead.
- **Only an `xsd:dateTime` is read as a date (#185).** `ZcapTimestamps` also read informal text and filled in what
  was missing from the current date. A capability signed with `expires: "23:59:59"` therefore ended today at every
  check, so it never expired, with `EnforceMaxDelegationExpiration` too. And a captured invocation or revocation
  request with a time-only `created` could be replayed on another day, once its nonce had left the store. 6.0.1
  is affected; earlier versions were not tested.

  `created` and `expires` must now be `yyyy-MM-ddTHH:mm:ss`, with seconds from 00 to 59, an optional fraction and
  an optional `Z` or `±hh:mm`. Without an offset the time is still UTC, and every date that is still read means the
  same instant as before. **This also refuses dates that are clear but have another form**: `2099-12-31`,
  `2099-12-31 00:00:00Z`, `2099-12-31T00:00Z` and `12/31/2099`. ZCAP v0.4.0 requires an `expires` that is an XSD
  date-time.
  - A delegated capability whose `expires` cannot be read is `MalformedCapability`, at the leaf and for every
    embedded ancestor. A delegation proof with such a `created`, or such an `expires` of its own (#176), is
    `InvalidProofTime`, an invocation proof is `StaleProof`, and a revocation request is refused. An empty
    `created` on a delegation proof still counts as missing.
  - `VerifyCapabilityProofAsync` returned `true` for a delegated capability without an `expires`, or below an
    ancestor without one. It now returns `false`, and `VerifyCapabilityProofDetailedAsync` reports
    `MalformedCapability`, as chain verification already did.
  - **Delegating from a root needs an `expires` argument.** A root has no date to inherit, so without the argument
    `DelegateCapabilityAsync` signed a capability that chain verification refused. It now throws
    `CapabilityValidationException` before it resolves a key or signs, even if your own `ISigningService` would
    have added the date. `SignCapabilityAsync` does the same for a capability with a `parentCapability` and no
    `expires`. A deeper delegation still inherits its parent's date as written.
  - **A delegated parent without an `expires` must be reissued.** `DelegateCapabilityAsync` throws for one before it
    resolves a key, also when you pass `expires`: a date on the child does not make up for the parent's.
  - An `expires` that cannot be read throws the same exception: `SignCapabilityAsync` for the capability's own, and
    `DelegateCapabilityAsync` for its parent's. `ValidateCapabilityAsync` returns `false`.
  - `ZcapTimestamps.Parse` throws `FormatException` for such a value. `ParseOrNull`, `Capability.ExpiresAt` and
    `Proof.CreatedAt` return null, which means "unreadable", not "no limit".

  To migrate, look for two things in your stored capabilities. A date in another form can only come from another
  stack, or from application code that set `Expires` itself. 6.x itself issued capabilities without an `expires`.
  - **Capabilities that no longer verify.** Call `VerifyCapabilityChainDetailedAsync`. The outcome for these dates,
    or for a missing `expires`, is `MalformedCapability` or `InvalidProofTime`, unless something else fails first,
    such as an expired parent or another proof of a set. `VerifyCapabilityChainAsync` only returns `false`.
    Re-delegate the first capability in the chain that has the problem and everything delegated from it, and revoke
    the old ones. A bad or missing date does not prevent the revocation. Start with the last capability in the
    chain, because `RevokeCapabilityAsync` returns `false` for one below a revoked capability.
  - **Every date in another form, and every missing `expires`.** Verification does not find them all. A capability
    with several proofs is `Valid` through one of them, although another has such a date or embeds a copy of a parent
    that has one or has no `expires`. So look at the capability, its proofs and every embedded parent. This lists
    each `created` and `expires` that is not an `xsd:dateTime`, and `(no expires)` for each copy of a delegated
    capability, which is one with a `parentCapability`, that has none. It also lists an empty `created`, which counts
    as missing on a delegation proof, and your own members with these names, such as a caveat parameter. Re-delegate
    and revoke here too, except for your own members and an empty `created` that your policy allows.

    ```csharp
    // using System.Text.Json; using ZcapLd.Core.Models;
    // foreach (var date in BadDates(JsonDocument.Parse(storedJson).RootElement)) …
    static IEnumerable<string> BadDates(JsonElement json)
    {
        if (json.ValueKind == JsonValueKind.Array)
            return json.EnumerateArray().SelectMany(BadDates);
        if (json.ValueKind != JsonValueKind.Object)
            return [];
        string[] missing = HasString(json, "parentCapability") && !HasString(json, "expires") ? ["(no expires)"] : [];
        return missing.Concat(json.EnumerateObject().SelectMany(member =>
            member is { Name: "created" or "expires", Value.ValueKind: JsonValueKind.String }
                ? new[] { member.Value.GetString()! }.Where(date => ZcapTimestamps.ParseOrNull(date) is null)
                : BadDates(member.Value)));
    }

    static bool HasString(JsonElement json, string name)
        => json.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String;
    ```
- **Vulnerable transitive packages are gone.** 6.0.1 resolved `System.Formats.Cbor` 10.0.8 (through
  DataProofsDotnet) and `Microsoft.Bcl.Cryptography` 10.0.2 (through `Microsoft.IdentityModel.Tokens`), so
  restore reported [GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg)
  (CVE-2026-128145, high) and [GHSA-vmv3-wvjp-wqpj](https://github.com/advisories/GHSA-vmv3-wvjp-wqpj)
  (moderate), and failed where warnings are errors. They now resolve to 11.0.1 and 10.0.16.
- **Run on a patched .NET runtime: 10.0.16 or later on .NET 10, 11.0.1 or later on .NET 11.**
  CVE-2026-128145 also covers the `System.Text.Json` in the 10.0.0 to 10.0.15 and 11.0.0 runtimes, which
  zcap uses to parse untrusted capabilities and revocation requests. A package update cannot fix that.
  Update the host, and republish self-contained and native AOT applications.
- **A key has one did:key string.** NetDid 5.0.0 resolves only the base58btc (`z…`) form that did:key v0.9
  lists for each key type. 6.0.1 also resolved and authorized the same key spelled in base64url, base32 or
  base36, so a controller could pass a check that compares DID strings, such as a deny list. The bundled
  `DidKeyResolver` now throws `CapabilityValidationException` for another spelling, so nothing signed under
  one verifies. A custom `IDidResolver` keeps its own behaviour. The outcome depends on who uses the spelling:
  - A delegator: the chain and every invocation of it return `InvalidDelegation`.
  - The recipient: **the chain still verifies as `Valid`**, because chain verification does not resolve the
    last controller. Its invocations return `InvalidSignature`, as for any invoker whose key can never
    resolve (#179).
  - A controller listed beside a base58btc one: the base58btc controller can still delegate and invoke.

  To migrate, check the `controller` values of stored capabilities; verifying their chains does not find
  every affected grant. Rewrite each did:key that does not start with `did:key:z`, and re-delegate the
  capabilities issued by or to it.
- **A proof's own `expires` is enforced (#176).** Data Integrity lets a signer limit a proof, separately from
  the capability's `expires`. 6.0.1 covered that member with the signature but never read it, so a proof past
  its date, or with a date such as `"garbage"`, still verified. It is now compared with the verifier's clock,
  without skew, like the capability's own `expires`. zcap never writes the member, so this affects only proofs
  from another stack or a custom signer:
  - A delegation proof returns `Expired` when the date has passed and `InvalidProofTime` when it is not a
    timestamp, at the leaf and for every ancestor.
  - An invocation proof returns `StaleProof` for both, and a signed revocation request is refused. Both
    invocation formats read the invocation's date before the first lookup and again just before the nonce store
    is asked, so an invocation that has expired by then does not use up its nonce.
  - A value that is not a JSON string is `MalformedCapability` for the whole capability, also in the proof of an
    embedded ancestor. As with a null member below, such a copy cannot be revoked or delegated from; use one
    without that proof.
  - In a proof set only that proof fails; another valid one still authorizes. When verifying, a proof that has
    expired when the chain search reaches it does not count toward the limit of 16 chains, so it cannot hide a
    renewed one. Proofs that expire while the search is running can still count; a retry can then succeed.
  - A delegation whose proof has expired can still be revoked, and its delegator is recorded with the others.
- **A successful revocation stops the capability (#195).** `RevokeCapabilityAsync` could return true, and the
  ASP.NET endpoint `200`, while the capability kept working under another of its proofs. True now means that
  chain and invocation verification refuse the presented capability, whichever of its proofs a holder keeps. (If the id
  in the request is that of a root the verifier trusts, the request revokes that root, whatever is presented with it.)
  - The proofs of one capability can name different copies of its parent. 6.0.1 recorded the first of those
    chains only. Every chain on which the revoker may revoke is now recorded.
  - A co-signer whose key, controller document or root could not be looked up was left out without a word to
    the revoker. The answer is now false, what could be checked is recorded, and one Warning names the
    delegators left out. The same request can be retried. This includes a co-signer whose proof is past its own
    `expires`, which another verifier sharing the store may still accept.
  - The answer is also false when the capability still verifies on a chain that the revoker may not revoke, or
    when a delegator lies past the 16 chains searched. For the latter a Warning says what to do. A chain that 7.0.0
    refuses only for a date that is missing or cannot be read counts too: a 6.x verifier that shares the store may
    accept an `expires` that 7.0.0 cannot read.
  - A proof by a signer that the parent does not list can never verify, so it does not hold the answer back,
    and its key is no longer looked up.
  - A signature covers what a proof states, not how the JSON spells it. A holder could respell a co-signer's
    proof so that verification passed over it, and the revocation left that co-signer out. While the signature
    still verifies, such a proof is now recorded or, when its chain cannot be read or verified, makes the
    answer false.

  [What to do about a false or `403`](docs/REVOCATION-INTEGRATION.md#when-a-revocation-is-not-complete).
- **Revoking again succeeds (#195).** A new request to revoke what is already revoked returned false. It now
  returns true, and the endpoint `200`, for a signer with authority, and the first record stays as it is.
  Replaying a completed request is still refused. A record in the same scope that would lapse before the
  capability expires, which only an operator can have written, is replaced by a permanent one.
- **Checking a capability never deletes a revocation record (#195).** A check deleted a record past its `ExpiresAt`
  by its key. A revocation that replaced the record at that moment was deleted with it, after its signer had been told
  that it succeeded, and the capability worked again. A lapsed record is now only ignored.
  - **Custom stores: lapsed records stay until your store removes them.** Do it outside of verification, in one
    statement that removes a row only if it is still lapsed. Only records with an `ExpiresAt` are affected; signed
    revocations write none. **A 6.x verifier that shares the store still deletes lapsed records**, so write no
    records with an `ExpiresAt` until each verifier runs 7.0.0. What to do with those already there is in
    [the store contract](docs/REVOCATION-INTEGRATION.md#3-persistence-strategies-for-revocation-registries).
  - The library no longer calls `IRevocationStore.DeleteAsync`. It stays in the interface for your own tools.
  - Checks only read, so they also work on a read-only replica of the store, where a lapsed record used to
    cause `CouldNotVerify`.
  - `InMemoryRevocationStore` removes lapsed records by itself, on one write in 100.
- **A write that the store lost is no longer taken for a revocation (#195).** `RevocationService` reads each record back,
  but it compared only the id and the scope. If the write was lost over a record that had lapsed or lapses
  earlier, or if a concurrent write replaced it with such a record, the revocation was reported as done. The stored
  record must now last as long as the one written: for good if that has no `ExpiresAt`, else until that date or
  longer. Otherwise `RevokeAsync` throws `InvalidOperationException`, and a signed revocation returns false and can be retried.
  - **Custom stores:** `UpsertAsync` has to replace an existing record, lapsed or not, and a record without `ExpiresAt`
    has to come back without one. A date may be rounded by up to a second. A verifier that takes revocations has to read
    the latest state, not a replica: it writes nothing if it finds a record that lasts.
- **The end date of a revocation record means the same in every time zone (#195).** `IRevocationService.RevokeAsync`
  took `RevocationRequest.ExpiresAt` as it came and compared it with UTC. At UTC-5, a record written with
  `DateTime.Now.AddHours(2)` had already lapsed, and the capability still verified; east of UTC a record lasted too
  long. Local time is now converted to UTC, and a date without a `DateTime.Kind` is taken as UTC, in a request and in
  a record that a store returns. A store is always given UTC. Signed revocations have no end date and were not
  affected. Check records that you wrote with a local time: a store may hold the wrong instant.
- **A null proof member is refused (#176).** JSON null makes no RDF statement, so a holder could add
  `"expires": null` (or `domain`, `nonce`, `challenge`, …) to a signed proof without breaking the signature.
  A null extension member on any delegation or invocation proof is now `MalformedCapability`, a revocation
  request that carries one is refused, and signing over a parent that carries one throws
  `CapabilityValidationException`. To migrate, remove the member: the signature does not cover it.
- **A co-signer's proof cannot be moved out of sight (#195).** If another stack signs a proof with a member that
  names the capability embedded in that proof, a holder could move one of the embedded capability's proofs into
  that member. The signature still verified, but the co-signer was no longer seen, so revoking the parent as
  taken from the altered copy left the original valid. `capabilityChain` in an object nested in a capability or
  proof member is now `MalformedCapability`, like the three terms of #175 above. An object as the `capability` of a
  delegation proof now counts as nested too, so one that describes a whole capability, such as the root, is refused; an
  id there still works. zcap never writes such a member. The original copy verifies and can be revoked as before. To
  revoke a co-signed parent, verify the copy you take it from first.

### Changed

- **An invoker's key that can never resolve is a denial, not a fault (#179).** Both invocation APIs returned
  `CouldNotVerify`, which a caller may retry, for a malformed or unsupported did:key, a fragment that is not
  in the DID document, a DID method with no registered resolver and an empty `verificationMethod`. They now
  return `InvalidSignature`. An unsupported proof type returns it on the envelope path too, as it already did
  for Data Integrity invocations. An empty `verificationMethod` no longer lets any client log a Warning.
  `CouldNotVerify` still reports a resolver that failed. **A custom `IDidResolver` decides which one a caller
  sees**: `CapabilityValidationException` without an inner exception is a permanent answer, and any other
  exception, or an inner one, is a fault.
- **A failed lookup of a delegator's key is reported and logged as a fault (#179).** A failure that the
  resolver wrapped in `CapabilityValidationException` returned `InvalidDelegation`, and a network failure
  returned `CouldNotVerify` without logging anything. Both now return `CouldNotVerify` and are logged once per
  call, however many proofs fail, as a Warning unless the cause is a parse error. When no proof in a set
  verifies, `Revoked` is reported first, then `CouldNotVerify`, then the last failure, where the order of the
  proofs used to decide. And a lookup that times out with `OperationCanceledException` no longer refuses a
  valid proof beside it in `VerifyCapabilityProofAsync`, which stops after 16 of them.
- `NetCrypto` 1.7.1 → 2.0.0, `DataProofsDotnet.Core`/`Rdfc`/`Legacy` 2.0.0 → 3.0.0,
  `NetDid.Core`/`Method.Key` 4.0.0 → 5.0.0 and `NetCid` 1.6.0 → 1.7.0. The upgrade needs no change
  to zcap's own API or code, and zcap verifies no BBS or BLS signatures, which is what NetCrypto 1.8.0 and
  1.9.x fixed. A did:key that names a BLS key is still never an accepted signer, and that denial logs at Debug.
  NetDid now checks its point with a native library, so on a platform without one (Windows on Arm, for example)
  a capability that lists a BLS did:key as a controller logs a Warning when that controller is checked. **An
  application that uses these packages directly inherits their major versions**: NetCrypto 2.0.0 removes `IKeyStore`,
  `InMemoryKeyStore` and `KeyStoreSigner`
  ([migration table](https://github.com/OpaqAI/crypto-dotnet/blob/v2.0.0/CHANGELOG.md)), and a direct
  reference below these versions fails restore with `NU1605`.
- `Microsoft.Extensions.Logging.Abstractions` and `Microsoft.Data.Sqlite` 11.0.0 → 11.0.1, and
  `Microsoft.SourceLink.GitHub` 10.0.403 → 11.0.101.
- Tests and tooling: `Microsoft.AspNetCore.Mvc.Testing` 10.0.16 (11.x supports only `net11.0`),
  `Microsoft.NET.Test.Sdk` 18.13.0, `xunit.runner.visualstudio` 4.0.2, `coverlet.collector` 10.1.1,
  `FluentAssertions` 8.12.1 (with `FluentAssertionsSkill=false`, so a build does not write an AI-agent skill
  into the repository) and `actions/upload-artifact` v7. The JavaScript interop peer `@digitalbazaar/zcap`
  moves 9.0.1 → 9.0.3.
- RFC 8785 canonicalization calls NetCid 1.7.0 directly, and the internal helper that replaced its `JsonNode`
  overload under native AOT is gone (#177). When a node held an object parsed with case-insensitive member names
  and two of its names differed only in case, that helper could write an unpaired surrogate as U+FFFD instead of
  refusing it. No zcap code path builds such a node. Revocation keys, caveat grant keys, caveat contexts and
  caveat JSON are byte-identical to 6.0.1.

### Fixed

- **Issuing a caveat no longer signs U+FFFD in place of ill-formed text (#186).** The serializer replaced an unpaired
  UTF-16 surrogate or an invalid UTF-8 byte without an error, so the signed value was not the one supplied. What
  changes for callers:
  - `DelegateCapabilityAsync` throws a `CapabilityValidationException` that names the caveat type and signs nothing.
    This covers strings, `char`s, dictionary keys, `JsonNode` and `JsonElement` values, and strings that a converter
    gives to the writer. Input that was already refused with another exception, such as a `JsonElement` that holds
    the escape `\ud800`, still is.
  - The default `Caveat.IsAttenuationOf` no longer treats an ill-formed value as equal to U+FFFD or to a different
    ill-formed value. A verifier meets such values only if a caveat class creates them while reading, for example by
    cutting a surrogate pair in half. A child with a different value could then pass as a restatement; it is now an
    `AttenuationViolation`. So is a child whose ill-formed value is the same but written differently, for example with
    its dictionary entries in another order. A repeated member name made the comparison fail with `CouldNotVerify`,
    which happened when two keys both became U+FFFD. Next to ill-formed text it now gives an answer.
  - Both have limits when a converter encodes text itself, keeps JSON from an earlier call, uses other threads or
    reorders what it serialized: see [the caveat profile](docs/CAVEAT-PROFILE.md#registering-types). Caveats without
    ill-formed text compare as before.
  - Well-formed text keeps its bytes, and U+FFFD supplied on purpose is still issued.
  - `ZcapLd.Core` is now compiled with `AllowUnsafeBlocks`, for two overrides that only hand on a pointer.

## [6.0.1] - 2026-11-10

Native AOT, trimming and .NET 10 file-based app support (#154). Every wire form, signing payload,
revocation key and caveat context is byte-identical to 6.0.0, and JIT applications see no behaviour
change. The typed caveat registration overloads below are additive.

### Added

- **Native AOT, trimming and .NET 10 file-based apps are supported (#154).** Every type zcap puts
  on the wire or hands to a canonicalizer has source-generated `System.Text.Json` metadata
  (`ZcapJsonContext`, internal, metadata mode), which `ZcapJsonOptions.Default` resolves first, so the
  full round trip (root, delegation, envelope and Data Integrity invocation, custom caveat, signed
  revocation, the revocation endpoint) runs where reflection-based serialization is disabled.
- `CaveatTypeRegistry.Register<TCaveat>(string, JsonTypeInfo<TCaveat>)` and
  `AddZcapCaveatType<TCaveat>(services, type, JsonTypeInfo<TCaveat>)` register a caveat class with a
  property of a `JsonSerializerContext`. The registry applies its own strict settings through that
  context's resolver, proves the resolver also covers every parameter type at registration, and
  produces the same context document and wire bytes as the reflection overload
  (`SourceGeneratedCaveatRegistrationTests`). Enum parameters are probed at registration: a context
  whose options-level converter (`UseStringEnumConverter`) would make the two overloads write
  different bytes is refused; a `[JsonConverter]` on the member or on the enum type is honoured by
  both. An `object`-typed parameter reads back through Core's metadata.
- `IsAotCompatible` on `ZcapLd.Core` and `ZcapLd.AspNetCore`; `src/.editorconfig` makes every
  trim, single-file and AOT analyzer diagnostic a build error in both packages.
- `examples/ZcapLd.AotSample` (a `PublishAot` consumer of both packages: the round trip, a custom
  caveat through the typed registration and the revocation endpoint in a `CreateSlimBuilder` host over
  loopback), `examples/ZcapLd.AotFileBasedApp/app.cs` (`dotnet run app.cs`, not in the solution), and
  the `ci-aot` workflow, which publishes both on Linux, runs the binaries and fails on any
  IL2xxx/IL3xxx warning from a ZcapLd, DataProofsDotnet or NetCid assembly.

### Changed

- `ZcapJsonOptions.Default.TypeInfoResolver` is the generated context, followed by a reflection
  resolver only when `JsonSerializer.IsReflectionEnabledByDefault` is true, so a JIT application
  sees no change and can still serialize its own types with the shared options; under native AOT,
  trimming or a file-based app the context is the only resolver and an unlisted type throws
  `NotSupportedException` (#154). `ZcapJsonContext` stays internal; embed a `Capability` in your own
  generated DTO as a `JsonElement` and convert with `ZcapJsonOptions.Default.GetTypeInfo(typeof(Capability))`.
- `Capability.Context` and `Proof.CapabilityChain` keep their `object`/`object[]` types and gain
  explicit union converters: reads yield `JsonElement`s as before; writes handle a string, a
  `JsonElement`, a `JsonNode`, an embedded `Capability` (chain only) and arrays or lists of those
  without reflection, and any other CLR type through the options' metadata. The bytes are pinned
  against the 6.0.0 reflection serializer (`SourceGeneratedJsonTests`).
- Every `JsonSerializer` call in both packages takes a `JsonTypeInfo`; the DataProofs proof model is
  read through DataProofs' own generated metadata. RFC 8785 goes through NetCid's `JsonElement`
  overload only (`Jcs`), so `RevocationScope.KeyFor`, caveat grant keys and generated caveat
  contexts no longer need reflection; their bytes are byte-identical to 6.0.0 and pinned
  (`JcsTests`), and `Jcs` validates a node as NetCid does, so an unpaired surrogate or a non-finite
  number still throws `JcsFormatException` instead of producing a colliding key. NetCid stays at 1.6.0; its `JsonNode` overloads are reported upstream
  ([moisesja/net-cid#65](https://github.com/moisesja/net-cid/issues/65)).
- The reflection overloads `Register<TCaveat>(string)` and `AddZcapCaveatType<TCaveat>(type)` are
  annotated `[RequiresUnreferencedCode]`/`[RequiresDynamicCode]` and throw an
  `InvalidOperationException` naming the typed overload where reflection-based serialization is
  disabled. `Caveat.IsAttenuationOf` compares parameters through the metadata either overload
  registered.
- The revocation endpoint is mapped with the `RequestDelegate` overload and responds with
  `TypedResults.Json` and explicit metadata (Core's context first, the adapter's
  `ZcapAspNetCoreJsonContext` for the two contracts): same bytes and content type as 6.0.0 (the
  `200` body keeps its null members), no host `JsonOptions` needed, and the `Accepts` and
  cookie-redirect metadata the delegate overload used to add are declared explicitly. Under native
  AOT its `400` string bodies would otherwise have been `500`s.
- The DI helpers' generic type parameters carry `[DynamicallyAccessedMembers(PublicConstructors)]`
  so the trimmer keeps the constructors the container activates.
- A `CapabilityProfile` inspection failure now includes its cause ("could not be inspected safely:
  …"), so a serializer without metadata reads differently from a malformed body.

### Fixed

- The 6.0.0 known limitation: under native AOT, trimming or a file-based app the first delegation
  threw `InvalidOperationException` ("Reflection-based serialization has been disabled…") in
  `CanonicalIri.SignedForm`, and `CaveatTypeRegistry.Register<T>` threw inside NetCid (#154).

### Examples, tests and CI (#166)

No package change:

- `examples/ZcapLd.RevocationEndpointsDemo` gains `--walkthrough`, which provisions demo keys and a
  root with trusted startup code and drives the real endpoints: a delegated read (`200`), a stranger's
  revocation (`403`), the owner's revocation (`200`) and the same delegate's next read (`403`,
  `Revoked`). It also gains a protected resource (`POST /documents/report`, verified with
  `VerifyCapabilityInvocationDetailedAsync`; the denial outcome is disclosed only in `Development`),
  `appsettings.Development.json` raising `ZcapLd` to `Debug`, launch settings, and a README with the
  request shape `SignRevocationAsync` actually emits. As shipped in 6.0.0 the demo registered an
  empty root resolver and so refused every valid revocation.
- `examples/ZcapLd.Examples` shows a refused unauthorized revoker, a mid-chain delegator revoking only
  its own sub-delegation, and `Revoked` chain and invocation outcomes; every outcome is checked and a
  mismatch exits non-zero.
- `tests/ZcapLd.AspNetCore.Tests` adds `RevocationWalkthroughTests`, which boots the demo without
  replacing its root resolver, and CI now builds both examples, runs the console example and runs the
  ASP.NET tests (`ci-core`, `ci-aspnet`, `release-aspnet-nuget`).
- Docs no longer describe the HTTP-signature transport (#119) or request-copy binding (#161) as
  pending; both were closed as won't fix.

## [6.0.0] - 2026-11-02

Breaking: new interface and constructor parameters, a scoped `IRevocationStore`, in-stack signing
bytes, and re-delegation of some children of co-signed parents. See Changed and Security below.

### Known limitations

- Native AOT, trimmed apps and .NET 10 file-based apps (`dotnet run app.cs`) are not supported: the
  library needs reflection-based `System.Text.Json`, so the first delegation throws
  `InvalidOperationException` ("Reflection-based serialization has been disabled…") and nothing is
  authorized (#154).

### Added

- **Custom caveats return as an opt-in extension profile (#157).** Delegated capabilities
  carry `"caveat": [{ "type": …, …params }]` as in 2.x–4.x. Consumers subclass `Caveat` and
  register it with `CaveatTypeRegistry.Register<T>(type)` or `AddZcapCaveatType<T>(type)`.
  `DelegateCapabilityAsync` accepts `caveats:` again. Unlike before, every parameter is signed: each
  registered type gets a generated, pinned, never-fetched JSON-LD context
  (`urn:zcap-dotnet:caveat-context:v1:<Type>`) defining the type and each parameter as a JSON
  literal. Undeclared parameters, unregistered types, caveats without their context,
  non-canonical numbers and `null` are rejected, because RDFC would drop them (the #149 defect).
  Children must restate and narrow every inherited caveat (`IsAttenuationOf`); the issuer
  inherits unrestated ones. Caveats never authorize: resource-owned `ICaveatHandler`s
  (`AddZcapCaveatHandler`) enforce them at invocation, after signature, authorization,
  freshness and replay checks, with release on a later denial. New outcomes are
  `UnsupportedCaveat`, `CaveatNotSatisfied` and `CaveatEnforcementRequired`. Chain and proof
  verification of a caveat-bearing chain returns `CaveatEnforcementRequired` (not valid), with
  the authenticated grants and a path-bound `GrantKey` in `VerificationResult.Caveats`.
  Capabilities with caveats are not interoperable with `@digitalbazaar/zcap`. Without a registry
  nothing changes. See `docs/CAVEAT-PROFILE.md` and the fixtures in `docs/caveat-profile-v1/`.

### Security

- A proof may no longer carry its own `@context` (#159 adversarial review). Proofs are canonicalized
  under the document's context and DataProofs replaces a proof-level one before RDFC, so the member
  was accepted on the wire but never signed or read. It is now refused on every path (delegation,
  envelope and Data Integrity invocation, signed revocation), at signing as well as verification,
  including the proofs of serialized embedded ancestors at any depth and proof arrays (the normal wire
  representation, which the first cut missed: PR #163 review); the standalone route walk also
  re-validates each deserialized ancestor against the profile. The
  standalone proof path (`VerifyCapabilityProofAsync`) now applies the chain path's context-shape rule:
  a delegated capability must list zcap/v1 first and the signing suite's context. Caveat type and
  parameter names also reserve the revocation context's terms.
- Envelope invocations and signed revocation requests were canonicalized under `zcap/v1` only.
  That context does not define `created`, `proofPurpose` or `verificationMethod`, so RDFC
  dropped them from the signature: a captured request could be re-stamped to pass the #71
  freshness window after its nonce evicted. Context-less documents are now canonicalized under
  `zcap/v1` plus the proof's suite context. **Breaking (in-stack wire):** envelope invocations
  and signed revocations signed by 5.x do not verify under 6.0 and vice versa. Data Integrity
  application documents and capabilities are unchanged.
- RDFC normalizes IRIs (scheme/host case, default port, dot segments, escaped unreserved
  characters, surrounding whitespace) and drops relative ids. A variant id therefore verified
  as the signed one: a revoked capability could be re-presented as `URN:uuid:…` and verify, and
  an invocation could be replayed under a new nonce. Capability ids in a chain,
  `capabilityChain` ids, and invocation, document and revocation-request ids must now be
  absolute IRIs already in `Uri.AbsoluteUri` form; signing refuses other ids.
- dotNetRDF silently drops IRIs .NET does not consider well formed (for example `[`, `]` or a
  second `#`). A bracketed invocation target such as `?filter[id]=123` was therefore unsigned and
  could be rewritten in transit when target attenuation is enabled, and a capability whose own id
  was malformed lost its whole node from the signature (controller, actions and caveats became
  editable). Ids, `parentCapability`, targets and controllers must now be well-formed absolute
  IRIs at signing and verification; percent-encode brackets.
- dotNetRDF also signs some IRIs in a form .NET does not predict. Encoded dot segments in a target
  (`…/public/%2E%2E/admin`) signed as a path outside the delegation while the string passed
  prefix matching under target attenuation. A trailing segment of invisible characters in an
  http(s) id (`…/7/%C2%AD`) signed as `…/7/` and evaded revocation and replay keys. Ids and targets
  must now be signed exactly as written: the verifier canonicalizes them with the same RDFC
  canonicalizer, caching the result. A query needs a path: write `https://host/?q`, not
  `https://host?q`, which RDFC signed as the former.
- RDFC canonicalization now fails closed (DataProofs 1.5.0, from dataproofs-dotnet#36): input with
  an undefined term or an IRI that would be dropped or respelled is refused (`JsonLdDataLossException`)
  instead of being left out of the signature. zcap's own checks still run first and report specific
  outcomes. For example, an extension member no context defines (`"note": "x"`) could be added to a
  capability or proof after signing and still verify. Now verification returns `InvalidSignature`
  and signing throws DataProofs' `ProofGenerationException` (inner `JsonLdDataLossException`).
  A capability whose `@context` is `zcap/v1` alone can no longer be signed, and an RDFC proof over
  it no longer verifies: that context does not define the suite's `type`, `created`, `proofPurpose`
  or `verificationMethod`, so its proof options were largely unsigned. `CapabilityService` always
  emits `[zcap/v1, suite]`, and for that shape the signing bytes are unchanged. (DataProofs' legacy
  verifier still also accepts a proof made with its JCS variant, which binds every member verbatim.)
- Signed revocation requests now bind their purpose, `reason` and `metadata`. No published context
  defines `capabilityRevocation`, `revocationReason` or `revocationMetadata`, so RDFC dropped all
  three, and DataProofs 1.5.0 refuses them. The library now adds its own revocation context
  (`urn:zcap-dotnet:revocation-context:v1`, served from memory) when it canonicalizes a revocation
  request. The wire shape is unchanged, but the signing bytes change, and editing `reason` or
  `metadata` now invalidates the request. They remain informational, never authorization inputs.
- **A delegatee could remove its own `allowedAction` and invoke any action** (reproduced on the
  released ZcapLd.Core 5.0.0). JSON-LD lets the same signed triples be written as
  `"@nest": {"allowedAction": […]}`, as an
  `@included` node carrying the capability's id, or under the full IRI
  `https://w3id.org/security#allowedAction`. The delegator's signature still verified, but the
  verifier read `allowedAction` from its model, saw none, and treated the capability as
  unrestricted when the parent had no `allowedAction` (the default root shape). This worked on the
  envelope and Data Integrity invocation APIs, at any depth, and also hid `expires` from standalone
  proof verification. Keys that are JSON-LD keywords (other than `@context`) or IRIs are now
  refused in capability and proof JSON in every profile (`MalformedCapability`); before, only a
  verifier with a caveat registry refused them.
- A signed revocation `reason` or `metadata` could be erased in transit by rewriting it in a form
  that signs the same statements (`["…"]`, `{"@value": "…"}`, `@nest`). The request was still
  accepted and the record stored no reason. A revocation request whose reason is not a string, or
  whose metadata is not an object of strings, is now refused.
- Caveat type names that are ZCAP or suite context terms are refused at registration.
- In a proof set the chain walk took the parent from the first delegation proof but accepted
  any proof's signature, so a junk first proof could choose the parent that a valid proof was
  judged against. The walk now tries each chain the delegation proofs name (depth first, at most
  16) and verifies each link only with the proof whose chain it followed. An unverified proof
  therefore can neither choose another proof's parent nor exclude a valid proof that embeds a
  different representation of the parent. Revocation is authorized against each verified chain in
  turn. The standalone path sweeps every delegation proof's ancestry for revocation.

### Changed

- **DataProofsDotnet.Core, Rdfc and Legacy 2.0.0** (from 1.5.0). The proof members DataProofs models
  (`created`, `expires`, `proofPurpose`, `verificationMethod`, `challenge`, `domain`, `nonce`, …) are now
  compared with the signed N-Quads in both directions (GHSA-6fxh-mc39-94vc), so a modeled member renamed
  away through a context, or one the issuer never signed, fails as an invalid signature. zcap's
  `capabilityChain`, `capability`, `capabilityAction` and `invocationTarget` are unmodeled there and remain
  bound by zcap's own context and profile checks. RDFC tied-blank-node labelling is corrected upstream
  (dotnetrdf#917). **Breaking (wire): this changes the signed bytes of some existing capabilities.** A
  delegation whose `capabilityChain` embeds a parent that carries two or more delegation proofs (a
  co-signed parent) canonicalizes those proof graphs as tied blank nodes. 5.x and earlier labelled them in
  dotNetRDF's defective order, so a child signed then verifies under 6.0 only when that order happened to
  be the correct one: 13 of 24 generated chains return `InvalidSignature`. The co-signed parent itself,
  single-proof chains and every golden vector are unchanged. Reissue (re-delegate) affected children under
  6.0. Verifiers on 5.x and 6.0 disagree on such children, so during a rollout either upgrade every
  verifier before reissuing, or expect an affected child to be refused by whichever side did not sign it.
  `DataProofsCanonicalizationCompatibilityTests` pins a pre-upgrade affected chain (`InvalidSignature`)
  and an unaffected one (`Valid`) from `tests/ZcapLd.Core.Tests/Compliance/fixtures`. Strings with
  `@direction` are now signed instead of refused. Consumers must recompile against 2.0.0 (legacy-suite constructor change).
  The lenient test canonicalizer (`LenientRdfcCanonicalizer`) keeps dotNetRDF's lossy expansion but now
  canonicalizes through DataProofs, so adversarial signers share the corrected labelling.
- `DataProofsDotnet.Core`/`Rdfc`/`Legacy` 1.3.0 → 1.5.0 (see Security for the fail-closed
  canonicalization; accepted input signs the same bytes). `NetDid.Core`/`Method.Key` 3.1.0 → 4.0.0:
  its breaking change concerns did:webvh witness files, which zcap does not use.
  `Microsoft.Extensions.Logging.Abstractions`, `Microsoft.AspNetCore.Mvc.Testing` and
  `Microsoft.Data.Sqlite` 10.0.13 → 10.0.14 (NetDid 4.0.0 requires 10.0.14), and
  `Microsoft.SourceLink.GitHub` 10.0.402 → 10.0.403. `NetCid` 1.6.0 is now a direct dependency
  (RFC 8785). NetCrypto 1.7.1 is already the latest release. The JavaScript interop peer is unchanged.
- Breaking API: `ICapabilityService.DelegateCapabilityAsync` gains a trailing `caveats`
  parameter. `SigningService`, `CapabilityService` and `VerificationService` constructors gain
  optional caveat parameters. `VerificationOutcome` gains three members (appended).
- Breaking API: revocation records are scoped (#158, see Security). `RevocationRecord` and
  `RevocationRequest` gain a required `Scope` (`RevocationScope.Root`, `.Unscoped` or
  `.Delegated(delegator)`; `RevocationScope.ForDelegationProof(proof)` derives it) and
  `RevocationRecord.Key`. `IRevocationStore` becomes `UpsertAsync`, a batched `GetAsync(keys)` and
  `DeleteAsync(key)`, keyed by `RevocationRecord.Key` only. `IRevocationService` takes the scope on
  `GetRevocationAsync`/`IsRevokedAsync` and gains a batched `FindRevocationAsync`;
  `IVerificationService.IsCapabilityRevokedAsync` takes the scope. A custom store must be
  rewritten: key rows by `Key`, never by the capability id, and persist the scope. Migrate 5.x
  rows to `RevocationScope.Unscoped` records, which every chain honours as before; the demo's
  `SqliteRevocationStore` does this at startup. Operator writes through `RevokeAsync` must choose a
  scope explicitly. `IsCapabilityRevokedAsync(id, RevocationScope.Unscoped)` is not the old bare-id
  check: it sees only unscoped records; ask with the capability's own scope
  (`RevocationScope.ForDelegationProof(proof)` or `RevocationScope.Root`).
- Breaking (ASP.NET): the anonymous `GET {prefix}/{capabilityId}` status endpoint is removed. The
  ZCAP specification and the Digital Bazaar stack define only the POST, and a bare id has no
  single status once records are scoped. Holders learn of revocation from a `Revoked` outcome;
  expose `IRevocationService` behind your own authorization if you need status queries.

### Fixed

- **Caveat chains of three or more delegations were refused on the wire.** The profile scan treated an
  embedded ancestor's own `capabilityChain` entries as ordinary members, so a grandparent's caveat inside
  the parent's serialized proof was refused as unsupported vocabulary once the leaf had been parsed from
  JSON; the same chain verified while it was still typed in the issuing process. Found while closing the
  serialized-proof `@context` gap (PR #163 review): `CheckRawProofs` now scans those entries
  capability-level. `DeepCaveatChainWireTests` pins it.
- **P-256 (`EcdsaSecp256r1Signature2019`) could not sign or RDFC-verify (#159).** The suite catalog
  advertised it with `https://w3id.org/security/suites/ecdsa-2019/v1`, a URL from the 2022 CG draft
  that was never published, so the offline context loader failed closed and every P-256 delegation,
  invocation and revocation failed with `ProofGenerationException`. A P-256 capability now carries
  zcap-dotnet's own suite context, `urn:zcap-dotnet:ecdsa-secp256r1-2019-context:v1` (the
  `ed25519-2020/v1` shape with the P-256 suite and key type names, embedded and never fetched). It
  defines the same terms as the `ed25519-2020/v1` shape, and a probe against the published definitions
  of the type (`security/v2`, `credentials/v1`) produced identical N-Quads, so the choice does not
  affect signed bytes; the unpublished URL is no longer a supported context. P-256 remains a zcap-dotnet-only profile. New tests sign and verify P-256 delegation, chain
  verification, envelope and Data Integrity invocation, revocation, a mixed Ed25519/P-256 chain and the
  suite-context binding; golden vectors pin the fixed-key did:key, the RDFC-1.0 signing payload and a
  frozen proof. Caveat registration now reserves the terms of every catalog suite context and fails
  loudly when the loader cannot serve one (it silently skipped the P-256 context). The test
  `InMemoryDidProvider` holds P-256 keys.
- **JCS-variant legacy proofs no longer verify (#159).** DataProofs' legacy suites fall back from the
  RDFC variant to the JCS variant by default (the variants share a proof type), including over a document
  carrying members no context defines. zcap never produced one and the fallback was not a forgery path
  (JCS binds every member verbatim), but it was wider than the RDFC-1.0 profile. The suites are now
  constructed with `LegacyVariantVerification.ConstructedVariantOnly` (DataProofs 2.0.0): a JCS-variant
  `Ed25519Signature2020` or `EcdsaSecp256r1Signature2019` proof returns `InvalidSignature`, and an invalid
  proof is canonicalized once instead of twice. `LegacyProofCryptoVariantTests` pins the refusal.
- A proof member DataProofs models with a fixed JSON type, given another type (`"domain": 123`,
  `"challenge": {}`), made the proof mapping throw. Verification reported `CouldNotVerify`, which is
  reserved for infrastructure faults, and logged it as one. The profile gate now refuses such a proof
  as `MalformedCapability` on every path and before signing, and `LegacyProofCrypto.Verify` keeps its
  never-throw contract.
- `MapZcapRevocationEndpoints` decoded the `{*capabilityId}` route value a second time although
  ASP.NET Core had already decoded it once (keeping `%2F`). Every root id
  (`urn:zcap:root:https%3A%2F%2F…`) therefore read as a different id: `POST` could not revoke a
  root, and the since-removed `GET` reported a revoked root as not revoked (#155). The endpoint now
  recovers the id from the raw request target and decodes it exactly once; a host without a raw
  target (the in-memory `TestServer`) falls back to the once-decoded route value. Clients still send
  `encodeURIComponent(capabilityId)`.

### Security

- Revoking a root capability now authorizes against the trusted root (the explicit root or the
  configured `IRootCapabilityResolver`), never the request's copy. A root-only chain has no
  delegation proof, so a caller could previously present a known root id with their own
  `controller` and have it revoked (#155). Whether an id names a root is decided by the verifier's
  trust store, not by the request's `parentCapability`: a known root id is anchored however the
  request shapes it, and a root-shaped or `urn:zcap:root:`-named capability the verifier cannot
  resolve fails closed. Root revocation therefore requires a root resolver or the explicit-root
  overload.
- The explicit-root `RevokeCapabilityAsync` overload now scopes the call to its root: a root may
  be revoked through it only when it is that root, matching the existing rule that a delegated
  chain must end at it. Previously any root the resolver knew could be revoked through an
  unrelated explicit root.
- Behavior change: when an `IRootCapabilityResolver` is configured, revocation consults it for the
  id being revoked even on the explicit-root overload, so a forged delegation cannot borrow a
  trusted root's id. A resolver fault fails the revocation closed; the request can be retried
  because its nonce is not consumed. Without a configured resolver nothing changes. Resolvers
  must return null for unknown ids: one that throws instead now blocks delegated revocations. A
  result whose id differs from the requested id is treated as "not a root".
- An unresolvable `urn:zcap:root:` id is refused in any casing, since the `urn` scheme and the
  namespace are case-insensitive.
- Revocation records were keyed by the bare capability id, and a delegated id is chosen by
  whoever signs the delegation. Anyone with a valid chain under any root a verifier trusted could
  mint a delegated capability carrying another capability's id, revoke it, and revoke the
  victim's capability with it: siblings under one root, delegations under any other root the
  verifier trusted, and custom root ids trusted only by another verifier sharing the store
  (#158). Records are now scoped, following `bedrock-zcap-storage`'s `(delegator, capability.id)`
  key: to the delegator that signed the capability (`Delegated`, the DID of the delegation proof's
  verification method), to the root (`Root`), or, for migrated 5.x and operator records only, to
  every chain (`Unscoped`). Each chain link is looked up under the delegator of the proof that
  verified it, after that proof verifies, in one store read per chain; the standalone proof path
  evaluates each leaf proof as its own candidate and verifies every embedded ancestor's delegation
  proof as a chain link before trusting its delegator, failing the candidate closed otherwise (the
  ancestry is presented, not authenticated, so a revoked delegator must not be able to re-sign a
  child around a copy of its capability with the proof stripped or its verification method
  swapped); below the first level this path now needs a root resolver or explicit root, and a
  failing proof in a set never vetoes a valid one, at the leaf or at any embedded ancestor (each
  ancestor proof is walked as its own route and discarded whole when it fails), and revocation is
  judged per route (a co-signed ancestor yields one route per co-signer; the first unrevoked route is
  accepted, as on the chain path). The signed path records
  the delegator of the accepted chain and every co-signer of the same chain, so a proof set cannot
  be revived by dropping a proof. A forged copy of an id is signed by the forger and lands in the
  forger's scope, where no genuine chain looks. Store keys are opaque digests of id and scope;
  `RevocationService` refuses records it did not request, reads each write back before the replay
  nonce is consumed, and evicts expired records by exact key, so a misbehaving store fails closed.
  The revocation-authorization memo of refused controllers now records refusals only.
- Accepted for this release (#161): a signed revocation request binds the capability id, not the copy
  presented with it, and it does not name a verifier (`invocationTarget` is signed but only compared
  with the request body). Records are written before the nonce is consumed, so a failed write can be
  retried. A captured request can be re-posted while fresh (five minutes by default) with another
  copy of the id, which records that copy's scopes before the replay is refused, or sent to another
  verifier that trusts the chain. It can only widen a revocation the signer could have made, and it
  grants nothing.

## [5.0.0] - 2026-10-25

### Security and breaking changes (#149)

- Remove `Capability.Caveat`, typed caveats (including Expiration), registry/converter,
  processors, `InvocationContext`, context-properties verification overloads, caveat
  exceptions/outcomes, HTTP handler and caveat DI APIs. No legacy acceptance mode.
- Reject all capability `caveat` fields, including null/empty/custom values and embedded
  ancestors, at issuance and verification. `UsageCount.maxUses` and `ValidWhileTrue.uri`
  were not signature-bound; holders could alter restrictions without the delegator key.
- Reject equivalent absolute-IRI/prefixed keys and nested JSON-LD restriction nodes.
  Scan capability/proof extension JSON and restrict their contexts to zcap/v1 and
  supported proof suites, including on signing and standalone verification paths.
- Bound profile inspection at depth 64 and 65,536 visited values, with a distinct
  resource-limit diagnostic. Maximum-length chains with array-form proofs and large
  action lists remain accepted.
- Add `VerificationPolicy.AllowTargetAttenuation` (default false, matching JavaScript).
  Enable explicitly for delegated/invoked path or query suffixes. Add the optional
  `invocationTarget` delegation parameter, checked against the parent before signing.
- Keep RDFC-1.0 and existing proof suites. Update the supported profile documentation to
  v0.4.0; its caveat-removal note already appeared in published v0.3.0. Modernized example
  cryptosuites do not require changing the library's interoperable proof format.
- Replace remote-caveat examples with native restrictions and verifier-owned revocation.
  Document query interpretation and multi-verifier revocation distribution obligations.
- Align interop dependency pins and add target-policy, exact JS vocabulary-error,
  authentic restriction rejection by .NET, and signature-tampering interop tests.

### Fixed (#148)

- `CompositeDidResolver` now implements `IVerificationRelationshipResolver`. Controller
  authorization (`capabilityInvocation` / `capabilityDelegation`) is routed to the resolver
  registered for the *controller's* DID method, so a verifier built on the composite authorizes
  non-`did:key` controllers (for example `did:webvh`) without a separately wired relationship
  resolver. Previously the composite exposed only `IDidResolver`, the verifier fell back to its
  `did:key`-only default and every non-`did:key` controller was denied (`UnauthorizedController`).
- Routing fails closed with a tri-state result, never an exception, so a multi-controller check
  continues to the next controller. An unroutable controller method yields `methodNotSupported`
  (logged at Debug; attacker-drivable). A registered resolver that resolves keys only yields
  `internalError` (logged at Warning; operator misconfiguration). Successful key resolution is
  never treated as evidence of authority.
- A method adapter that throws from its relationship check is reported as `internalError`
  (Warning) for that controller instead of aborting verification as `CouldNotVerify`, so a
  co-controller of another method is still consulted when one method's host is down. Only
  cancellation requested through the caller's token propagates; an adapter's own timeout
  (`HttpClient.Timeout` raises `TaskCanceledException` with the caller's token not cancelled) is
  a fault for that controller alone.
- The composite's key-resolution path throws `CapabilityValidationException` (was
  `InvalidOperationException`) for a DID with no registered resolver, so an attacker-chosen
  `verificationMethod` of an unknown method logs at Debug like `DidKeyResolver`'s unsupported-DID
  failure instead of Warning.
- Verifier precedence is unchanged and now tested: an explicit `relationshipResolver` argument or
  DI registration wins over what the `IDidResolver` self-provides, which wins over the `did:key`
  default. The controller-not-resolvable log line now includes the resolver's diagnostic message.
- Migration: hosts that bridged the gap with their own relationship-aware composite can delete it
  and register `CompositeDidResolver` through `AddZcapDidResolver` or the `VerificationService`
  constructor. Registering the same composite explicitly as `IVerificationRelationshipResolver`
  is redundant but harmless. Register full method prefixes with the trailing colon (`did:key:`).

### Dependencies

- Pins moved to the latest stable releases: `NetCrypto` 1.6.0 → 1.7.1 (also in
  `interop/ZcapLd.Interop`, whose own pin must match Core's or restore fails with `NU1605`),
  `DataProofsDotnet.Legacy` 1.1.1 → 1.3.0 (now level with `DataProofsDotnet.Core`/`Rdfc`),
  `Microsoft.Extensions.Logging.Abstractions` 10.0.13, `Microsoft.SourceLink.GitHub` 10.0.402,
  `Microsoft.Data.Sqlite` 10.0.13 (demo; clears the transitive `SQLitePCLRaw.lib.e_sqlite3`
  2.1.11 advisory GHSA-2m69-gcr7-jv3q), `Microsoft.AspNetCore.Mvc.Testing` 10.0.13, and test
  tooling (`Microsoft.NET.Test.Sdk` 18.11.0, `xunit.runner.visualstudio` 4.0.1,
  `coverlet.collector` 10.1.0, `FluentAssertions` 8.11.0, `Xunit.SkippableFact` 1.5.85).
  `NetDid` stays at 3.1.0 (latest). The pinned JavaScript interop peer is unchanged.

### Migration

Remove caveat constructor/creation parameters and use `expires`, `allowedAction`, and
`invocationTarget`. Remove `ICaveatProcessor` from verifier construction. Remove context
property arguments; explicit-root envelope verification now takes three arguments.
Use a shared authoritative revocation store rather than `ValidWhileTrue`. Existing
caveat-bearing documents are rejected and must be replaced with supported restrictions.

## [4.2.0] - 2026-07-28

Foundation bump to NetDid 3.0.0 (adds `did:ethr` support upstream). Shipped as a **minor**, not a major:
NetDid 3.0.0 is source-compatible with 2.x for consumers, zcap's own public API compiles identically,
and the golden-vector proof + canonicalization suites confirm the `Ed25519Signature2020` /
`EcdsaSecp256r1Signature2019` proof bytes are byte-identical — capabilities issued by 4.1.x verify
unchanged.

### Changed

- **Dependencies — NetDid bumped to 3.0.0.** `NetDid.Core` / `NetDid.Method.Key` **2.2.0 → 3.0.0**
  (upstream adds `did:ethr` and pulls in its supporting deps — e.g. `Microsoft.IdentityModel.Tokens` —
  transitively). NetDid 3.0.0's `NetCrypto` floor is **1.4.0**, which zcap already pins (from 4.1.1), so
  there is no `NetCrypto` change and no `NU1605` downgrade. The surfaces zcap uses (DID resolution,
  `did:key`, `IVerificationRelationshipResolver`) are unchanged; `did:ethr` is a new method zcap does
  not itself consume. Resolved graph: NetDid.* 3.0.0, NetCrypto 1.4.0, DataProofs 1.1.1. Restore clean,
  full suite green (464 Core + 33 AspNetCore).

## [4.1.1] - 2026-07-27

Dependency bump only. No source, API, or wire changes — the golden-vector proof and canonicalization
suites confirm the `Ed25519Signature2020` / `EcdsaSecp256r1Signature2019` proof bytes are
byte-identical, so capabilities issued by 4.1.0 verify unchanged.

### Changed

- **Dependencies — DataProofs and NetCrypto bumped.** `DataProofsDotnet.Core` / `DataProofsDotnet.Rdfc`
  **1.1.0 → 1.1.1**, `DataProofsDotnet.Legacy` **1.0.1 → 1.1.1**, and `NetCrypto` **1.2.0 → 1.4.0**.
  Restore is clean (no `NU1605` downgrade), the resolved graph converges (DataProofs 1.1.1, NetCrypto
  1.4.0), and the full suite (464 Core + 33 AspNetCore) is green. `NetDid.*` stays at **2.2.0** (the
  #127 convergence pin) pending the NetDid 3.0.0 line; NetDid 2.2.0 remains compatible with NetCrypto
  1.4.0.

## [4.1.0] - 2026-07-13

Foundation-pin bump only (issue #127) so a consumer graph can converge cleanly at net-did 2.2.0 /
NetCrypto 1.2.0 — required for `net-wallet-sdk` 0.2.0's identity document-update / key-rotation
integrity contract (FR-ID-10), which depends on net-did 2.2.0's `DidUpdateResult` evidence. No source,
API, or wire changes; capabilities issued by 4.0.0 verify unchanged.

### Changed

- **Dependencies — foundation pins bumped (additive).** `NetDid.Core` / `NetDid.Method.Key`
  **2.0.1 → 2.2.0** and `NetCrypto` **1.1.0 → 1.2.0**. The surfaces ZcapLd uses (DID resolution,
  `did:key`) are unchanged; net-did 2.2.0's new `DidUpdateResult` members are nullable additions.
  Restore is clean (no `NU1605` downgrade) and the full suite (464 Core + 33 AspNetCore) is green.

## [4.0.0] - 2026-06-19

Delegates zcap's cryptography and canonicalization to the composable foundation (issue #108) and
makes the wire format interoperable with the `@digitalbazaar/zcap` reference implementation.
Includes everything in the 3.0.0 section below (which was never released as a separate version).

### Added

- **`@digitalbazaar/zcap`-compatible Data Integrity invocations ("Path A", #117).** New
  `SigningService.SignCapabilityInvocationAsync(...)` produces a secured application document with a
  `capabilityInvocation` proof whose proof object alone carries `capability`/`capabilityAction`/
  `invocationTarget` (no self-contained envelope), and
  `VerificationService.VerifyCapabilityInvocationAsync(securedDocument, expectedAction, expectedTargets[, …])`
  verifies one (signature over the application document, then chain/attenuation/caveats/controller/
  freshness/replay). The verifier has **two security gates** (added after an adversarial red-team of the
  initial implementation): (a) the relying party MUST declare `expectedAction` + `expectedTargets` (and
  may pin `expectedRootCapabilityIds`) — the verifier fails closed unless the proof matches, mirroring
  `@digitalbazaar/zcap`'s required `expectedAction`/`expectedTarget`/`expectedRootCapability` and
  preventing a confused-deputy replay of an invocation signed over a different capability; (b) the
  application document's `@context` is validated (array, `[0]==zcap/v1`, includes the suite context)
  before the signature is trusted, so the invocation terms are actually inside the signed RDFC N-Quads
  (without it, stripping `zcap/v1` lets an attacker rewrite them — a forgery). Round-trips live against
  the real `@digitalbazaar/zcap` `CapabilityInvocation` purpose — root **and** delegated, both
  directions — in `interop/run-interop.sh` (checks 7–12). **Additive**: the self-contained `Invocation`
  envelope (in-stack + revocation) is unchanged. HTTP-Signature invocations ("Path B") remain a follow-up (#119).

### Breaking Changes

- **Canonicalization is RDFC-1.0 only — JCS support removed.** RDFC-1.0 (W3C RDF Dataset Canonicalization) is now the sole canonicalization, which is what makes proofs verify under `@digitalbazaar/zcap` (proven live by `interop/run-interop.sh`). `SigningService` and `VerificationService` no longer accept a `canonicalizationMethod` argument; the `AddZcapRdfcCanonicalization()` DI toggle and the `JcsDocumentCanonicalizer` / `JsonCanonicalizer` types are removed. **No backwards compatibility:** JCS-signed capabilities issued by ≤3.x do not verify and must be re-signed under RDFC-1.0. (See the revocation-integrity entry below for one behavioral consequence.)
- **Security — signed revocation `reason`/`metadata` are no longer tamper-evident.** A consequence of the RDFC-1.0 switch: RDFC drops JSON-LD terms not defined in a served context from the signed N-Quads, and the free-form revocation `reason`/`metadata` are not zcap-context terms. Under JCS they were part of the signed bytes (altering `reason` after signing invalidated the proof); under RDFC-1.0 they are **informational only** — an actor who already holds a validly-signed revocation request can alter its `reason`/`metadata` without breaking the signature. **What remains protected (unchanged):** the bound revocation fields — *which* capability is revoked (`capability`), the `revoke` action (`capabilityAction`), and the `invocationTarget` — plus the revoker's authentication (key possession; `RevokedBy` is the authenticated verification method, never client-asserted). So a revocation still cannot be forged, retargeted to a different capability, or attributed to a different party; only the audit note is no longer bound. Consumers who treated `reason` as tamper-evident must adjust. (If binding is required, a dedicated revocation JSON-LD context can restore it — not done here.)
- **`allowedAction` omit-to-widen closed (spec MUST / attenuation soundness).** When a parent restricts `allowedAction`, a delegated child MUST now specify a non-empty subset; a child that omits `allowedAction` under a restricting parent is rejected on both the verification path (`VerificationService.ValidateAttenuation`) and at create time (`CapabilityService.ValidateAttenuation`). Previously a missing child `allowedAction` silently widened authority back to "any action". Matches `@digitalbazaar/zcap` `hasValidAllowedAction`. (A parent with no `allowedAction` is unrestricted, so a first-level child of an action-less root may still omit it.)
- **Root id encoding matches `encodeURIComponent` exactly.** The root capability id is `urn:zcap:root:{encodeURIComponent(invocationTarget)}`; the new `UriEncoding.EncodeUriComponent` un-escapes `! ' ( ) *` that `Uri.EscapeDataString` over-escapes, so for invocation targets containing those characters the id is now byte-identical to what `@digitalbazaar/zcap` derives (previously divergent). Plain http(s) targets were already identical.
- **Verify-path `@context` and root-invariant enforcement (W3C MUST closeouts).** The crypto verification paths now enforce spec invariants the create path already checked but `VerificationService` never called: (a) a **root** `@context` MUST be the single string `https://w3id.org/zcap/v1`; (b) a **delegated** `@context` MUST be an array whose first entry is `https://w3id.org/zcap/v1` and which includes the signing suite context; (c) a **root** MUST NOT carry `expires`/`allowedAction`/`caveat` (rejected unconditionally on verify, matching `@digitalbazaar/zcap`, which rejects root `expires`). **Unknown/unmodeled** root fields (`Capability.AdditionalProperties`) are rejected only under the new opt-in `VerificationPolicy.RejectUnknownRootFields` (default `false`): `@digitalbazaar/zcap`'s `checkCapability` *ignores* unknown root fields and `AdditionalProperties` (`[JsonExtensionData]`) exists to round-trip them, so rejecting them by default would be stricter than the reference impl. Conformant capabilities (including everything zcap-dotnet's create path emits) are unaffected; only malformed/non-conformant documents that previously slipped through the crypto verify path are now rejected with `MalformedCapability`.

- **Dependencies / source — crypto + canonicalization delegated to the shared stack.** `NetDid.Core` / `NetDid.Method.Key` move **1.3.1 → 2.0.1** (NetDid 2.0 relocated its cryptographic primitives to **NetCrypto**), `NetCrypto` **1.1.0** is added as a direct reference, the direct `dotNetRdf.Core` reference is replaced by **DataProofsDotnet.Core / .Rdfc / .Legacy 1.0.1** (which own dotNetRDF + the proof cryptosuites transitively), and **NetCid** rises to 1.6.0. Consumers **recompile**: the crypto types that lived under `NetDid.Core.Crypto` (`DefaultCryptoProvider`, `KeyType`, `EcdsaSignatureFormat`, `DefaultKeyGenerator`) are now `NetCrypto.*`. **The proof wire format is unchanged** (see below).
- **API — the crypto-suite extension surface is removed.** `ICryptoSuite`, `ICryptoSuiteProvider`, `CryptoSuite`, `CryptoSuiteProvider`, `IDocumentCanonicalizerProvider`, `DocumentCanonicalizerProvider`, `SignatureVerifier`, and `AddZcapCryptoSuite<T>()` are all removed. zcap is no longer a crypto-extension point: it supports a fixed set of suites (`Ed25519Signature2020`, `EcdsaSecp256r1Signature2019`) via the internal `ZcapSuiteCatalog`, with sign/verify delegated to DataProofs' legacy cryptosuites. `SigningService` / `VerificationService` drop their suite-provider and canonicalizer-provider constructor parameters; canonicalization is RDFC-1.0 only (see the RDFC-only entry above — the earlier `canonicalizationMethod` / `AddZcapRdfcCanonicalization()` selection was itself removed). New curves are added in NetCrypto + DataProofs and wired into `ZcapSuiteCatalog`, never via a zcap API (see `docs/crypto-suite-extensibility-decision.md`). In-policy under SemVer (a major 4.0.0 bump).

#### From the security + compliance scan remediation

- **Behaviour — a delegated zcap MUST carry `expires` to verify.** `VerifyInvocationAsync` / `VerifyCapabilityChainAsync` now reject a delegated capability that omits `expires` with `VerificationOutcome.MalformedCapability`, enforcing ZCAP-LD MUST-15 on the verification path (previously only at create-time, which the crypto paths never call). **Any in-the-wild delegated zcap missing `expires` fails until re-delegated with an expiration.** The revocation-authorization path is exempt (`requireDelegatedExpires: false`) so a non-expiring delegation stays **revocable**; the standalone `VerifyCapabilityProofAsync` single-link check is unaffected (consistent with the #73 ceiling). This also closes an attenuation gap where a child could outlive a short-lived parent by omitting `expires`.
- **Behaviour / API — `UsageCountCaveat` is enforceable only via the invocation context.** `IsSatisfied` no longer reads the `[JsonIgnore]` `CurrentUses` field (always 0 on a wire-deserialized caveat → silently unlimited); it reads the current count from `InvocationContext.Properties[UsageCountCaveat.CurrentUsesContextKey]` (key `"zcap:usageCount"`) and **fails closed** when absent. **Callers that set `CurrentUses` directly are now denied** — migrate to supplying the count from your own usage store, e.g. `VerifyInvocationAsync(invocation, capability, new Dictionary<string, object> { ["zcap:usageCount"] = priorUses })`.
- **API / wire — the anonymous revocation-status GET returns only `{capabilityId, isRevoked}`.** `MapZcapRevocationEndpoints`' `GET /{capabilityId}` no longer discloses `RevokedBy` / `Reason` / `RootCapabilityId` / `RevokedAt` / `ExpiresAt` / `Metadata` to unauthenticated callers. **Consumers who need the richer payload must expose it behind their own authorization.**

### Security

Remediation of a multi-agent security + W3C ZCAP-LD compliance scan (28 confirmed findings, after adversarial per-finding verification). The three behaviour/API breaks above also fall out of this work; additionally:

- **ValidWhileTrue SSRF closed.** The caveat URI is attacker-controlled, so the new `SsrfGuard` runs a pre-flight host check in `HttpValidWhileTrueHandler` (rejects loopback / link-local incl. cloud metadata `169.254.169.254` / RFC1918 / CGNAT / unique-local, and the IPv4-mapped-IPv6 bypass), and `AddZcapValidWhileTrueSupport` configures the named `HttpClient` with no auto-redirect, a connect-time guard (`SsrfGuard.SafeConnectAsync`, closing the DNS-rebind window), a 10 s timeout, and a 64 KB response cap. All fail closed.
- **Offsetless `created` / `expires` timestamps parse as UTC** (`ZcapTimestamps.Parse` now uses `AssumeUniversal | AdjustToUniversal`) — previously read in the verifier's local timezone, so verifiers in different zones could disagree on expiry/freshness by up to ~26 hours. `ZcapTimestamps.ParseOrNull` is now total (returns null on an unparseable value instead of throwing).
- **Duplicate JSON keys are rejected** — `ZcapJsonOptions.Default` sets `AllowDuplicateProperties = false`, removing a cross-stack last-wins ambiguity.
- **Sign-time self-verification** — `SigningService` verifies a produced proof against the resolved verification key before returning, turning an HSM/KMS key-mapping mistake into an immediate `CryptographicException` rather than a silent mis-issuance discovered only at verify time.
- **Bounded / hardened verification** — `MaxChainLength` is enforced *during* the chain walk (bounds work, not just acceptance); the standalone proof path now enforces parent/child caveat compatibility; `IsValidInvocationTarget` rejects `..` path-segment suffixes; built-in time caveats evaluate against the signed `InvocationContext.InvocationTime` (#71); the revoke POST body is capped at 1 MB before deserialization. The unused public `JsonCanonicalizer.RemoveProofField` / `CanonicalizeWithoutProof` (which diverged from the live canonicalization path) are removed.

### Changed

- **Proof signing/verification (Stage C)** is delegated to DataProofs' legacy Linked-Data-Signature cryptosuites — `Ed25519Signature2020` / `EcdsaSecp256r1Signature2019` (`DataProofsDotnet.Legacy`) — via the new `LegacyProofCrypto` engine; a `DidSignerAdapter` exposes the consumer's `IDidSigner` as a `NetCrypto.ISigner`. zcap retains its proof model, chain walking, the #68 key-type binding, and all authorization/policy. `IDidSigner` is unchanged (no consumer break).
- **`RdfcDocumentCanonicalizer`** is now a thin adapter over `DataProofsDotnet.Rdfc.RdfcDocumentCanonicalizer`; a new internal `RdfcContextDocumentLoader` serves zcap's embedded JSON-LD contexts (`zcap/v1`, `ed25519-2020/v1`) offline (DataProofs' offline loader does not bundle them) and delegates core W3C contexts to it. `CachedContextLoader` (and its HTTP fallback) is removed.
- **`JsonCanonicalizer`** now delegates RFC 8785 canonicalization to `NetCid.JcsCanonicalizer`, preceded by a null-object-member strip (preserving zcap's historical behavior). Key ordering is now RFC 8785 code-unit order (culture-invariant), fixing a latent locale-dependent determinism bug; canonical bytes are unchanged for spec-conformant (lowercase-ASCII-key) capabilities.

### Wire compatibility

- **Capabilities issued by 3.x still verify — no re-delegation.** The `Ed25519Signature2020` / `EcdsaSecp256r1Signature2019` proof bytes are unchanged. A golden-vector suite (`tests/ZcapLd.Core.Tests/Compliance/ProofGoldenVectorTests`, `CanonicalizationGoldenVectorTests`) pins the deterministic `proofValue`, the RDFC N-Quads + hash-concat payload, and the JCS null-skip behavior byte-for-byte across the swaps.

## [3.0.0] - Folded into 4.0.0 (never released separately)

### Breaking Changes

- **Behaviour — replay protection ON by default**: the convenience `VerificationService` constructors (2-, 3-, and 4-arg) now default to a fresh `InMemoryNonceStore` instead of `NullNonceStore` (Issue #62; security rationale under **Fixed**). A 2.x consumer that relied on the previous (insecure) `NullNonceStore` default sees changed behaviour: same-process replays are now rejected. **Concretely, any caller that re-submits the same `Invocation` instance (same `Id`) twice — retries, idempotency layers, logging/replay middleware, and tests — now sees the _second_ `VerifyInvocationAsync` / `RevokeCapabilityAsync` call return `false`; mint a fresh `Invocation.Id` per request.** Because `InMemoryNonceStore` is process-local and ephemeral, multi-node or stateless verifiers MUST inject a shared `INonceStore` (a cross-node replay still passes a _different_ node, and a process restart clears the seen set). To restore the old behaviour, pass `NullNonceStore.Instance` explicitly to the `INonceStore` constructor overload.
- **API — `Capability.Proof`** changes type from `Proof?` to `ProofSet?`. Reads that treated it as a single proof need `.Primary` (or `.FirstDelegationProof()`); assigning a single `Proof` continues to compile via implicit conversion. The signing APIs still produce a single proof by default, so single-proof capabilities are unchanged on the wire (`proof` stays a bare object — no one-element-array wrap).
- **API — `Capability.Controller`** changes type from `string` to `ControllerSet`. Reads that previously treated it as a string need `.Primary` (the single/first controller) or `.Values`; assignments from a `string` or `string[]` continue to compile via implicit conversion. `ICapabilityService.CreateRootCapabilityAsync` / `DelegateCapabilityAsync` now take `ControllerSet` (string callers unaffected).
- **API + wire — revocation requires proof-of-possession** and has no unauthenticated path (Issue #60 + revocation hardening; detailed under **Fixed**). On `IVerificationService`, **both** string-keyed overloads — the original `RevokeCapabilityAsync(string, string)` and the interim authorizing `RevokeCapabilityAsync(Capability, string)` — are **removed** in favour of `RevokeCapabilityAsync(Capability, Invocation)`; `ISigningService` gains `SignRevocationAsync(...)`. The `ZcapLd.AspNetCore` POST `/zcaps/revocations/{id}` body changes from `{ revokerDid, … }` to `{ capability, signedRevocation }`; the endpoint now resolves `IVerificationService` (so the host must call `AddZcapServices()`, not `AddZcapRevocationSupport()` alone) and returns **403** for an unauthenticated/unauthorized request. The `RevokeCapabilityHttpRequest` contract is replaced by `SignedRevocationHttpRequest`. External `IVerificationService` implementors must update. In-policy under SemVer (already a major 3.0.0 bump).
- **API + wire — delegated DI invocation carries the full delegated zcap (Issue #51).** `Invocation.Capability` changes type from `string` to `InvocationCapability`, and `Proof.Capability` from `object?` to `InvocationCapability?`. Per W3C ZCAP-LD v0.3 (_Invoking a Delegated ZCAP_), a delegated capability-invocation DI proof MUST express the **full delegated zcap object** in `capability`, not just its id; a **root** invocation still references the root by id string. Verification is now **strict**: a delegated invocation that supplies only the delegated zcap id is rejected. Construct delegated invocations with `InvocationCapability.FromCapability(delegated)`; root invocations and revocation requests keep the id string (`Capability = root.Id` still compiles via the implicit `string` conversion). Reads of `invocation.Capability` / `proof.Capability` as a `string` need `.CapabilityId`. In-policy under SemVer (already a major 3.0.0 bump).

### Added

- `controller` may now be a single URI string **or** an array of URI strings on both root and delegated zcaps, per W3C ZCAP-LD v0.3 (Issue #47). Authorization succeeds when a proof's verification method matches **any** controller in the set.
- `ControllerSet` (in `ZcapLd.Core.Models`) — immutable value type modeling one or many controllers. Exposes `Values`, `Count`, `IsEmpty`, `IsArrayForm`, `Primary`, `Contains`, and `ContainsVerificationMethod`. Implicit conversions from `string` and `string[]` keep single-controller call sites ergonomic (`Controller = "did:..."` still compiles). Carries a `[JsonConverter]` that **preserves the on-wire shape** (a single controller stays a bare string; an array stays an array, even a single-element one) so JCS canonical bytes round-trip byte-stably for cross-language verifiers.
- `ControllerSetJsonConverter` (internal) — reads/writes both wire shapes and rejects malformed controller values (empty array, non-string entry, empty/whitespace string) with `JsonException`.
- `CapabilityService.DelegateCapabilityAsync` gains an optional `signerDid` parameter so any one of a multi-controller parent's controllers can sign the delegation (defaults to the parent's first controller; validated against the parent's controller set).
- `VerificationService` accepts an optional `IVerificationRelationshipResolver` (NetDid.Core 1.3.1) on its full constructor for document-based controller authorization (Issue #65). When omitted, it uses the supplied `IDidResolver` if that resolver also implements `IVerificationRelationshipResolver`, else a `did:key`-backed default. `ZcapLd.AspNetCore.AddZcapServices` picks up any registered `IVerificationRelationshipResolver` (e.g. a multi-method one wired by NetDid's `AddNetDid`).
- `DidKeyResolver` now also implements `IVerificationRelationshipResolver`, resolving a `did:key` controller's document and checking `capabilityInvocation` / `capabilityDelegation` — so the default verifier wiring is relationship-correct for `did:key` with no extra configuration. A custom `IDidResolver` can do the same to authorize its own DID method.
- A delegated zcap's `proof` may now be a single DI proof object **or** an array of proof objects, per W3C ZCAP-LD v0.3 (Issue #48). Verification succeeds when **at least one** proof is a valid, parent-authorized `capabilityDelegation` proof; non-delegation proofs are ignored and a delegation proof that fails to verify does not abort evaluation of the others.
- `ProofSet` (in `ZcapLd.Core.Models`) — immutable value type modeling one or many proofs. Exposes `Values`, `Count`, `IsArrayForm`, `Primary`, `DelegationProofs()`, `FirstDelegationProof()`, and `FirstDelegationProofWithChain()`. Implicit conversions from a single `Proof` or a `Proof[]` keep call sites ergonomic (`capability.Proof = signedProof;` and `capability.Proof = new[] { a, b };` both compile). Carries a `[JsonConverter]` that **preserves the on-wire shape** (a single proof stays a bare object; an array stays an array).
- `ProofSetJsonConverter` (internal) — reads/writes both wire shapes and rejects an empty proof array / non-object entry with `JsonException`. Each `Proof` round-trips through normal STJ, so `[JsonExtensionData]` (e.g. `domain`, `nonce`) is preserved.
- **Signed (proof-of-possession) revocation** — `IVerificationService.RevokeCapabilityAsync(Capability, Invocation)` and `ISigningService.SignRevocationAsync(capabilityId, signerDid, invocationTarget, reason?, metadata?)` (Issue #60 + revocation hardening). The revoker proves control by signing a `capabilityRevocation`-purpose request (`capabilityAction = "revoke"`) bound to the capability id; the verifier **authenticates** the signature against the key resolved from `proof.verificationMethod`, then **authorizes** that method against the capability's cryptographically verified delegation chain (the capability's own controller or any up-chain delegator). A signed `reason`/`metadata` rides in the proof's extension data and is recorded on the revocation. This is the **only** revocation entrypoint — see the removal note under **Breaking Changes**.
- `InvocationCapability` (in `ZcapLd.Core.Models`) — immutable union of the two spec-defined `capability` wire shapes: a root zcap **id string** or the **full embedded delegated zcap object** (Issue #51). Exposes `Id`, `EmbeddedCapability`, `IsRootReference`, `CapabilityId`, and `FromId` / `FromCapability`; an implicit conversion from `string` keeps root invocation / revocation call sites ergonomic. Carries a `[JsonConverter]` that **preserves the on-wire shape** (root → bare string, delegated → embedded object) so the embedded delegated zcap participates in the signed JCS payload and round-trips byte-stably for cross-language verifiers.
- `InvocationCapabilityJsonConverter` (internal) — reads/writes both wire shapes through the shared `ZcapJsonOptions.Default` (so the embedded zcap's caveats / proof / `capabilityChain` round-trip) and rejects malformed `capability` values (a non-string/object token, or an embedded object without an `id`) with `JsonException`.
- `VerificationOutcome.StaleProof` — the detailed verification reason for an invocation/revocation proof whose `created` timestamp failed freshness (missing, future-beyond-skew, or older than the replay window) (Issue #71).
- `VerificationService.DefaultFreshnessClockSkew` (`TimeSpan`, 1 minute) and an optional `freshnessClockSkew` parameter on the `INonceStore`-bearing constructors — tune the future-dated clock-skew tolerance for `proof.created` freshness per instance (Issue #71), mirroring the existing `nonceWindow` parameter.
- Determinism overloads `SignInvocationAsync(invocation, signerDid, DateTime? createdOverride)` and `SignRevocationAsync(capabilityId, signerDid, invocationTarget, reason, metadata, DateTime? createdOverride)` on the concrete `SigningService` — stamp an explicit proof `created` instead of `DateTime.UtcNow` for deterministic signing (test vectors, freshness tests). Not on `ISigningService`; production callers use the existing overloads.
- `ICapabilityService.CreateInvocation(capability, capabilityAction, invocationTarget?)` and `CreateRootInvocation(rootCapabilityId, capabilityAction, invocationTarget)` — ergonomic factories that build an **unsigned** `Invocation` with the spec-correct `capability` shape so callers don't choose between `InvocationCapability.FromId(...)` and `FromCapability(...)` themselves (Issue #51): `CreateInvocation` references a **root** capability by id and embeds a **delegated** capability's full zcap (auto-detected via `parentCapability`), defaulting the target to the capability's own `invocationTarget`; `CreateRootInvocation` references a root by id string when only the id is known. Sign the result with `ISigningService.SignInvocationAsync`. (Adds two members to the `ICapabilityService` interface — external implementors must add them; in-policy under the existing 3.0.0 major bump.)
- `VerificationPolicy` (in `ZcapLd.Core.Services`) — opt-in verifier policy for W3C ZCAP-LD SHOULD-level checks that are not enforced by default (Issue #73). `EnforceMaxDelegationExpiration` (default `false`) / `MaxDelegationExpirationMonths` (default `3`, validated `≥ 1` — a non-positive value is rejected at construction with `ArgumentOutOfRangeException` rather than silently rejecting every delegation) implement the verifier-side SHOULD that an _invoked_ delegated zcap's expiration is not more than three months in the future, measured at verification time. Supplied via the full `VerificationService` constructor (`policy:` parameter), or registered in DI (`services.AddSingleton(new VerificationPolicy { EnforceMaxDelegationExpiration = true })` before `AddZcapServices`). This is the correct home for the 3-month ceiling whose create-time hard throw was removed in #61. `VerificationOutcome.ExpirationTooFarInFuture` is the detailed reason returned by the `...DetailedAsync` methods when the ceiling is exceeded (distinct from `Expired`, the past-expiry MUST).

### Changed

- See **Breaking Changes** above for the API/behaviour/wire breaks in this release (`Capability.Proof` → `ProofSet?`, `Capability.Controller` → `ControllerSet`, replay protection on by default, proof-of-possession revocation).
- Single-controller capabilities are unchanged on the wire — `controller` still serializes as a bare string, so existing signatures and pinned JCS bytes are preserved.
- New `CrossLanguageJcsInteropTests` pins lock the multi-controller shape: an array-form `controller` produces sign-time bytes byte-equal to what a peer verifier JCS-canonicalizes over the array-shaped wire body, and a single controller still emits a bare string (no one-element-array collapse).
- Dependency updates: `NetDid.Core` / `NetDid.Method.Key` 1.1.2 → **1.3.1** (1.3.1 adds the `IVerificationRelationshipResolver` primitive consumed for Issue #65), `Microsoft.SourceLink.GitHub` 10.0.201 → 10.0.300. Test/example tooling: `Microsoft.NET.Test.Sdk` 18.4.0 → 18.6.0, `FluentAssertions` 8.9.0 → 8.10.0, `coverlet.collector` 6.0.0 → 10.0.1, `Microsoft.Data.Sqlite` 10.0.6 → 10.0.8, `Microsoft.AspNetCore.Mvc.Testing` 10.0.0 → 10.0.8. All other packages were already on the latest stable.
- P-256 signing/verification now explicitly requests IEEE P1363 from NetDid's format-aware overloads (`EcdsaSignatureFormat.IeeeP1363`). NetDid 1.3.0 changed the _default_ of its legacy ECDSA `Sign`/`Verify` overloads from P1363 to ASN.1 DER; the W3C `ecdsa-2019` / `EcdsaSecp256r1Signature2019` wire format requires P1363 (fixed-width `r‖s`, 64 bytes for P-256), so `CryptoSuite` pins the format to keep `proofValue` interoperable with peer Data Integrity stacks. Ed25519 (the default suite) is unaffected. Regression-guarded by `CryptoSuiteTests.P256_Sign_ProducesIeeeP1363WireFormat_NotDer`.

### Fixed

- The W3C ZCAP-LD verifier-side **3-month expiration ceiling SHOULD** is now implemented on the verify path (Issue #73). The spec says "a verifier SHOULD ensure that an invoked delegated zcap does not have an expiration date-time that is more than three months in the future" — a SHOULD, on the **verifier**, at **verification** time, bounding the verifier's revoked-zcap storage burden. It previously lived (wrongly) as a create-time hard `throw` in `DelegateCapabilityAsync`, removed in #61; this adds it where the spec places it — measured at verification time, per delegated chain link, behind the opt-in `VerificationPolicy.EnforceMaxDelegationExpiration` flag (off by default, since it is a SHOULD and can reject legitimately long-lived delegations a parent permitted). It is enforced on the **invocation** and **chain-verification** paths but deliberately **not** on the **revocation-authorization** path (`IsRevokerAuthorizedAsync` passes `applyExpirationCeiling: false`), so a long-lived delegation always stays revocable — refusing to authorize its removal would be exactly backwards. The bound applies to **every** delegated link in the chain (not just the invoked leaf — the verifier retains each link's revocation until it expires, and under attenuation the ancestors are the longest-lived), and a delegated link with **no `expires`** is likewise rejected under the policy (an unbounded lifetime is strictly worse for the storage burden the ceiling caps — closing the omit-`expires` bypass). `MaxDelegationExpirationMonths` is configurable. The misnamed SHOULD-04 compliance test now genuinely exercises the verifier (the same long-lived delegation verifies with the policy off and is rejected with `VerificationOutcome.ExpirationTooFarInFuture` on), alongside the create-time no-throw test from #61; path and revocation-bypass behaviour are regression-guarded by the new `VerificationServicePolicyTests`.
- Documented that `CreateRootCapabilityAsync` ignores `expires`/`allowedActions`/`caveats` for root capabilities (Issue #72). A root carries none of these per W3C ZCAP-LD (a root with `expires` is actively rejected by `ValidateCapabilityAsync`), so the implementation accepts but silently drops them. The misleading interface parameter docs now state they are ignored and not honored (companion to #66, which aligned the `allowedActions` signature). Behavior is unchanged — and deliberately so: a regression test (`CapabilityServiceTests.CreateRootCapability_DropsExpiresAllowedActionsAndCaveats`) locks the drop so a future change does not start honoring these on roots.
- Invocation and signed-revocation verification now enforce **`proof.created` freshness** (Issue #71). `VerifyInvocationAsync` / `RevokeCapabilityAsync` verified the signature and tracked the request id in the nonce store but never inspected the signed `created` timestamp, so replay was bounded only by the nonce store's eviction TTL (`_nonceWindow`, default 5 min) — once the entry evicted, an identical captured invocation re-verified, and with the opt-out `NullNonceStore` replay was unbounded. The verifier now rejects a proof whose `created` is missing/unparseable, future-dated beyond a configurable clock-skew tolerance (default 1 minute, via the `freshnessClockSkew` constructor parameter), or older than `_nonceWindow` (the staleness bound reuses the nonce window, so anything still evictable from the store is already too stale to pass). The invocation path additionally feeds the validated signed `created` into `InvocationContext.InvocationTime`, so time-based caveats evaluate against the invoker's signed time rather than the verifier's wall clock. The detailed API surfaces the new `VerificationOutcome.StaleProof` reason. Delegation-proof `created` freshness has distinct semantics (no staleness lower-bound — delegations are durable) and is tracked separately in Issue #99. Regression-guarded by the new `VerificationServiceFreshnessTests` (fresh / stale / future-beyond-skew / future-within-skew / null-created / stale-under-`NullNonceStore` for invocations; fresh + stale for revocations).
- Delegated capability-invocation DI proofs now carry the **full delegated zcap object** in `capability`, per W3C CCG ZCAP-LD v0.3 — _Invoking a Delegated ZCAP_: "When invoking using a DI proof, the `capability` property must express the full delegated zcap" (Issue #51). The invocation `capability` was modeled as a plain id `string` and verified by string-equality against the capability id, which supported only the root-style id reference and could not express the delegated DI shape the draft requires — so the verifier could not receive the delegated authority inline, and a strict peer implementation's delegated invocation could not be represented. `Invocation.Capability` / `Proof.Capability` now use `InvocationCapability` (see **Added**); the embedded delegated zcap participates in the signed canonical payload, and `VerifyInvocationAsync` strictly distinguishes the two shapes — a **root** invocation must reference the root by id, a **delegated** invocation must embed the full zcap whose id matches the verified capability (a bare-id delegated invocation is rejected). Signed revocation requests are unaffected (`capabilityRevocation` references the capability by id). Regression-guarded by the new `DelegatedInvocationComplianceTests` (model round-trips for both shapes + malformed rejection; signing puts the correct shape in `proof.capability`; verification accepts root-by-id and delegated-embedded, rejects delegated-by-id-only / embedded-id mismatch / an embedded zcap with an invalid delegation proof; pinned JCS canonical bytes for the embedded shape; sign-time bytes equal wire-time bytes).
- `VerificationService.VerifyCapabilityProofAsync` now enforces attenuation and child expiry against the embedded parent, and its contract is documented as a single-link soundness check rather than a full authorization gate (Issue #69). It verified the delegation signature and parent-controller authorization but did not check that the child stays within the parent (attenuation) or that the child has not expired, so a re-signed child that **expands** authority beyond its parent was accepted by the single-proof method while `VerifyCapabilityChainAsync` correctly rejected it. The shared single-delegation-proof verifier now rejects an over-broad or expired child after the proof signature verifies and before accepting the link. Regression-guarded by `VerificationServiceTests.VerifyCapabilityProof_OverbroadChild_ShouldReturnFalse`.
- Verification now binds the resolved key's type to the proof-selected crypto suite (Issue #68). The suite is chosen from the (attacker-controlled) `proof.Type`, but `resolvedKey.KeyType` was never compared against `suite.KeyType`. No forgery was enabled today (the proof type is part of the signed payload, and key importers reject cross-curve bytes), but the missing check was a defense-in-depth gap relying on downstream invariants. Both verify paths now reject early when `suite.KeyType != resolvedKey.KeyType` (via a shared `KeyTypeMatches` helper — one source of truth so the two paths can't drift), self-documenting the invariant and future-proofing against custom resolvers/suites; the resolver↔suite vocabulary contract this introduces is documented on `ICryptoSuite.KeyType` and `ResolvedKey.KeyType`. Regression-guarded by `VerificationServiceTests.VerifyInvocation_WhenResolvedKeyTypeMismatchesSuite_ReturnsFalse` (invocation path) and `…VerifyCapabilityProof_WhenResolvedKeyTypeMismatchesSuite_ReturnsFalse` (delegation path). Each test isolates the guard: its resolver returns the correct key bytes but a mismatched key type and forwards controller authorization to the honest resolver, so the binding is the only differing factor — verified failing when the guard is removed (the prior single test passed regardless, because its resolver did not forward authorization and the verifier failed on an unrelated gate).
- `DidKeyResolver.ResolvePublicKeyAsync` now honours the verification-method `#fragment` instead of always returning the first method (Issue #67). It stripped the fragment and returned `VerificationMethod.FirstOrDefault()`, so for an Ed25519 `did:key` — which resolves to **two** methods (the Ed25519 signing key at index 0 and a derived X25519 key-agreement key at index 1) — resolving the X25519 fragment returned the Ed25519 key, a latent contract violation that worked only by ordering coincidence. When the input carries a `#fragment`, the resolver now selects the method whose `Id` equals the full URI and throws `CapabilityValidationException` if none matches, rather than substituting the first; a bare DID still resolves to the primary method. An empty (trailing-`#`) or malformed multi-`#` fragment likewise fails closed. Regression-guarded by `NetDidIntegrationTests.ResolvePublicKeyAsync_X25519KeyAgreementFragment_ReturnsX25519KeyNotEd25519`, `…_UnknownFragment_Throws`, `…_EmptyFragment_Throws`, and `…_MultipleHashFragment_Throws`.
- `ICapabilityService.CreateRootCapabilityAsync` no longer forces callers to pass an `allowedActions` array the implementation discards (Issue #66). The interface declared `string[] allowedActions` (required) while the implementation declared `string[]? allowedActions = null` and never reads it for roots (roots carry no `allowedAction` per spec), so a consumer bound to the interface had to pass a throwaway value to express "no enumerated actions". The interface signature now matches the implementation (`string[]? allowedActions = null`) and documents that the parameter is ignored for roots. Non-breaking: callers passing an array still compile. (Companion `expires`/`caveats` documentation is Issue #72.)
- **Controller authorization now resolves the controller's DID document (Issue #65, M8) — both halves closed.** The array-`controller` half (a spec-permitted array threw `JsonException` on deserialize; authorization was string-equality only) was resolved by the `ControllerSet` work (Issue #47). This release closes the remaining, architectural half: `VerificationService` no longer authorizes a proof's verification method by DID-string match. It now delegates to an `IVerificationRelationshipResolver` (shipped upstream in **NetDid.Core 1.3.1**, net-did#71) that resolves the **controller's** DID document and confirms the verification method appears in the correct verification relationship — `capabilityInvocation` for invocations, `capabilityDelegation` for delegations. **All three control-authorization surfaces** are migrated: invocation, delegation, **and revocation** (`IsRevokerAuthorizedAsync` walks the cryptographically verified chain checking each link's `capabilityDelegation` relationship — the authority to delegate is the authority to revoke — replacing the prior string match and its `TODO`). This honors controllers whose authorized key lives under a **different** DID (cross-DID references) and the **per-purpose key separation** DID Core defines (a key authorized only for `capabilityInvocation` can no longer mint delegations, nor revoke) — neither of which the prior string match could express. The resolver is selected in order: an explicitly supplied one, else the configured `IDidResolver` when it also implements `IVerificationRelationshipResolver` (so `DidKeyResolver` self-provides for `did:key`), else a `did:key`-backed default. Decisions are fail-closed and severity-aware (Issue #64): an expected denial logs at Debug, and a controller that cannot be resolved (`AuthorizationDecision.ControllerNotResolvable`) is itself severity-classified — a malformed/unknown/unsupported controller DID is **attacker-drivable** (the controller comes from the presented capability) so it logs at **Debug** to avoid Warning-channel flooding, while an unexpected/transient resolution error logs at **Warning**; either way it is treated as not authorized. `did:key` is unchanged in practice (the key is the DID and is listed under every relationship). No forgery is enabled — the signature is always verified independently (and on the delegation-link path the signature is now checked _before_ any authorization resolver I/O). Guarded by `ControllerDocumentAuthorizationTests` (policy mapping/OR-semantics/fail-closed via a recording resolver; the built-in `did:key` default resolver exercised end-to-end; attacker-drivable→Debug and transient→Warning logging; plus end-to-end Break A — controller DID ≠ VM DID — and Break B — relationship discrimination — over the real `DefaultVerificationRelationshipResolver`) and the unchanged `SignedRevoke_*` revocation tests.
- `VerificationService` no longer silently discards the cause when it fails closed (Issue #64). All three public verify methods wrapped their body in a bare `catch { return false; }`, so a transient or configuration fault (a missing canonicalizer registration, an unsupported proof type, a DID-resolution network error) was reported identically to a tampered capability, with no logging anywhere in `ZcapLd.Core` — a misconfiguration silently denied **all** valid capabilities. The verifier now accepts an optional `ILogger<VerificationService>` (defaults to `NullLogger`) and every fail-closed `catch` now `catch (Exception ex)` and logs the cause before returning false (fail-closed is preserved). Logging is **severity-aware** (PR #84 review): expected, attacker-drivable validation/parse failures — a malformed or unbuildable capability, an unsupported proof type, an unresolvable/malformed `verificationMethod`, a malformed `proofValue` — log at **Debug**, so a hostile client posting bad wire data cannot flood the operator's Warning channel and mask a real misconfiguration; **Warning** is reserved for genuinely unexpected faults an operator must act on (a missing canonicalizer/crypto-suite registration, a transient DID-resolution/infrastructure error, or any non-library exception). This covers the three public verify methods **and** the revocation path: `IsRevokerAuthorizedAsync` now catches **every** fault from the chain walk (not just `CapabilityValidationException`), keeping the authorization decision local and failing closed as "not authorized" on any transient build/DID-resolution error (PR #84 review). `ZcapLd.AspNetCore`'s `AddZcapServices` wires the container's logger. Adds a lightweight `Microsoft.Extensions.Logging.Abstractions` dependency to `ZcapLd.Core`. (A structured result/typed-exception channel — distinguishing "invalid" from "couldn't check" — remains tracked as #70.)
- `VerificationService.VerifyCapabilityProofAsync` now honours **ancestor** revocation at **every depth**, not just the leaf and its immediate parent (Issue #63). The original fix checked the leaf (`capability.Id`) plus the immediate parent embedded in `proof.capabilityChain[^1]`, but stopped there — so a capability whose **root or an intermediate** ancestor had been revoked still passed the single-proof check while `VerifyCapabilityChainAsync` (which checks revocation for every link) correctly rejected it. A consumer treating the single-proof method as "is this still valid?" could therefore accept a capability with a revoked ancestor. Revocation is now centralized at the two entry points: the standalone path sweeps **every** ancestor id carried as an id string in the delegation proof's `capabilityChain` (root + all intermediates + immediate parent, de-duplicated), and the chain walk continues to revocation-check every resolved link — so both paths reject a revoked ancestor at any depth. The now-redundant per-proof depth-1 check was removed from the shared single-delegation-proof verifier, which is now purely signature + parent authorization. Regression-guarded by `VerificationServiceTests.VerifyCapabilityProof_WithRevokedImmediateParent_/WithRevokedRootAncestor_/WithRevokedIntermediateAncestor_ShouldReturnFalse`.
- Hardening shipped with the Issue #63 follow-up: (a) `RevokeCapabilityAsync` consumes the replay nonce **only after** the durable revocation write succeeds — a throwing/failed store write no longer burns the request id, so a legitimate retry with the same signed request is not mistaken for a replay (revocation is idempotent, so a replayed-after-eviction request harmlessly re-applies before the nonce check rejects it); (b) `CapabilityService.BuildCapabilityChain` de-duplicates ancestor ids so a directly-root-delegated parent no longer emits a repeated id (e.g. `[rootId, rootId, …]`); (c) `VerifyInvocationAsync` and the revocation authorization path build the delegation chain once and reuse it (a new internal `VerifyBuiltChainAsync`) instead of rebuilding it; (d) the `RevokeCapabilityAsync` XML doc now states that authorization requires a fully valid chain, so an expired capability or one with a revoked ancestor — already inert — cannot be explicitly re-revoked.
- Replay protection is now ON by default in the convenience `VerificationService` constructors (Issue #62). The 2-, 3-, and 4-argument constructors previously funnelled to `NullNonceStore.Instance`, whose `TryMarkAsUsedAsync` always reports "not seen", so the documented `new VerificationService(resolver, caveatProcessor)` path (the README Quick Start) gave **zero** replay protection — a captured valid invocation could be replayed indefinitely. The convenience constructors now default to `new InMemoryNonceStore()`; `NullNonceStore` is reachable only by deliberately passing it to the explicit `INonceStore` constructor. `InMemoryNonceStore` is process-local — supply a shared store for multi-node verifiers (documented on the constructor and in the README). Regression-guarded by `VerificationServiceReplayTests.VerifyInvocation_TwoArgConstructor_RejectsReplayByDefault`.
- Delegating a capability with an expiration more than three months out no longer throws at create time (Issue #61). The W3C ZCAP-LD 3-month expiration ceiling is a **verifier-side SHOULD measured at invocation time**, not a create-time MUST — but `CapabilityService.DelegateCapabilityAsync` enforced it as an unconditional hard `throw` inside `ValidateAttenuation`, blocking even the construction of a legitimately long-lived delegation the parent permits, with no opt-out (the limit was a non-configurable `const`). The create-time throw (and the now-unused `MaxExpirationMonths` const) are removed; attenuation (child ≤ parent expiry) is still enforced. The ceiling moves to the verify path behind a policy flag (Issue #73). The misnamed `SHOULD-04` compliance test (named a _verifier_ test but driving `DelegateCapabilityAsync`) now asserts that long-lived delegation succeeds at create time.
- Closed the **unauthenticated revocation hole** — revocation now requires proof-of-possession (Issue #60 + revocation hardening). A bare `revokerDid` **string** was previously accepted as both attribution _and_ authority: the original `RevokeCapabilityAsync(string, string)` stored a revocation with no checks at all, and even the interim authorizing `RevokeCapabilityAsync(Capability, string)` only string-matched the asserted DID against the chain's controllers — but controller DIDs are **public** (embedded in the chain), so anyone who could read a capability could revoke it by asserting a controller's DID. Worse, the `ZcapLd.AspNetCore` POST endpoint called `IRevocationService.RevokeAsync` **directly** from the request body, so any caller could revoke anything (denial-of-capability). Revocation is now a **cryptographically signed** request: `SignRevocationAsync` mints a `capabilityRevocation`-purpose, `revoke`-action invocation bound to the capability, and `RevokeCapabilityAsync(Capability, Invocation)` verifies the signature (**authentication** — possession of the key) before **authorizing** the verified verification method against the cryptographically verified delegation chain. It is fail-closed, records the authenticated revoker plus any signed `reason`/`metadata`, and deliberately does **not** evaluate caveats (revocation is a control-plane authority action). The HTTP endpoint requires the signed request and returns 403 otherwise. The distinct `capabilityRevocation` proof purpose makes a revocation's signed bytes disjoint from any normal invocation (no confused-deputy). Regression-guarded by the `SignedRevoke_*` unit tests and the new `ZcapLd.AspNetCore.Tests` HTTP integration tests (impersonation → 403, unauthorized-but-validly-signed → false, tampered signed-reason → false, typed-caveat round-trip → 200).
- `CapabilityService.ValidateCapabilityAsync` no longer rejects capabilities whose `allowedAction` contains values other than `read`/`write` (Issue #59). ZCAP-LD treats actions as an application-defined vocabulary — `read`/`write` are illustrative examples, not a closed allow-list — so the previous hard-coded check declared spec-conformant capabilities invalid, including ones this library mints (e.g. `delete`, `admin`, `share`) and cryptographically verifies via `VerifyCapabilityChainAsync`. The closed allow-list block is removed; the real constraints remain enforced elsewhere (attenuation child ⊆ parent at delegation/chain verification, and membership in `allowedAction` at invocation time). A deployment that genuinely wants vocabulary restriction should layer it as an injected policy. The `SHOULD-05` compliance test now asserts a custom action validates.
- `VerificationService.VerifyInvocationAsync` no longer rejects every invocation received as JSON (Issue #58). `Proof.Capability` is typed `object?`; after `System.Text.Json` deserialization it is a `JsonElement` (not a CLR `string`), so the proof/invocation consistency check read it with an `as string` cast that always yielded `null`, failing the check and rejecting all wire invocations — the canonical resource-server flow (receive JSON → deserialize → verify). It only ever passed in-process, where `SigningService` assigns a CLR `string`. The check now normalizes `Proof.Capability` via the existing `TryExtractStringValue` helper (handles both boxed `string` and `JsonElement` of kind `String`). Regression-guarded by `VerificationServiceTests.VerifyInvocation_AfterJsonRoundTrip_ShouldReturnTrue`.
- `CapabilityService.ValidateCapabilityAsync` now rejects root zcaps that carry any field outside the permitted set (Issue #49). Per W3C CCG ZCAP-LD v0.3, a root zcap contains exactly `@context`, `id`, `controller`, and `invocationTarget`, and "MUST NOT have any other fields." Root validation previously rejected only `proof`, `expires`, and `parentCapability`, so an externally-supplied root carrying `allowedAction`, `caveat`, or unknown extension fields (captured in `AdditionalProperties` via `[JsonExtensionData]`) passed validation. The root branch now also rejects non-null `AllowedAction`/`Caveat` and a non-empty `AdditionalProperties`; these must be absent (not empty), matching the strict shape `CreateRootCapabilityAsync` already emits. Delegated zcaps, which legitimately carry these fields, are unaffected.
- Concrete `Caveat` subclasses no longer emit duplicate `"Type"` / `"type"` keys on the wire (Issue #45). STJ on .NET 10 doesn't auto-inherit `[JsonPropertyName("type")]` from the abstract base override declaration; without an explicit attribute on the override, the runtime catalogues the override as a separate `JsonPropertyInfo` and emits the CLR name `"Type"` alongside the inherited `"type"`. Both keys landed on the wire, JCS preserved them both, and signature verification failed against any other Data Integrity implementation. Fix: re-apply `[JsonPropertyName("type")]` on `ExpirationCaveat`, `UsageCountCaveat`, and `ValidWhileTrueCaveat` overrides. Fourth and final layer of the cross-stack canonicalization contract from #34 / #36 / #37 / #39.

## [2.1.0] - Released

### Fixed

- Root capabilities and invocation proofs no longer emit empty/null optional fields on the wire (Issue #37). `allowedAction`, `caveat`, `parentCapability`, `expires`, `proof` (on root capabilities) and `capabilityChain` (on invocation proofs) are omitted when unset. Strict cross-language parsers (`zcap-py` and others) reject `"allowedAction": []` / `"capabilityChain": []` / `null` on optional fields when present, so emit-as-empty broke cross-stack interop. Companion to PR #34's flat-shape fix.
- `Caveat[]` polymorphic serialization preserves derived-class fields across the signing boundary (Issue #39). Previously, STJ used the static array element type for `Capability.Caveat`, silently dropping derived fields like `Expires`, `Uri`, or third-party budget counters at sign time. Sign-time JCS now produces byte-identical bytes to whatever a cross-language verifier (`zcap-py` and friends) computes over the wire body re-emitted via the runtime concrete type.

### Added

- `CaveatTypeRegistry` (in `ZcapLd.Core.Models`) with a `Default` singleton pre-populated with the in-library caveat types. Third-party caveat libraries register their derived types via `CaveatTypeRegistry.Default.Register<T>(discriminator)` so the polymorphic JSON converter can dispatch deserialization across packages.
- `ZcapJsonOptions.Default` (in `ZcapLd.Core.Cryptography`) — single source of truth for the `JsonSerializerOptions` shared by sign-time canonicalization and verifier-time chain deserialization (RFC 8785-compatible escaping, `WhenWritingNull`, the caveat converter).
- `AddZcapCaveatType<TCaveat>(string discriminator)` ASP.NET DI extension on `IServiceCollection`, mirroring the `AddZcapCryptoSuite<T>()` shape.
- `CaveatJsonConverter` — internal `JsonConverter<Caveat>` wired into `ZcapJsonOptions.Default`. `Write` dispatches to the runtime concrete type so derived fields are emitted; `Read` resolves the `type` discriminator against `CaveatTypeRegistry.Default` and deserializes via reflection, throwing `JsonException` with a registry-friendly hint when the discriminator is unknown.

### Changed

- **BREAKING (wire format)**: `Capability.AllowedAction` and `Capability.Caveat` are now nullable (`string[]?` / `Caveat[]?`). Previously defaulted to `Array.Empty<>()`, producing `[]` on the wire. JCS canonical bytes change for any root capability, so signatures over the old shape no longer verify.
- **BREAKING (wire format)**: `Proof.CapabilityChain` is now nullable (`object[]?`) and omitted on invocation proofs, which spec-correctly carry no chain.
- **BREAKING (wire format)**: capabilities with non-empty caveats now sign over the full caveat shape (including derived-class fields), not the discriminator-only stub. Signatures over the old shape no longer verify.
- **BREAKING (semantics)**: `UsageCountCaveat.CurrentUses` is now `[JsonIgnore]`. It's runtime state, not the signed policy — including it in the canonical bytes would invalidate the signature on every increment. Only `MaxUses` (the policy) is part of the wire body now.
- All five optional `Capability` fields (`AllowedAction`, `Expires`, `ParentCapability`, `Caveat`, `Proof`), `Invocation.Proof`, and `Proof.CapabilityChain` carry `[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]`.
- `CapabilityService.CreateRootCapabilityAsync` no longer assigns `Array.Empty<>()` / `null` to optional fields — they stay unset.
- `CapabilityService.InheritCaveats` returns `Caveat[]?` and yields `null` when neither parent nor child supplies caveats, so delegations with no caveats also stay clean on the wire.
- `SigningService.SignInvocationAsync` no longer sets `CapabilityChain = Array.Empty<object>()` on invocation proofs.
- `ProofSigningPayloadBuilder.ModelSerializerOptions` now resolves to `ZcapJsonOptions.Default`; `VerificationService` chain deserialization uses the same options. Sign-time and verifier-time JSON paths share one configuration.
- New `CrossLanguageJcsInteropTests` fixtures pin the new wire shape: root capability emits only `{@context, controller, id, invocationTarget}`; invocation proofs no longer contain `"capabilityChain"`; capabilities with `ExpirationCaveat` / `ValidWhileTrueCaveat` produce sign-time bytes byte-equal to whatever a cross-language verifier JCS-canonicalizes over the wire body.

## [1.2.0] - Released

### Added

- RDFC-1.0 (W3C RDF Dataset Canonicalization) support via dotNetRdf.Core v3.5.1 (Issue #29)
- `IDocumentCanonicalizer` interface for pluggable canonicalization methods
- `JcsDocumentCanonicalizer` (RFC 8785 JSON Canonicalization Scheme)
- `RdfcDocumentCanonicalizer` (RDFC-1.0 via dotNetRdf: JSON-LD → N-Quads)
- `IDocumentCanonicalizerProvider` / `DocumentCanonicalizerProvider` registry
- `ICryptoSuite.CanonicalizationMethod` default interface method (returns `"JCS"` for backward compatibility)
- `AddZcapRdfcCanonicalization()` ASP.NET Core DI extension to enable RDFC-1.0
- 24 new tests for canonicalization abstractions and RDFC-1.0 integration

### Changed

- `ProofSigningPayloadBuilder` supports suite-specific canonicalization: JCS (combined object) or RDFC-1.0 (separate document + proof options, SHA-256 hash concatenation per W3C Data Integrity spec)
- `SigningService` and `VerificationService` accept `IDocumentCanonicalizerProvider` to resolve per-suite canonicalizer
- `SignatureVerifier` accepts optional `IDocumentCanonicalizer` parameter
- `MultibaseCodec.CanonicalizeDocument()` removed (replaced by `IDocumentCanonicalizer`)

## [1.1.0] - Released

### Changed

- Replaced `Ed25519CryptoSuite`, `P256CryptoSuite`, `Ed25519Signer`, and `EcPointCompression` with single parameterized `CryptoSuite` class delegating to NetDid's `DefaultCryptoProvider` (Issue #23)
- `CryptoSuite.Ed25519()` and `CryptoSuite.P256()` static factory methods replace individual suite classes

### Removed

- `Ed25519Signer` static class (replaced by `DefaultCryptoProvider`)
- `EcPointCompression` internal class (replaced by NetDid's `DecompressEcPoint`)
- `Ed25519CryptoSuite` class (replaced by `CryptoSuite.Ed25519()`)
- `P256CryptoSuite` class (replaced by `CryptoSuite.P256()`)
- Direct `NSec.Cryptography` dependency (now transitive via NetDid.Core)

## [1.0.0] - Released

### Added

- DID resolution via [NetDid](https://www.nuget.org/packages/NetDid.Core) packages (`NetDid.Core`, `NetDid.Method.Key`)
- `DidKeyResolver` as adapter over NetDid's `DidKeyMethod`
- `MultibaseCodec` delegates to `NetCid.Multibase` (replaces `SimpleBase`)
- 12 new NetDid integration tests

### Removed

- `SimpleBase` dependency (replaced by NetCid transitive from NetDid)
- `ICryptoSuite.MulticodecPrefix` property (multicodec handled by NetDid)
- `ICryptoSuite.PublicKeyLength` property (unused in production)
- `ICryptoSuiteProvider.GetByMulticodecPrefix()` method (multicodec handled by NetDid)

### Changed

- `DidKeyResolver` no longer takes `ICryptoSuiteProvider` constructor parameter (**breaking**)
- `CryptoSuiteProvider` simplified: replaced `List<ICryptoSuite>` + lock with `ConcurrentDictionary` for key type lookup

## [0.3.3] - 2026-03-03

### Changed

- `InvocationContext` property injection (Issue #15)
- Updated GitHub Actions checkout to v6

## [0.3.2] - 2026-02-28

### Fixed

- `Context` property JSON deserialization (`object` typed properties become `JsonElement` after ASP.NET round-trip)

## [0.3.1] - 2026-02-28

### Fixed

- `Proof.CapabilityChain` JSON deserialization causing signature verification failures over HTTP (null fields in `JsonElement` bypass `WhenWritingNull` serialization option)

## [0.3.0] - 2026-02-28

### Changed

- Enhanced revocation processing and validation

## [0.2.1] - 2026-02-26

### Fixed

- Patch fixes

## [0.2.0] - 2026-02-24

### Changed

- Version stabilization

## [0.1.1] - 2026-02-23

### Added

- Revocation framework: `IRevocationService`, `IRevocationStore`, `InMemoryRevocationStore`
- ASP.NET revocation endpoints (`AddZcapRevocationSupport()`, `MapZcapRevocationEndpoints()`)
- ValidWhileTrue caveat support with `IValidWhileTrueHandler` interface
- `HttpValidWhileTrueHandler` in `ZcapLd.AspNetCore`

## [0.1.0] - 2026-02-20

### Added

- Initial release
- Capability creation, delegation, and chain verification
- Invocation signing and verification
- Caveat processing (expiration, usage count)
- Ed25519 and P-256 crypto suites via `ICryptoSuite` / `ICryptoSuiteProvider`
- Replay protection via `INonceStore` (`InMemoryNonceStore`, `NullNonceStore`)
- DID resolution via `DidKeyResolver` with `did:key` support
- ASP.NET Core integration package (`ZcapLd.AspNetCore`)
- 245 tests, security compliance audit

# ZcapLd.Core

.NET 10 library for the supported ZCAP v0.4.0 profile: root and delegated
capabilities, Ed25519/P-256 proofs, controller authorization, replay protection,
and signed revocation. Proofs use RDFC-1.0 through DataProofs and NetCrypto.

Provide an `IDidSigner` and `IDidResolver`; no private-key store is installed by default.
`DidKeyResolver` handles `did:key`. For several DID methods, register one adapter per method
in a `CompositeDidResolver` (full prefixes such as `"did:web:"`): it routes key resolution
and controller authorization to the adapter for the controller's method, so each adapter should
also implement NetDid's `IVerificationRelationshipResolver`. Key-only adapters fail closed.
Throw `CapabilityValidationException`, without an inner exception, only when a key can never resolve;
let network and other failures propagate, so callers see `CouldNotVerify` and may retry.

```csharp
var signing = new SigningService(didSigner, didResolver);
var capabilities = new CapabilityService(signing);
var root = await capabilities.CreateRootCapabilityAsync(ownerDid, "https://example.com/reports");
var child = await capabilities.DelegateCapabilityAsync(root, agentDid, new[] { "read" },
    DateTime.UtcNow.AddDays(1));
var verifier = new VerificationService(didResolver);
var invocation = capabilities.CreateInvocation(child, "read");
invocation.Proof = await signing.SignInvocationAsync(invocation, agentDid);
bool authorized = await verifier.VerifyInvocationAsync(invocation, child, root);
```

Supply the root explicitly as above, or configure `IRootCapabilityResolver`.
For cross-stack invocation use `SignCapabilityInvocationAsync` and
`VerifyCapabilityInvocationAsync`; the relying party supplies its expected action
and target. An application document needs an `id` that nothing in it refers back to, at least one
property, and no second top-level node. The root is referenced by ID; a delegated invocation embeds the zcap.

Every delegated capability must expire. Pass `expires` when you delegate from a root, which has no date to
inherit; without one, a deeper delegation takes over its parent's. A delegated parent without a date cannot be
delegated from: reissue it with one.

Prefer `expires`, `allowedAction` and an optional delegation `invocationTarget`.
Without a `CaveatTypeRegistry`, incoming `caveat` fields are rejected even when null
or empty, and equivalent IRI/prefixed keys and nested restrictions are rejected
throughout capability/proof JSON. Contexts must be zcap/v1, a supported proof-suite
context or a registered caveat context; inline aliases and unrelated vocabularies are
unsupported.

Version 6 restores custom caveats as an opt-in extension profile (#157), which other
ZCAP stacks do not accept. Subclass `Caveat` and register the class with
`CaveatTypeRegistry`. Pass the registry to `SigningService`, `CapabilityService` and
`VerificationService`, and register an `ICaveatHandler` per type at the resource. Every
parameter is signed through a pinned per-type context. Children must restate and narrow
inherited caveats. Only invocation verification authorizes caveats; chain checks return
`CaveatEnforcementRequired`. See `docs/CAVEAT-PROFILE.md` in the repository.
`VerificationPolicy.AllowTargetAttenuation` defaults to false; explicitly enable
it for path/query narrowing. The target API must enforce parameter semantics.

Use `IRevocationStore` and signed revocation requests. `RevokeCapabilityAsync` returns `true`
only when chain and invocation verification refuse the presented capability from now on. `false` can follow a
partial revocation, for example when a co-signer's key could not be looked up; the same request
can then be retried. Replicated verifiers must share authoritative revocation state; there is no
automatic polling of a URI supplied by a capability holder. `INonceStore` must likewise be
shared when replay protection spans verifier instances. Keep each entry until the `expiresAt` that the
verifier passes.

A capability or document that needs too much canonicalization work is refused before any key is resolved. What
fits can still cost seconds of CPU time. Set a body limit and a rate limit in front of the verifier: see
[the limits](https://github.com/moisesja/zcap-dotnet/blob/main/README.md#limit-requests-before-they-reach-the-verifier).

Revocation records are keyed by the capability id and a `RevocationScope`: the delegator that
signed the capability (the DID of its delegation proof's verification method, as
`bedrock-zcap-storage` keys them), the root, or, for migrated 5.x and operator records only,
every chain. A forged copy of an id under another chain lands in the forger's scope, where no
genuine chain looks. Custom `IRevocationStore`s key rows by `RevocationRecord.Key`, never by the
id. Since 7.0.0 the library never deletes a record: one past its `ExpiresAt` is ignored and stays until the store
removes it, in one conditional statement and outside of verification. See [Revocation scope](https://github.com/moisesja/zcap-dotnet/blob/main/architecture.md#revocation-scope).

Native AOT, trimming and .NET 10 file-based apps (`dotnet run app.cs`) are supported since 6.0.1; the
package declares `IsAotCompatible` (#154). zcap's wire models serialize through source-generated metadata,
so the round trip above needs nothing from you. Custom caveats register through generated metadata:
`Register<TCaveat>(string, JsonTypeInfo<TCaveat>)` with a `JsonSerializerContext` that lists the
class; the reflection overload is annotated and throws where reflection-based serialization is
disabled. `ZcapJsonOptions.Default` resolves zcap's types through its generated context first and,
only when `JsonSerializer.IsReflectionEnabledByDefault` is true, your own types through reflection
as before; under AOT an unlisted type throws `NotSupportedException`. `Capability.Context` and
`Proof.CapabilityChain` accept a string, a `JsonElement`, a `JsonNode` or arrays of those without
reflection. The generated context is internal: to embed a `Capability` in your own source-generated
DTO, keep the member a `JsonElement` and convert with
`ZcapJsonOptions.Default.GetTypeInfo(typeof(Capability))`. The package depends on DataProofsDotnet 3.0.0
and NetCid 1.7.0, both AOT-clean. Run on a patched .NET runtime, 10.0.16 or later on .NET 10 and 11.0.1
or later on .NET 11: earlier ones carry a denial-of-service defect in `System.Text.Json`
([CVE-2026-128145](https://github.com/advisories/GHSA-jhxf-6qff-p2jg)). An AOT publish with
`TrimmerSingleWarn=false` lists IL2026/IL3050 pairs from Newtonsoft.Json (dotNetRdf.Core's `dynamic`
support, never reached by RDFC;
[OpaqAI/dataproofs-dotnet#27](https://github.com/OpaqAI/dataproofs-dotnet/issues/27)) that can
be ignored, and the ILCompiler the 10.0.100 SDK resolves reports advisory
GHSA-p3jp-9v83-76w9 (NU1903): use a newer 10.0.x SDK or a `NuGetAuditSuppress` scoped to it. See
`examples/ZcapLd.AotSample` (`dotnet publish examples/ZcapLd.AotSample -c Release -r <rid>`) and
`examples/ZcapLd.AotFileBasedApp/app.cs` (`dotnet run examples/ZcapLd.AotFileBasedApp/app.cs`) in
the repository.

See [the repository](https://github.com/moisesja/zcap-dotnet) for the full guide,
policy options, examples and live JavaScript interoperability tests.

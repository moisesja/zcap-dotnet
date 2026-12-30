# zcap-dotnet

A .NET 10 implementation of the [W3C ZCAP-LD](https://w3c-ccg.github.io/zcap-spec/) authorization capability model.

[![CI Core](https://github.com/moisesja/zcap-dotnet/actions/workflows/ci-core.yml/badge.svg)](https://github.com/moisesja/zcap-dotnet/actions/workflows/ci-core.yml)
[![CI ASP.NET](https://github.com/moisesja/zcap-dotnet/actions/workflows/ci-aspnet.yml/badge.svg)](https://github.com/moisesja/zcap-dotnet/actions/workflows/ci-aspnet.yml)
[![CI AOT](https://github.com/moisesja/zcap-dotnet/actions/workflows/ci-aot.yml/badge.svg)](https://github.com/moisesja/zcap-dotnet/actions/workflows/ci-aot.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Why This Library

ZCAP-LD uses object capabilities: if you hold a valid signed capability, you have authority to invoke the permitted action.

This library provides:

- Capability creation and delegation
- Delegation-chain verification
- Invocation signing and verification
- Native restrictions (`expires`, `allowedAction`, target narrowing); unregistered caveats are rejected.
- Opt-in custom caveats with signed parameters and resource-owned enforcement ([caveat profile](docs/CAVEAT-PROFILE.md); not interoperable with other ZCAP stacks)
- Cross-language wire-format compatibility — proven live against `@digitalbazaar/zcap` (RDFC-1.0 / W3C Data Integrity; see [`interop/`](interop/README.md))
- Invocation replay protection with pluggable nonce stores
- Revocation persistence with pluggable storage backends
- Ed25519 and P-256 signature suites with RDFC-1.0 canonicalization (crypto delegated to NetCrypto via DataProofs); P-256 is a zcap-dotnet-only profile, see the cross-stack notes below
- DID resolution via [NetDid](https://www.nuget.org/packages/NetDid.Core) (W3C-compliant did:key support)
- Multibase signature encoding
- Native AOT, trimming and .NET 10 file-based app support through source-generated JSON metadata (see [Install](#native-aot-trimming-and-file-based-apps))

## Install

```bash
dotnet add package ZcapLd.Core
dotnet add package ZcapLd.AspNetCore # Optional endpoint adapter
```

### Native AOT, trimming and file-based apps

Since 6.0.1, both packages declare `IsAotCompatible` and run under native AOT, trimming and .NET 10 file-based
apps (`dotnet run app.cs`, which disables reflection-based `System.Text.Json` by default). zcap's
wire models serialize through source-generated metadata, so the round trip below needs nothing
from you (#154). Two things to know:

- **Custom caveats** register through generated metadata:
  `Register<TCaveat>(string, JsonTypeInfo<TCaveat>)`, or
  `AddZcapCaveatType<TCaveat>(services, type, JsonTypeInfo<TCaveat>)` in ASP.NET Core, with a
  `JsonSerializerContext` that lists the class. The reflection overloads are annotated
  `[RequiresUnreferencedCode]`/`[RequiresDynamicCode]` and, where reflection-based serialization
  is disabled, throw an `InvalidOperationException` naming the typed overload.
- **`ZcapJsonOptions.Default`** resolves zcap's types through generated metadata first. When
  `JsonSerializer.IsReflectionEnabledByDefault` is true (every JIT application that has not opted
  out) a reflection resolver follows it, so your own types serialize with the shared options as
  before; under AOT, trimming or a file-based app the generated context is the only resolver and
  an unlisted type throws `NotSupportedException`. `Capability.Context` and `Proof.CapabilityChain`
  accept a string, a `JsonElement`, a `JsonNode` or arrays/lists of those without reflection. The
  generated context is internal: to embed a `Capability` in your own source-generated DTO, keep
  the member a `JsonElement` and convert with `ZcapJsonOptions.Default.GetTypeInfo(typeof(Capability))`.

The packages depend on DataProofsDotnet 3.0.0 and NetCid 1.7.0, both AOT-clean. `examples/ZcapLd.AotSample`
runs the full round trip, including a custom caveat and the revocation endpoint in a
`CreateSlimBuilder` host, as a native binary; `examples/ZcapLd.AotFileBasedApp/app.cs` is the
file-based app. `ci-aot` publishes both on Linux and fails on any IL warning from ZcapLd,
DataProofs or NetCid.

```bash
dotnet publish examples/ZcapLd.AotSample -c Release -r <rid>   # osx-arm64, linux-x64, win-x64, …
dotnet run examples/ZcapLd.AotFileBasedApp/app.cs
```

With `TrimmerSingleWarn=false` the publish lists five IL2026/IL3050 pairs from Newtonsoft.Json
(dotNetRdf.Core's `dynamic` support, which the RDFC path never reaches;
[OpaqAI/dataproofs-dotnet#27](https://github.com/OpaqAI/dataproofs-dotnet/issues/27)); they can
be ignored. The ILCompiler package the 10.0.100 SDK resolves for `PublishAot` carries advisory
GHSA-p3jp-9v83-76w9 (NU1903): use a newer 10.0.x SDK, or a `NuGetAuditSuppress` scoped to that
advisory as in the sample's csproj.

### Run on a patched .NET runtime

Use 10.0.16 or later on .NET 10, and 11.0.1 or later on .NET 11.

[CVE-2026-128145](https://github.com/advisories/GHSA-jhxf-6qff-p2jg) (high, denial of service) lets
crafted JSON consume excessive CPU in the `System.Text.Json` of the .NET 10.0.0 to 10.0.15 and 11.0.0
runtimes. zcap parses capabilities and revocation requests from untrusted callers with that library, and
NuGet audit does not check the runtime. Update the host, and republish self-contained and native AOT
applications with an SDK that carries the fixed runtime, such as 10.0.405 or 11.0.101.

## Quick Start

```csharp
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;

// Supply your IDidSigner and IDidResolver implementations (for example, HSM/KMS-backed).
// For several DID methods, see "DID methods and controller authorization" below.
var signingService = new SigningService(didSigner, didResolver);
var capabilityService = new CapabilityService(signingService);
var verificationService = new VerificationService(didResolver);
var root = await capabilityService.CreateRootCapabilityAsync(ownerDid, "https://example.com/reports");
var delegated = await capabilityService.DelegateCapabilityAsync(
    root, agentDid, new[] { "read" }, DateTime.UtcNow.AddDays(1));
var invocation = capabilityService.CreateInvocation(delegated, "read");
invocation.Proof = await signingService.SignInvocationAsync(invocation, agentDid);
bool valid = await verificationService.VerifyInvocationAsync(invocation, delegated, root);
```

The explicit root above supplies the trust anchor. Alternatively configure
`IRootCapabilityResolver`. For cross-stack application-document invocations use
`SignCapabilityInvocationAsync` and `VerifyCapabilityInvocationAsync` with the
relying party's expected action and targets. Run the console example for both paths.

Version 6 restores custom caveats as an opt-in extension profile whose parameters are signed
(see [Custom caveats](#custom-caveats-opt-in-extension)). It also signs envelope `created` and
requires normalized ids. See [the breaking changes](CHANGELOG.md).

### Single vs Multiple Controllers

Per W3C ZCAP-LD v0.4.0, a capability's `controller` may be **a single DID or an array of DIDs**.
`Capability.Controller` is a `ControllerSet` that preserves the shape on the wire — assign a
`string` for one controller or a `string[]` for several (implicit conversions). **Any** controller
in the set is authorized to invoke or delegate.

```csharp
// Single controller → serializes as a bare string: "controller": "did:key:zAlice"
var single = await capabilityService.CreateRootCapabilityAsync(
    "did:key:zAlice",
    "https://api.example.com/resources",
    new[] { "read" });

// Multiple controllers → serializes as an array: "controller": ["did:key:zAlice","did:key:zBob"]
var shared = await capabilityService.CreateRootCapabilityAsync(
    new[] { "did:key:zAlice", "did:key:zBob" },
    "https://api.example.com/resources",
    new[] { "read" });

// An invocation/delegation signed by EITHER zAlice or zBob verifies; any other key is rejected.
shared.Controller.Values;                       // ["did:key:zAlice", "did:key:zBob"]
shared.Controller.ContainsVerificationMethod("did:key:zBob#zBob"); // true

// When delegating from a multi-controller capability, choose which controller signs:
var delegatedByBob = await capabilityService.DelegateCapabilityAsync(
    shared,
    "did:key:zCarol",
    new[] { "read" },
    DateTime.UtcNow.AddDays(7),
    signerDid: "did:key:zBob");                 // must be one of `shared`'s controllers
```

### DID methods and controller authorization

`DidKeyResolver` handles `did:key`. For another method, implement `IDidResolver` (key material) and
NetDid's `IVerificationRelationshipResolver` (which keys the controller's DID document lists under
`capabilityInvocation` / `capabilityDelegation`) in one adapter, then register adapters in a
`CompositeDidResolver` using full method prefixes with the trailing colon:

```csharp
var resolver = new CompositeDidResolver();
resolver.Register("did:key:", new DidKeyResolver());
resolver.Register("did:webvh:", myWebVhAdapter); // IDidResolver + IVerificationRelationshipResolver
var verificationService = new VerificationService(resolver); // DI: services.AddZcapDidResolver(_ => resolver)
```

The composite routes key resolution and controller authorization to the adapter registered for the
*controller's* DID method, so no separate relationship resolver is needed. It fails closed: a
controller whose method has no adapter is denied (`methodNotSupported`, logged at Debug), and an
adapter that resolves keys only is denied with `internalError` (logged at Warning) rather than
having authority inferred from key resolution. An explicit `relationshipResolver` constructor
argument or DI registration takes precedence over what the resolver self-provides.

What your adapter throws from `ResolvePublicKeyAsync` decides what a caller sees. Throw
`CapabilityValidationException`, without an inner exception, only when the key can never resolve: the proof is
then denied (`InvalidSignature` for an invoker, `InvalidDelegation` for a delegator). Let network, timeout and
storage errors propagate, or pass them as the inner exception: the result is then `CouldNotVerify`, which a
caller may retry. NetDid's did:webvh resolver reports an outage as `notFound`, so do not treat that code as
permanent.

## Delegation Chains & Root Resolution

The delegation proof's `capabilityChain` follows the W3C ZCAP-LD shape **exactly** (Issue #50): the
root is referenced **by id only** (never embedded), every ancestor is referenced by id, and **only the
immediate parent** delegated zcap is fully embedded — as the last entry. So:

| Delegation level | `capabilityChain` |
| --- | --- |
| First (from root) | `["urn:zcap:root:…"]` |
| Second | `["urn:zcap:root:…", { …parent embedded… }]` |
| Third | `["urn:zcap:root:…", "urn:uuid:first…", { …parent embedded… }]` |

Because the root is by-reference, the verifier needs a way to obtain it to authorize the first
delegation. Provide it one of two ways:

- **Resolver** — implement `IRootCapabilityResolver` (the resource owner resolves roots from its own
  store) and pass it to `VerificationService` (or register it in DI with
  `AddZcapRootCapabilityResolver<T>()`). An `IDidResolver` that *also* implements
  `IRootCapabilityResolver` is auto-detected. `InMemoryRootCapabilityResolver` is provided for dev.
- **Explicit root** — call the overloads that take the root directly:
  `VerifyCapabilityChainAsync(cap, root)`, `VerifyInvocationAsync(invocation, cap, root)`,
  `VerifyCapabilityProofAsync(cap, root)`, `RevokeCapabilityAsync(cap, signedRevocation, root)`.

When neither is available the verifier **fails closed**. The verifier also rejects non-spec chains
(an embedded root, duplicated ids, a parent referenced both by id and embedded, a wrong/missing
embedded parent).

> **Breaking change (3.0.0):** the `capabilityChain` wire format changed (it no longer embeds the
> root), so capabilities signed by earlier versions do not verify and must be re-delegated; and
> verifying a delegated capability now requires a resolver or an explicit root as described above.
>
> **Breaking change (4.0.0):** the cryptography and canonicalization are now delegated to the
> composable foundation — **NetCrypto** (via **NetDid 2.0.0**), **DataProofsDotnet.Rdfc**, and
> **NetCid**. This is **source-breaking** (recompile; the `NetDid.Core.Crypto.*` types moved to
> `NetCrypto.*`) but **wire-compatible**: the `Ed25519Signature2020` / `EcdsaSecp256r1Signature2019`
> proof bytes are unchanged, so capabilities issued by 3.x still verify — no re-delegation.
>
> **Breaking change (6.0.0):** DataProofs 2.0.0 corrects RDFC-1.0 tied-blank-node labelling. A
> delegation whose `capabilityChain` embeds a **co-signed** parent (two or more delegation proofs)
> canonicalizes those proofs as tied blank nodes, so a child signed by 5.x over such a parent may
> return `InvalidSignature` under 6.0 (about half do). Re-delegate affected children under 6.0, and
> upgrade verifiers before issuers: a 5.x verifier and a 6.0 verifier disagree on them. Single-proof
> chains, co-signed parents themselves and golden vectors are unchanged. Envelope invocations and
> signed revocations signed by 5.x also do not verify under 6.0 (see the CHANGELOG).
>
> **Breaking change (7.0.0):** the packages now require NetCrypto 2.0.0, DataProofsDotnet 3.0.0 and NetDid
> 5.0.0, so an application that uses those directly inherits their breaking changes. The bundled
> `DidKeyResolver` accepts a did:key only in its base58btc (`z…`) form; a controller stored in another
> multibase must be rewritten, and the capabilities issued by or to it re-delegated. Check the stored
> `controller` values: a chain whose last controller uses another form still verifies, and only its
> invocations fail (see the CHANGELOG). An invocation whose key can never resolve returns `InvalidSignature`
> instead of `CouldNotVerify`, so check code that switches on the outcome. A proof's own `expires`, which zcap
> never writes but another stack may, is now enforced, and a null proof member is refused. A `created` or
> `expires` must be an `xsd:dateTime` such as `2027-01-31T00:00:00Z`: a capability whose date has another form,
> for example `2027-01-31` or `23:59:59`, is refused and must be re-delegated, and `ZcapTimestamps.Parse` throws
> for such a value. Delegating from a root without an `expires` throws, and so does delegating from a delegated
> capability that has none. A capability or invocation document that needs too much canonicalization work is
> refused, and so is an application document whose `id` the signature does not single out. If you have your own
> `INonceStore`, it must keep each entry until the `expiresAt` that the verifier passes. `RevokeCapabilityAsync`
> returns `true` only when this verifier refuses the presented copy from now on, whichever of its proofs a holder
> keeps, so it returns `false` in more cases. Another copy of the capability, with other proofs, may still verify. A
> custom `IRevocationStore` has to remove lapsed records itself. zcap's own method signatures and proof bytes are
> unchanged, and other 6.x capabilities still verify.

## Revocation Extensibility

Revocation requires **proof of possession**: a revoker proves control by *signing* a revocation
request, which the library authenticates (signature) and authorizes (against the capability's
verified delegation chain). There is no unauthenticated bare-DID path.

- `ISigningService.SignRevocationAsync(...)`: mint a signed revocation request
- `IVerificationService.RevokeCapabilityAsync(Capability, Invocation)`: authenticate + authorize + record
- `IRevocationStore`: plug in your own backend (database, contract gateway, oracle bridge, cache)
- `IRevocationService`: **persistence primitive** — performs no auth; never call directly from untrusted input
- `VerificationService`: checks revocation status during capability/invocation verification

```csharp
// Revoker side — sign a revocation request bound to the capability:
var signedRevocation = await signingService.SignRevocationAsync(
    delegated.Id, revokerDid, delegated.InvocationTarget, reason: "key compromised");

// Verifier side — authenticate, authorize against the chain, then record:
bool revoked = await verificationService.RevokeCapabilityAsync(delegated, signedRevocation);
```

Optional ASP.NET endpoint rails are provided by `ZcapLd.AspNetCore`:

```csharp
using ZcapLd.AspNetCore.DependencyInjection;
using ZcapLd.AspNetCore.Endpoints;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddZcapServices(); // registers IVerificationService (required by the POST endpoint)
// Optionally override the store: builder.Services.AddZcapRevocationSupport<MyStore>();

var app = builder.Build();
app.MapZcapRevocationEndpoints(); // /zcaps/revocations/{*capabilityId}
app.Run();
```

### Setup Revocation Endpoints with ASP.NET

Use `ZcapLd.AspNetCore` when your runtime is ASP.NET and you want ready-made minimal API rails:

- Register services via `AddZcapServices()` (the POST/revoke endpoint resolves `IVerificationService`)
- Map routes via `MapZcapRevocationEndpoints(...)`
- POST a signed `{ capability, signedRevocation }`; the endpoint returns `200` once the capability no longer
  verifies here, and `403` if the request is unauthenticated or unauthorized, or if a proof of the capability
  could still be used ([what to do then](docs/REVOCATION-INTEGRATION.md#when-a-revocation-is-not-complete))
- Override route prefix when needed (for example `/wallet/revocations`)
- Address a capability as `/zcaps/revocations/{encodeURIComponent(capabilityId)}`; the endpoint decodes it
  exactly once, so a root id (`urn:zcap:root:https%3A%2F%2F…`) is encoded twice in the URL
- Revoking a root over `POST` authorizes against the root the server's `IRootCapabilityResolver` returns,
  never the body's copy
- There is no status GET (the spec and the JS stack define only the POST). Records are scoped to the
  delegator that signed the capability (#158); holders learn of revocation from a `Revoked` outcome

### Expose Revocation in Other Ways

If you do not want ASP.NET endpoints, drive `IVerificationService.RevokeCapabilityAsync(Capability,
Invocation)` from your own transport layer (gRPC handler, message consumer, admin CLI, worker). Call
the lower-level `IRevocationService` directly **only** after you have authenticated and authorized the
caller yourself — it records whatever it is given.

### Persistence Strategy Options

Configure storage via `IRevocationStore`:

- `InMemoryRevocationStore` for local development/testing
- database-backed custom stores for centralized persistence
- smart-contract/oracle-backed stores for decentralized persistence
- hybrid cache + durable store composites for high-throughput workloads

In a custom store, `UpsertAsync` replaces an existing record, lapsed or not. The service reads each record back, and the
revocation fails unless it lasts as long as asked. The store also removes lapsed records: the library ignores a record
past its `ExpiresAt` but never deletes one.

Full developer guide: [`docs/REVOCATION-INTEGRATION.md`](docs/REVOCATION-INTEGRATION.md)

## Native restrictions and verifier policy

The supported [ZCAP v0.4.0 profile](https://w3c-ccg.github.io/zcap-spec/v0.4.0/)
uses `expires`, `allowedAction`, and `invocationTarget` to restrict delegated authority.
Without a caveat registry, `caveat` fields are rejected, including unknown types, empty arrays
and null values, throughout embedded chains. Equivalent absolute-IRI/prefixed keys and nested
restriction nodes are rejected too: an object inside a capability may not carry that capability's
own id, or an `allowedAction`, `invocationTarget`, `parentCapability` or `capabilityChain`. A new capability may not
name its own id in an extension member. Capability/proof contexts are limited to zcap/v1, the
supported proof-suite contexts and, when enabled, the generated caveat contexts. Inline aliases
are unsupported. Profile inspection is bounded to depth 64 and 65,536 visited values per scan, and
canonicalization to a fixed amount of work per capability and per document. Exceeding either limit
produces a distinct resource-limit diagnostic. One delegation fits about 990 short actions, and each
delegation in a chain of ten about 280. Long ids, more proofs and nested objects lower that. There is
no remote `ValidWhileTrue` handler and no capability-supplied URL is ever fetched.

```csharp
var child = await capabilityService.DelegateCapabilityAsync(
    root, agentDid, new[] { "read" }, DateTime.UtcNow.AddDays(1),
    invocationTarget: root.InvocationTarget + "/reports?section=summary");

// Register before AddZcapServices(), or pass policy: to VerificationService.
services.AddSingleton(new VerificationPolicy { AllowTargetAttenuation = true });
```

`AllowTargetAttenuation` defaults to **false**, matching `@digitalbazaar/zcap`:
parent/child and capability/invocation targets must match exactly. When enabled,
a suffix must begin with `/` or `?` if the base has no query, or `&` if it does.
The verifier additionally rejects literal `..` path segments. Creation allows an
explicit narrower target; verifier acceptance is a separate policy decision.

The resource API must enforce the meaning of each restriction. Lexical matching
cannot enforce usage counters, quotas, or query semantics. In particular, reject
ambiguous duplicate restriction parameters: `?maxUses=1&maxUses=100` must not
widen authority through last-value parsing. Proxies and resource routing must
interpret the authenticated target consistently, including percent encoding.

Use native `expires` instead of `ExpirationCaveat`. Revocation belongs to the
verifier responsible for the target; see [revocation integration](docs/REVOCATION-INTEGRATION.md).

## Custom caveats (opt-in extension)

Some restrictions do not fit `expires`, `allowedAction` or a target. A cumulative
differential-privacy budget is one example. Deployments that need such restrictions can enable
the [caveat extension profile](docs/CAVEAT-PROFILE.md). Capabilities carrying caveats are
rejected by `@digitalbazaar/zcap` and by verifiers that have not registered the types.

```csharp
public sealed class EpsilonBudgetCaveat : Caveat
{
    public override string Type => "EpsilonBudget";
    [JsonPropertyName("maxEpsilon")] public required double MaxEpsilon { get; init; }
    public override bool IsAttenuationOf(Caveat parent)          // a child may only lower it
        => parent is EpsilonBudgetCaveat p && MaxEpsilon <= p.MaxEpsilon;
}

var caveats = new CaveatTypeRegistry().Register<EpsilonBudgetCaveat>("EpsilonBudget");
var signing = new SigningService(signer, resolver, caveats);
var capabilities = new CapabilityService(signing, caveats);
var grant = await capabilities.DelegateCapabilityAsync(parent, agentDid, new[] { "query" },
    DateTime.UtcNow.AddHours(4), caveats: new Caveat[] { new EpsilonBudgetCaveat { MaxEpsilon = 3 } });

// The resource enforces: one ICaveatHandler per type, run after every other check.
var verifier = new VerificationService(resolver, revocations, nonces,
    caveats: caveats, caveatHandlers: new ICaveatHandler[] { new EpsilonBudgetLedger(store) });
```

- Every parameter is signed. Each type gets a pinned context, and undeclared parameters,
  unregistered types and non-canonical numbers are rejected rather than silently dropped.
- Issuing a caveat that holds an unpaired UTF-16 surrogate or invalid UTF-8 throws and signs
  nothing, within the [limits for custom converters](docs/CAVEAT-PROFILE.md#registering-types)
  (#186): a `JsonException` if a `JsonElement` or `JsonNode` holds it as an escape such as
  `\ud800`, and a `CapabilityValidationException` otherwise.
- Every delegated link must restate and narrow each parent caveat; the issuer inherits
  unrestated ones.
- Only invocation verification authorizes. Chain and proof checks return
  `CaveatEnforcementRequired` with the authenticated grants. A type without a handler is
  `UnsupportedCaveat`.
- The resource owns cost calculation, atomic hierarchical accounting (debit every grant by
  `GrantKey`) and shared state across replicas. Do not cache a decision by invocation id: the invoker
  chooses it. See the [enforcement contract](docs/CAVEAT-PROFILE.md#enforcement-contract-icaveathandler).
- Under native AOT, trimming or a file-based app, register with generated metadata instead:
  `Register("EpsilonBudget", EpsilonBudgetCaveatContext.Default.EpsilonBudgetCaveat)`, where the
  context is a `JsonSerializerContext` with `[JsonSerializable(typeof(EpsilonBudgetCaveat))]`. Same
  context document and wire bytes (#154; see the [caveat profile](docs/CAVEAT-PROFILE.md#registering-types)).

## Root vs Delegated Semantics

- Root capability:
  - Contains `@context`, `id`, `controller`, `invocationTarget`
  - Does not include `proof`, `expires`, `parentCapability`
- Delegated capability:
  - Contains `parentCapability`, `expires`, delegation `proof`
  - Must expire: pass `expires` when you delegate from a root, which has none to inherit. A deeper delegation
    inherits its parent's date if you pass none. A delegated parent without a date must be reissued first.
  - Supports attenuation (`allowedAction`, target narrowing, expiration)

## Project Layout

- `src/ZcapLd.Core`: library code
- `src/ZcapLd.AspNetCore`: optional ASP.NET endpoint adapter package
- `tests/ZcapLd.Core.Tests`: unit, integration, and compliance tests
- `examples/ZcapLd.Examples`: native restrictions, invocation formats and signed revocation (refused
  signer, mid-chain revocation, `Revoked` descendants); every outcome is checked and CI runs it
- `examples/ZcapLd.RevocationEndpointsDemo`: ASP.NET signed revocation with SQLite, a protected resource,
  and `-- --walkthrough`, which provisions a root and shows read `200` → stranger revoke `403` → owner
  revoke `200` → read `403 Revoked` over HTTP
- `examples/ZcapLd.AotSample`: native AOT consumer of both packages (`PublishAot`): the full round trip,
  a custom caveat registered with source-generated metadata and the revocation endpoint in a
  `CreateSlimBuilder` host; every outcome is checked and `ci-aot` publishes and runs it
- `examples/ZcapLd.AotFileBasedApp/app.cs`: the same round trip as a .NET 10 file-based app
  (`dotnet run examples/ZcapLd.AotFileBasedApp/app.cs`); not part of the solution
- `interop`: live cross-stack interop harness vs `@digitalbazaar/zcap` (run `interop/run-interop.sh`)
- `docs`: implementation/security notes

## Developer Docs

- Architecture: [`architecture.md`](architecture.md)
- Interop & spec-compliance analysis: [`docs/ZCAP-LD-INTEROP-COMPATIBILITY-ANALYSIS.md`](docs/ZCAP-LD-INTEROP-COMPATIBILITY-ANALYSIS.md) (with live `@digitalbazaar/zcap` round-trip harness in [`interop/`](interop/README.md))
- Revocation Integration: [`docs/REVOCATION-INTEGRATION.md`](docs/REVOCATION-INTEGRATION.md)
- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- NuGet Release Runbook: [`docs/NUGET-RELEASE.md`](docs/NUGET-RELEASE.md)
- Monorepo Pipelines: [`docs/MONOREPO-PIPELINES.md`](docs/MONOREPO-PIPELINES.md)
- MIT License: [`LICENSE`](LICENSE)

## Local Development

```bash
dotnet restore
dotnet build ZcapLd.sln
dotnet test ZcapLd.sln
dotnet pack src/ZcapLd.Core/ZcapLd.Core.csproj -c Release
dotnet pack src/ZcapLd.AspNetCore/ZcapLd.AspNetCore.csproj -c Release
dotnet publish examples/ZcapLd.AotSample -c Release -r <rid>   # native AOT sample; e.g. osx-arm64
dotnet run examples/ZcapLd.AotFileBasedApp/app.cs              # .NET 10 file-based app
```

## CI/CD

- Core CI: `.github/workflows/ci-core.yml`
- ASP.NET Adapter CI: `.github/workflows/ci-aspnet.yml`
- Native AOT CI: `.github/workflows/ci-aot.yml` (publishes the AOT sample and the file-based app on
  Linux; fails on any IL2xxx/IL3xxx warning from a ZcapLd, DataProofsDotnet or NetCid assembly)
- Core publish: `.github/workflows/release-core-nuget.yml` on `core-v*.*.*` tags
- ASP.NET adapter publish: `.github/workflows/release-aspnet-nuget.yml` on `aspnet-v*.*.*` tags
- Shared package version source: `Directory.Build.props` (`ZcapLdVersion`)
- Publishing: nuget.org Trusted Publishing with one policy per release workflow; the repository stores no API key (`docs/NUGET-RELEASE.md`)

## Security and Production Notes

- No default `IDidSigner` ships in the core package — consumers must provide their own (HSM/KMS/Key Vault).
- `InMemoryDidProvider` (in examples and tests) stores private keys in plaintext memory and is NOT for production use.
- Canonicalization is RDFC-1.0 (W3C RDF Dataset Canonicalization) only — the format that interoperates with `@digitalbazaar/zcap`. JCS support was removed in 4.0.0; there is no canonicalization option. Known W3C JSON-LD contexts are embedded for offline operation. The legacy suites are constructed to verify the RDFC-1.0 variant only (`LegacyVariantVerification.ConstructedVariantOnly`, DataProofs 2.0.0), so a proof made with DataProofs' JCS variant of the same suite type does not verify (#159).
- P-256 resolvers must return the compressed 33-byte SEC1 point (an uncompressed key never verifies), and P-256 `proofValue`s are not low-s normalized: a valid `(r, s)` has a second valid form `(r, n−s)`. Nothing in zcap keys on proof bytes (replay uses the invocation id, revocation the delegator and capability id), so the second form is neither a replay nor a bypass.
- Cryptography is provided by [NetCrypto](https://www.nuget.org/packages/NetCrypto) (Ed25519 / P-256 sign + verify), reached via [NetDid](https://www.nuget.org/packages/NetDid.Core) 5.0.0 for W3C-compliant did:key resolution (a key has one did:key string, the base58btc `z…` form; other multibase spellings are refused); multibase via [NetCid](https://www.nuget.org/packages/NetCid); RDFC-1.0 via [DataProofsDotnet.Rdfc](https://www.nuget.org/packages/DataProofsDotnet.Rdfc).
- Ed25519 and P-256 are the supported signature suites; cryptography is delegated to NetCrypto (via DataProofs), not extended through a zcap API. A P-256 capability carries zcap-dotnet's own suite context, `urn:zcap-dotnet:ecdsa-secp256r1-2019-context:v1` (the `ed25519-2020/v1` shape with the P-256 names, embedded and never fetched), because no suite context is published for `EcdsaSecp256r1Signature2019`: the `…/suites/ecdsa-2019/v1` URL of the 2022 CG draft does not resolve (#159).

### Limit requests before they reach the verifier

A signature can be checked only after its content is canonicalized, so a request costs CPU time before the verifier
knows who sent it. The verifier refuses a capability or document that needs too much of that work. The largest input
that it accepts costs about this much:

| Request | CPU time |
| --- | --- |
| Anything without a chain of valid signatures | 1.5 s |
| Chain check of a valid chain of ten | 2.5 s |
| Invocation of the last capability in it | 3.5 s |
| Signed revocation of that capability | 6 s |

This is CPU time on one core of a laptop. One short delegation costs a few milliseconds, and a chain of ten short ones
about 0.1 s. The last three rows need a very long action list in a chain that was validly signed, but the sender does
not need a key of that chain: a copy of the capability is enough. Such a request also allocates a lot of short-lived
memory: 4.5 GiB in total for an invocation with nine delegations of 289 actions, at a peak of about 113 MiB for the process.

So your application still needs both of these in front of the verifier:

- **A body limit** that fits your capabilities. A chain of ten with 280 actions in each delegation is about 26 KB, and
  a request can carry it up to three times. The body limit alone is not enough, because the cost depends more on the
  lists than on the size.
- **A rate limit** for each client.

### Cross-stack interop caveats (`@digitalbazaar/zcap`)

Capability **delegation** interoperates with `@digitalbazaar/zcap` (proven live by [`interop/`](interop/README.md)). Two things to know for cross-stack use:

- **Use `Ed25519Signature2020`.** P-256 (`EcdsaSecp256r1Signature2019`) is a zcap-dotnet-only profile: `@digitalbazaar/zcap` has no such suite (it ships/tests Ed25519 only), the base58-btc `proofValue` over an IEEE P1363 signature is zcap-dotnet's convention, and the capability's suite context is zcap-dotnet's own, so a P-256 capability will not verify there.
- **Invocation** interop works via Data Integrity `capabilityInvocation` proofs (`SignCapabilityInvocationAsync` / `VerifyCapabilityInvocationAsync`), proven cross-stack for root + delegated. The verifier requires the relying party to declare the **expected action and target(s)** it authorizes (as the reference impl does) and validates the application document's `@context`, so a valid invocation can't be replayed against a different endpoint or have its terms rewritten. The document's `id` is the replay nonce, so it must be the document's only root node. If you act on the document's body, read the remarks on `VerifyCapabilityInvocationAsync` first: the signature covers statements, not layout. HTTP-Signature invocations (the `ezcap` transport) are not supported and not planned (#119, closed as won't fix).

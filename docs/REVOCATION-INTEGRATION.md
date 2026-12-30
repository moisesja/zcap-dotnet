# Revocation Integration Guide

This guide describes how to integrate revocation workflows in three ways:

1. Expose revocation endpoints using `ZcapLd.AspNetCore`
2. Expose revocation via other transport patterns (without ASP.NET adapter)
3. Configure persistence strategies for revocation registries

## 1. ASP.NET Endpoints with `ZcapLd.AspNetCore`

Install packages:

```bash
dotnet add package ZcapLd.Core
dotnet add package ZcapLd.AspNetCore
```

Register services and map endpoints:

```csharp
using ZcapLd.AspNetCore.DependencyInjection;
using ZcapLd.AspNetCore.Endpoints;

var builder = WebApplication.CreateBuilder(args);

// The POST (revoke) endpoint authenticates + authorizes a SIGNED revocation request via
// IVerificationService, so register the full service graph. AddZcapRevocationSupport() alone
// registers only the store + service.
builder.Services.AddZcapServices();
// Optionally override the in-memory store, e.g. AddZcapRevocationSupport(_ => new MyStore(...));

var app = builder.Build();

// Default route prefix: /zcaps/revocations
app.MapZcapRevocationEndpoints();
// Or custom prefix:
// app.MapZcapRevocationEndpoints("/wallet/revocations");

app.Run();
```

Default endpoint contract:

- `POST /zcaps/revocations/{*capabilityId}`: revoke from a **signed** request (proof-of-possession).
  Body: `{ "capability": <the full capability being revoked>, "signedRevocation": <an Invocation
  signed via ISigningService.SignRevocationAsync> }`. The endpoint verifies the signature
  (authentication) and that the signer controls the capability or an ancestor (authorization).
  Returns `200` on success, `403` when unauthenticated/unauthorized, `400` on a malformed body or a
  route/body capability-id mismatch. There is **no** bare-`revokerDid` path. `200` means that the
  capability no longer verifies here, whichever of its proofs a holder keeps. There is one exception: if the id in the
  request is that of a root that this verifier trusts, the request revokes that root, whatever capability is presented
  with it. A new request for a capability
  that is already revoked returns `200` too and leaves the first record as it is. A request that has returned `200`
  returns `403` when it is sent again, with a rare exception, so
  [`200` is not proof of first use](#true-is-not-proof-of-first-use).
  A `403` can also follow a partial revocation; see
  [When a revocation is not complete](#when-a-revocation-is-not-complete).

There is no status GET. The ZCAP specification and the Digital Bazaar reference stack define only
the POST, and once records are scoped to the delegator that signed a capability (#158) a bare id
has no single status. Holders learn of revocation from a `Revoked` verification outcome. If you
need status queries, expose `IRevocationService.IsRevokedAsync(id, scope)` behind your own
authorization, with the scope the caller is entitled to ask about.

`{*capabilityId}` is `encodeURIComponent(capabilityId)`, one level of percent-encoding that the
endpoint decodes exactly once. A root id already contains escapes (`urn:zcap:root:https%3A%2F%2F…`),
so it is encoded twice in the URL; that is correct and the endpoint echoes the exact id back. The id
is recovered from the raw request target (Kestrel populates it), so ids containing `/` are
unambiguous. On a host without a raw target (the in-memory `TestServer`) the endpoint falls back to
the route value, in which an encoded `/` stays `%2F`; send such ids with literal slashes there.
Intermediaries must forward the request target byte-for-byte: a proxy that decodes and re-encodes
the path turns `%2541` into `%41` and reintroduces the double decode.

Revoking a root over `POST` authorizes against the root the server's `IRootCapabilityResolver`
returns for that id, never the body's copy: a root-only chain has no delegation proof, so the body's
`controller` is never trusted. A root the server cannot resolve is not revocable. A delegated
capability is recorded under the delegator that signed it; see "Revocation scope" below.

Runnable demo:

- `examples/ZcapLd.RevocationEndpointsDemo/README.md`

### When a revocation is not complete

A capability can carry the proofs of several delegators, and each is revoked under its own record.
`RevokeCapabilityAsync` returns `false`, and the endpoint `403`, while the capability could still verify
under one of them (#195). What the signer may revoke and the verifier could check is recorded anyway. The
status does not tell these cases apart. The log does: the cases with a Warning below say so, and the others log
their reason at `Debug`, because any client can cause them.

- **A co-signer could not be checked**, because a key, a controller document or a root could not be looked
  up. One Warning names the delegators: `The revocation of … omits a co-signer that could not be checked`.
  Send the same request again. Once it is no longer fresh (five minutes by default), sign a new one.
- **The co-signer stays unreachable.** Anyone who holds the capability can add a proof under the name of a
  controller of its parent, and only that controller's key shows whether it is genuine. A holder with another
  capability can even delegate a copy of the parent to a controller they made up. An operator who
  wants it revoked either way writes a record with `IRevocationService.RevokeAsync` for the capability id,
  without `ExpiresAt`. The next signed request then returns `true`. A record that is already in that scope is
  replaced, so one with an `ExpiresAt` can shorten it. A revoker can also send the capability
  without that proof: `true` then covers that copy, and a genuine proof of the co-signer stays usable.

  **Do not copy the scope of that record from the log.** Take the capability as it was issued, find the proof
  of the delegator that the Warning names, and use `RevocationScope.ForDelegationProof(<that proof>)`. A record
  for any other text has another key and does not stop that proof. A name in the Warning that ends in `… (shortened)` was
  cut after 4,096 characters.

  Check the parent and the delegator before you write the record:

  - *You know the parent, and the delegator is one of its controllers or owns a key that a controller's document
    lists.* Write the record, also if the capability as issued has no proof by that delegator: it can sign the same
    capability later. Then take the scope from the proof in the copy that you have.
  - *You do not know the parent.* The holder may have delegated it, and then chose its controllers and the id of the
    capability. The record stops every link with this id that the delegator signed, so it could stop a genuine
    capability of theirs elsewhere. Revoke that parent, or the holder's own capability above it, instead.
  - *You know the parent, and the delegator is neither.* Drop the proof.
- **A co-signer's proof is written in a form the verifier does not read**, or a signature above it does not
  verify. The same Warning names that delegator, with the refusal as its cause. In the first case the capability was
  altered after it was signed: revoke the copy as it was issued. If that copy has no proof by this delegator, or
  gives the same answer, write a record for it or drop the proof, after the checks above. Verification does not refuse
  a capability because one of its proofs is bad: its other proofs still count. So a revocation records what it can
  confirm, and returns `false` as long as it cannot be sure of the rest. A change that breaks the co-signer's own signature in the copy, such
  as an undefined member or a suite context left out of `@context`, is not told apart from a forged proof. The answer
  can then be `true`, for that copy only, as if the proof had been left out. So revoke the capability as it was issued.
- **The copy is refused as a whole**, for example because a proof has a null member or was moved into a nested
  object. Verification refuses that copy too, and nothing is recorded. Revoke the copy as it was issued.
- **The capability is over the work limit.** Its lists, ids or proofs need too much canonicalization, so it is refused
  before any key is resolved, and nothing is recorded. An operator record (`IRevocationService.RevokeAsync`) does not
  inspect the capability, so use one. A co-signed capability can be over the limit with all its proofs and within it
  with some of them. Verification then refuses the whole, but accepts a copy with fewer proofs. So send it in parts,
  each with some of the proofs, until each proof was in one that returned `true`. **Sign a new request, with its own
  `id`, for each part.** With a request that has already returned `true`, the next part is recorded, but the answer is
  `false`. Or write one permanent `RevocationScope.Unscoped` record, which covers all of them but revokes the id on
  every chain.
- **The signer has no authority over one of the chains.** Its delegator, or a controller further up,
  has to revoke it. That delegator can be the holder, who can add a proof on a chain of their own under any
  root that you trust. What the signer may revoke is recorded then too, and the copy without that proof returns
  `true`.
- **An ancestor is only suspended**, by an operator's record that lapses before the capability expires. If every chain
  is suspended, nothing is recorded. Send the request again when that record has lapsed, or revoke the ancestor for good.
  Below an ancestor that is revoked for good the answer is `false` too, because the capability is stopped already and
  nothing is recorded. To have a record for each capability of a chain, start with the last one.
- **More than 16 chains.** The Warning says so and names up to 16 delegators that are not recorded, starting with
  those that the parent lists as controllers, and says if there are more. A chain that
  verification finds in this copy is recorded all the same. Send the capability without the extra proofs, or in
  parts, each with some of the proofs and a new request. If a delegator in the Warning has to be revoked and cannot
  be, write a record for it, after the checks above. Records are looked up one delegator at a time, and the search ends
  as soon as 17 are missing.
  Delegators that do have a record are not limited: each costs one read of the store, or two if its record lapses
  before the capability does. Only the size of the request bounds their number, and the endpoint reads at most 1 MB.
  One permanent `RevocationScope.Unscoped` record answers for
  all of them with one read, but it revokes the id on every chain.

A capability whose own `expires` is missing or cannot be read is refused, but it can be revoked. It counts as one that
never expires, so only a record without a date settles it, its own or an ancestor's. A chain that is refused only
because a date is missing or cannot be read, on a capability or on a proof, still counts: a 6.x verifier that shares the
store may accept an `expires` that 7.0.0 cannot read.

A proof past its own `expires` counts like the others: this verifier refuses it, but one with a slower clock, or a 6.x
verifier that shares the store, does not. Only a chain that has expired in this way is left out of account if the signer
has no authority over it, or if an ancestor's record suspends it. Proofs that have already expired never keep a valid
chain from being recorded. If the delegator of an expired chain cannot be reached any more, send the copy without the
proofs that lead to it, also when the date that has passed is on a parent's proof. That returns `true` if the signer may
revoke every chain that is left.

A proof by a signer that the parent does not list never verifies, so it does not hold a revocation back within the
limit of 16 chains. There are two exceptions, in which the signature decides: the proof holds the revocation back if it
verifies or if its key cannot be looked up.

- A controller of the parent cannot be asked, and its document might list the signer. That includes a controller
  whose DID method has only a key resolver registered, until one that implements
  `IVerificationRelationshipResolver` replaces it.
- The chain gives no answer above the capability, because a root or an ancestor's signer or controller could not be
  looked up, or because it cannot be read.

A resolver decides what counts as an answer. `CapabilityValidationException` without an inner exception, and
the resolution errors `notFound`, `invalidDid`, `invalidDidUrl`, `methodNotSupported` and
`representationNotSupported`, mean that the proof can never verify. A resolver that reports an outage that
way lets a revocation succeed without that co-signer. NetDid's did:webvh resolver returns `notFound` for an
outage too. A DID document that does not list the signer's key at that moment and a root resolver that returns
null are answers as well. If one of them changes later, revoke again.

## 2. Expose Revocation in Other Ways

> **Security:** `IRevocationService.RevokeAsync` is the **persistence primitive** — it performs **no
> authentication or authorization** and records whatever it is given. Never call it directly from
> untrusted input. To enforce proof-of-possession + chain authorization, route requests through
> `IVerificationService.RevokeCapabilityAsync(Capability, Invocation)` (build the signed request with
> `ISigningService.SignRevocationAsync`). The example below is for a host that has **already**
> authenticated and authorized the caller out-of-band.

`ZcapLd.Core` is transport-agnostic. You can expose revocation using any application boundary by depending on `IRevocationService`:

- gRPC services
- message/event-driven consumers
- CLI/admin tools
- background worker APIs
- blockchain oracle/relayer services

Example service-layer usage:

```csharp
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;

public sealed class RevocationApplicationService
{
    private readonly IRevocationService _revocationService;

    public RevocationApplicationService(IRevocationService revocationService)
    {
        _revocationService = revocationService;
    }

    // Operator revocation of a capability the host has already authenticated out of band. The
    // scope is the delegator that signed the capability's delegation proof (#158); for a root use
    // RevocationScope.Root. RevocationScope.Unscoped revokes the id on EVERY chain, which is the 5.x
    // behaviour and is appropriate only for an id the operator knows to be unique.
    public Task<RevocationRecord> RevokeAsync(Capability capability, string revokerDid, DateTime? expiresAt)
    {
        return _revocationService.RevokeAsync(new RevocationRequest
        {
            CapabilityId = capability.Id,
            Scope = capability.Proof is null
                ? RevocationScope.Root
                : RevocationScope.ForDelegationProof(capability.Proof.Primary),
            RevokedBy = revokerDid,
            ExpiresAt = expiresAt
        });
    }

    public Task<bool> IsRevokedAsync(Capability capability)
    {
        return _revocationService.IsRevokedAsync(
            capability.Id,
            capability.Proof is null ? RevocationScope.Root : RevocationScope.ForDelegationProof(capability.Proof.Primary));
    }
}
```

`ExpiresAt` says when the record lapses; without it, it never does. `RevokeAsync` accepts any `DateTime.Kind`: local
time is converted to UTC, and a date without a kind is taken as UTC. A store may round it by up to a second, so leave it
out to stop a capability for good.

A record is keyed by `RevocationRecord.Key`, an opaque digest of the id and its scope. Two records for
one id in different scopes are distinct; a lookup in a scope also sees the id's unscoped record.

## 3. Persistence Strategies for Revocation Registries

Revocation persistence is configured through `IRevocationStore`.

Core interfaces:

- `IRevocationStore`: backend adapter contract
- `IRevocationService`: orchestration and expiry-aware lookup behavior

### Strategy A: In-Memory (Dev/Test)

Use `InMemoryRevocationStore`:

```csharp
var revocationService = new RevocationService(new InMemoryRevocationStore());
```

It removes lapsed records by itself, on one write in 100.

### Strategy B: Relational/NoSQL Store

Implement `IRevocationStore` and register it. The contract (#158):

- The primary key is `RevocationRecord.Key`, a 64-character lowercase hex digest of the capability
  id and its `RevocationScope`. **Never** key, merge or look rows up by the capability id: two
  records for one id in different scopes are distinct rows, and a primary key on the id would let
  a record written under an attacker's scope overwrite a legitimate one. Keys are fixed-width hex,
  so collation does not matter, but compare them exactly.
- Persist every field, including `Scope` (its text form, `RevocationScope.ToString()` /
  `RevocationScope.Parse`), and return records unchanged. `RevocationService` refuses a returned
  record whose key it did not request or whose stored id and scope disagree with its key, so a store
  that drops or rewrites the scope fails verification closed instead of widening a revocation.
- **`UpsertAsync` replaces the whole row**, also one that has lapsed. An insert that keeps an existing row, such as
  `ON CONFLICT DO NOTHING`, loses the revocation. The service reads each record back after writing it. Unless the store
  returns that id and scope with a record that lasts as long as the one written, the revocation fails, and the same
  request can be sent again (#195). That happens when a write is lost or not visible yet, and when another writer replaces
  the record in between with one that lapses earlier.
- **Dates are written in UTC.** They may come back with any `DateTime.Kind`; one that is unspecified is taken as UTC. A
  column with fewer digits may round `ExpiresAt` by up to a second. A record without `ExpiresAt` never lapses, so store
  it as null, not as a date far away.
- `GetAsync(keys)` returns the records stored under any of the given keys (a few dozen at most,
  two per chain link).
- **Lapsed records stay until your store removes them.** Since 7.0.0 the library never deletes a record: it
  ignores one past its `ExpiresAt`, and a revocation replaces it (#195). Only records with an `ExpiresAt` lapse, and
  a signed revocation writes none, so many stores need no cleanup. If yours does, run it outside of
  verification, as one statement that removes a row only if it is still lapsed. Do not read lapsed rows first and
  then delete them by key: a revocation written in between would be deleted, and the capability would verify again after
  the revoker was told `true`. If several verifiers share the store, leave a margin for the slowest clock. A 6.x
  verifier still deletes lapsed records that way. While one shares the store, write no records with an `ExpiresAt`.
  Delete the lapsed ones that are already there, and replace the others with records without a date.
- `DeleteAsync(key)` removes one row. The library does not call it. It is for your own tools, for example to take back a
  revocation that was made by mistake. The capability can verify again afterwards.
- Checking a capability only reads, so a verifier that takes no revocations can use a read-only replica. Mind its lag:
  a revocation counts there once it has been replicated. A verifier that takes revocations has to see the latest state,
  also what others wrote and deleted: if it finds a record that lasts in the delegator's scope, it writes nothing.
- Upgrading from 5.x: migrate each bare-id row to a record with `Scope = RevocationScope.Unscoped`
  and `Key = RevocationScope.Unscoped.KeyFor(capabilityId)`. Unscoped records apply to their id on
  every chain, so recorded revocations keep working; new signed revocations are always scoped.
  `examples/ZcapLd.RevocationEndpointsDemo/SqliteRevocationStore.cs` shows the schema and a
  one-time migration.

```csharp
public sealed class SqlRevocationStore : IRevocationStore
{
    public Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default)
        => Task.CompletedTask; // INSERT … ON CONFLICT (revocation_key) DO UPDATE, with record.Key, record.Scope.ToString(), …

    public Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<RevocationRecord>>([]); // SELECT … WHERE revocation_key IN (…), Scope = RevocationScope.Parse(row.scope)

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
        => Task.CompletedTask; // DELETE … WHERE revocation_key = key; for your own tools, the library does not call it

    // Not part of the interface. Run it on a schedule, with a cutoff an hour in the past, for example.
    public Task DeleteLapsedAsync(DateTime cutoff, CancellationToken cancellationToken = default)
        => Task.CompletedTask; // DELETE … WHERE expires_at <= cutoff, as one statement
}
```

The contract tests in `tests/ZcapLd.AspNetCore.Tests/RevocationStoreContractTests.cs` run against
the in-memory and SQLite stores; run them against yours. In the demo, `SqliteRevocationStore.DeleteLapsedAsync` and
`LapsedRevocationCleanup` show the cleanup.

ASP.NET adapter registration:

```csharp
builder.Services.AddZcapRevocationSupport<SqlRevocationStore>();
```

### Strategy C: Smart Contract / Oracle Bridge

Use a store implementation that calls your on-chain contract or oracle gateway:

```csharp
builder.Services.AddZcapRevocationSupport(sp =>
    new OnChainRevocationStore(/* contract client, signer, config */));
```

### Strategy D: Hybrid (Cache + Durable Store)

Implement `IRevocationStore` as a composite:

- Read-through cache for `GetAsync`, keyed by record key
- Durable write-through in `UpsertAsync` (the service reads the key back immediately, so the
  cache must not serve a stale miss for a key just written). Write the durable store first and let its errors through:
  the cache answers the read-back, so nothing else notices that the durable write was lost. If several instances have a
  cache, a write or a delete by one of them has to remove the entry from all
- Cleanup of lapsed records in the durable store, as in Strategy B; a cache entry must not outlive a write to its key

## 4. Revocation across verifier instances

Submit a signed revocation request and the capability's delegation chain to the
revocation endpoint of the verifier responsible for its invocation target. The POST
authenticates the signer and checks control of the capability or an ancestor before
recording revocation. An ancestor revocation invalidates descendant chains.
Retain revocation records until the affected capability expires. The signed path writes no retention date, so
its records are kept until you delete or replace them. For an operator record, leave
`RevocationRequest.ExpiresAt` null for the same result.

A delegated record covers every copy that its delegator signed under that id, and once the record is gone, a copy
that has not expired is accepted again. So if you set a date, choose one well after the `expires` of all those
copies, and do not write a dated record over one from the signed path, which it would replace.
`capability.ExpiresAt` describes one copy only, and is null when its `expires` is missing or cannot be read.

There is no status endpoint and no capability-specified policy oracle. Version 5 removed
the `ValidWhileTrue` model, HTTP handler and DI registrations (the old URI was not
signature-bound under the bundled context and could be redirected by a holder; SSRF
protections did not establish its integrity), and version 6 removes the anonymous status
GET, which the specification and the reference stack never defined.

All replicas that authorize the same target must consult authoritative revocation
state, through a shared `IRevocationStore` or an explicitly configured trusted
revocation service. Account for cache invalidation and fail-closed behavior during
store outages. Short expirations can bound exposure but do not provide immediate
revocation.

### Revocation scope

Records are keyed by the capability id **and** a scope (#158), as `bedrock-zcap-storage`
keys them by `(delegator, capability.id)`: a delegated capability under the delegator that
signed it (the DID of its delegation proof's verification method), a root as a root, and
migrated 5.x or operator records unscoped. A forged copy of an id under another chain is
signed by the forger and lands in the forger's scope, where no genuine chain looks, so
sharing a verifier or a store between root owners no longer lets one revoke the other's
capabilities. Verifiers that share a store must still agree on what each root id means and
resolve DIDs the same way. See [Revocation scope](../architecture.md#revocation-scope).

For delegation involving independently operated verifiers, the deployment must
agree on who owns revocation state and how updates reach every verifier. Neither
the endpoint model nor path/query attenuation discovers unknown verifiers or
automatically distributes revocations. Do not reintroduce arbitrary holder-supplied
URLs as trusted revocation policy.

## Operational Notes

- `VerificationService` checks revocation during proof, chain, and invocation verification, after
  each link's delegation proof verifies and under that proof's delegator.
- `RevocationService` ignores a revocation record past its `ExpiresAt` and never deletes one; see Strategy B.
- For production, implement authorization policy in your endpoint/service boundary to validate who is allowed to revoke.
- A signature can be checked only after its content is canonicalized, so anyone can make the revocation endpoint work.
  A revocation can search the capability twice and costs more than any other call. Set a body limit and a rate limit:
  see [the limits and measured times](../README.md#limit-requests-before-they-reach-the-verifier).
- The verifier reads the dates of a signed request again after the lookups, before it records anything. If the lookups
  took so long that the request is no longer fresh, or is past its own `expires`, the answer is `false` and nothing is
  recorded. Sign a new one.

### Security note — `reason`/`metadata` are signed but informational (6.0.0)

From 4.0.0 to 5.x, RDFC-1.0 dropped the `reason`/`metadata` you pass to `SignRevocationAsync` from
the signature, because no served context defined them. Since 6.0.0 the library canonicalizes every
revocation request under its own revocation context (`urn:zcap-dotnet:revocation-context:v1`), which
defines them and the `capabilityRevocation` purpose. Editing either one now invalidates the request.

They are still informational: they are recorded on the `RevocationRecord` for audit, and never
decide authorization. Authorization rests on the bound capability id (`capability`), the `revoke`
action (`capabilityAction`) and the revoker's identity, authenticated by key possession (`RevokedBy`
is the verification method that signed the request, never client-asserted). The `invocationTarget`
is signed and must match the request body, but it is not compared with the capability or the
verifier. Revocation requests signed by 5.x do not verify under 6.0, and vice versa.

Since 7.0.0, `metadata` counts towards the verifier's inspection limits. A request with more than about
65,500 entries cannot be signed, and `RevokeCapabilityAsync` returns `false` for it. Its entries and bytes also count
towards the work limit on canonicalization, but at a low rate and without the extra charge for values in an array,
because the metadata is one JSON literal. On its own it reaches that limit at more than 7 MB. The capability in the
request has a budget of its own.

### Security note — a signed request binds the id, not the copy (6.0.0)

A signed revocation request binds the capability id. It does not bind the capability object sent
with it, and it does not name a verifier. Records are written before the replay nonce is consumed,
so a failed store write can be retried with the same request.

While a request is fresh (until its `created` plus the verifier's `nonceWindow`, five minutes by default),
anyone who captured it can re-post it:

- **With another copy of the id.** That copy's scopes are recorded, and the answer is then `false`.
  For example, a co-signed capability revoked from a one-proof copy can also be revoked under its
  other signers.
- **To another verifier that trusts the chain.** That verifier records it too.

Neither reaches beyond the signer's authority: the verifier must trust the chain, and the signer
must be allowed to revoke on it, so a replay can only widen a revocation the signer could have made.
It never grants access. Binding the request to the copy is not planned
([#161](https://github.com/moisesja/zcap-dotnet/issues/161), closed as won't fix).

#### `true` is not proof of first use

`true`, and `200` from the endpoint, mean that the capability is revoked and recorded. They do not mean that this
request was used for the first time. A request that has returned `true` returns `false` when it is sent to this verifier
again, or to one that shares its nonce store, with one exception: it returns `true` again if its own write or its nonce
store call takes so long that the store has forgotten the first use by then. The verifier dates the end of that entry at
least a minute after the request's date stops being accepted, and the store applies it by its own clock. The record is
written before the nonce is used, and a slow store must not turn a recorded revocation into a failure. So do not count
revocations by this answer, and do not let it start something that must happen only once.

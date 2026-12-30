using FluentAssertions;
using Xunit;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// A revocation record past its <c>ExpiresAt</c> is ignored, and a check never deletes it (#195). A revocation can
/// replace the record while the check is running, and a delete by key would then remove the new one after the revoker
/// was told <c>true</c>. Only the store removes lapsed records, and only the exact record that it saw.
/// </summary>
public class LapsedRevocationRecordTests
{
    private readonly InMemoryDidProvider _did = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;
    private int _targets;

    public LapsedRevocationRecordTests()
    {
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
    }

    /// <summary>Lets something happen between a read and its return, and counts the deletes.</summary>
    private sealed class SlowStore : IRevocationStore
    {
        private readonly InMemoryRevocationStore _inner = new();
        public Func<Task>? DuringNextHit { get; set; }
        public bool ReadOnly { get; set; }
        public int Deletes { get; private set; }

        public Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default)
            => ReadOnly ? throw new NotSupportedException("read-only replica") : _inner.UpsertAsync(record, cancellationToken);

        public async Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
        {
            var found = await _inner.GetAsync(keys, cancellationToken);
            if (found.Count > 0 && DuringNextHit is { } meanwhile)
            {
                DuringNextHit = null;
                await meanwhile();
            }

            return found;
        }

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
        {
            Deletes++;
            return ReadOnly ? throw new NotSupportedException("read-only replica") : _inner.DeleteAsync(key, cancellationToken);
        }
    }

    /// <summary>Returns the given records for every lookup, in the given order.</summary>
    private sealed class FixedStore(params RevocationRecord[] records) : IRevocationStore
    {
        public Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<RevocationRecord>>(records.Where(record => keys.Contains(record.Key)).ToArray());
        public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed record Chain(Capability Parent, Capability Leaf, string Owner, string Middle, string Holder);

    private async Task<Chain> ChainAsync()
    {
        var (owner, middle, holder) = (_did.GenerateDidKey(), _did.GenerateDidKey(), _did.GenerateDidKey());
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(owner, $"https://lapsed.example/{++_targets}"));
        var parent = await _caps.DelegateCapabilityAsync(root, middle, new[] { "read" }, DateTime.UtcNow.AddDays(2));
        var leaf = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1));
        return new Chain(parent, leaf, owner, middle, holder);
    }

    private VerificationService Verifier(IRevocationService revocations)
        => new(_did, revocations, new InMemoryNonceStore(), relationshipResolver: _did, rootResolver: _did);

    private async Task<bool> RevokeAsync(VerificationService verifier, Capability capability, string by)
        => await verifier.RevokeCapabilityAsync(capability, await _signing.SignRevocationAsync(capability.Id, by, capability.InvocationTarget));

    private static RevocationRequest Request(string id, RevocationScope scope, TimeSpan? lifetime = null) => new()
    {
        CapabilityId = id, Scope = scope, RevokedBy = "did:example:operator",
        ExpiresAt = lifetime is null ? null : DateTime.UtcNow + lifetime
    };

    private static readonly TimeSpan Lapsed = TimeSpan.FromHours(-2);

    public static TheoryData<string> Paths => new() { "chain", "proof", "envelope", "document", "revocation of the leaf" };

    /// <summary>True when the path accepted the leaf, or, for a revocation, when it was carried out.</summary>
    private async Task<bool> RunAsync(string path, VerificationService verifier, Chain chain)
    {
        switch (path)
        {
            case "chain": return (await verifier.VerifyCapabilityChainDetailedAsync(chain.Leaf)).IsValid;
            case "proof": return (await verifier.VerifyCapabilityProofDetailedAsync(chain.Leaf)).IsValid;
            case "envelope":
                var envelope = _caps.CreateInvocation(chain.Leaf, "read");
                envelope.Proof = await _signing.SignInvocationAsync(envelope, chain.Holder);
                return (await verifier.VerifyInvocationDetailedAsync(envelope, chain.Leaf)).IsValid;
            case "document":
                var document = await _signing.SignCapabilityInvocationAsync(
                    InvocationCapability.FromCapability(chain.Leaf), "read", chain.Leaf.InvocationTarget, chain.Holder);
                return (await verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", [chain.Leaf.InvocationTarget])).IsValid;
            case "revocation of the leaf": return await RevokeAsync(verifier, chain.Leaf, chain.Middle);
            default: throw new ArgumentOutOfRangeException(nameof(path), path, null);
        }
    }

    [Theory(DisplayName = "A revocation written while a check reads the lapsed record that it replaces is kept")]
    [MemberData(nameof(Paths))]
    public async Task RevocationDuringACheck_IsKept(string path)
    {
        var chain = await ChainAsync();
        var store = new SlowStore();
        var service = new RevocationService(store);
        var verifier = Verifier(service);
        await service.RevokeAsync(Request(chain.Parent.Id, RevocationScope.Delegated(chain.Owner), Lapsed));
        var revoked = false;
        store.DuringNextHit = async () => revoked = await RevokeAsync(verifier, chain.Parent, chain.Owner);

        await RunAsync(path, verifier, chain);

        store.DuringNextHit.Should().BeNull("the check has to read the lapsed record");
        revoked.Should().BeTrue();
        (await verifier.VerifyCapabilityChainDetailedAsync(chain.Parent)).Outcome.Should().Be(VerificationOutcome.Revoked);
        (await verifier.VerifyCapabilityChainDetailedAsync(chain.Leaf)).Outcome.Should().Be(VerificationOutcome.Revoked);
        store.Deletes.Should().Be(0);
    }

    [Theory(DisplayName = "The same holds for the lookups of the service, for each scope")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RevocationDuringALookup_IsKept(bool unscoped)
    {
        const string id = "urn:uuid:lookup";
        var scope = RevocationScope.Delegated("did:example:alice");
        var recorded = unscoped ? RevocationScope.Unscoped : scope;
        foreach (var lookup in new Func<RevocationService, Task>[]
                 {
                     service => service.IsRevokedAsync(id, scope),
                     service => service.GetRevocationAsync(id, scope),
                     service => service.FindRevocationAsync([new RevocationLookup("urn:uuid:other", scope), new RevocationLookup(id, scope)]),
                     service => service.RevokeAsync(Request(id, recorded, Lapsed)), // its own read-back
                 })
        {
            var store = new SlowStore();
            var service = new RevocationService(store);
            await service.RevokeAsync(Request(id, recorded, Lapsed));
            store.DuringNextHit = () => service.RevokeAsync(Request(id, recorded));

            await lookup(service);

            store.DuringNextHit.Should().BeNull();
            (await service.IsRevokedAsync(id, scope)).Should().BeTrue();
            store.Deletes.Should().Be(0);
        }
    }

    [Theory(DisplayName = "A read-only store is enough to check a capability, also past a lapsed record")]
    [InlineData("chain")]
    [InlineData("proof")]
    [InlineData("envelope")]
    [InlineData("document")]
    public async Task ReadOnlyStore_IsEnoughToVerify(string path)
    {
        var chain = await ChainAsync();
        var store = new SlowStore();
        var service = new RevocationService(store);
        await service.RevokeAsync(Request(chain.Parent.Id, RevocationScope.Delegated(chain.Owner), Lapsed));
        await service.RevokeAsync(Request(chain.Leaf.Id, RevocationScope.Unscoped, Lapsed));
        store.ReadOnly = true;

        (await RunAsync(path, Verifier(service), chain)).Should().BeTrue();

        store.ReadOnly = false;
        await service.RevokeAsync(Request(chain.Parent.Id, RevocationScope.Delegated(chain.Owner)));
        store.ReadOnly = true;
        (await RunAsync(path, Verifier(service), chain)).Should().BeFalse();
    }

    [Fact(DisplayName = "A revocation replaces the lapsed record of its scope, and lasts")]
    public async Task RevocationOverALapsedRecord_ReplacesIt()
    {
        var chain = await ChainAsync();
        var store = new SlowStore();
        var service = new RevocationService(store);
        var verifier = Verifier(service);
        var scope = RevocationScope.Delegated(chain.Middle);
        await service.RevokeAsync(Request(chain.Leaf.Id, scope, Lapsed));
        (await verifier.VerifyCapabilityChainDetailedAsync(chain.Leaf)).Outcome.Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(verifier, chain.Leaf, chain.Middle)).Should().BeTrue();

        var record = (await store.GetAsync([scope.KeyFor(chain.Leaf.Id)])).Should().ContainSingle().Subject;
        record.ExpiresAt.Should().BeNull();
        record.RevokedBy.Should().Be(chain.Middle);
        (await verifier.VerifyCapabilityChainDetailedAsync(chain.Leaf)).Outcome.Should().Be(VerificationOutcome.Revoked);
    }

    [Fact(DisplayName = "A lapsed record hides no record that counts, whatever its scope, its place or the order of the lookups")]
    public async Task LapsedRecord_HidesNoOther()
    {
        const string id = "urn:uuid:several";
        var alice = RevocationScope.Delegated("did:example:alice");
        var bob = RevocationScope.Delegated("did:example:bob");
        RevocationRecord Record(RevocationScope scope, TimeSpan? lifetime, string reason) => new()
        {
            CapabilityId = id, Scope = scope, RevokedBy = "did:example:operator", RevokedAt = DateTime.UtcNow, Reason = reason,
            ExpiresAt = lifetime is null ? null : DateTime.UtcNow + lifetime
        };

        RevocationScope[] scopes = [alice, bob, RevocationScope.Unscoped];
        foreach (var counts in scopes)
        {
            foreach (var lifetime in new TimeSpan?[] { null, TimeSpan.FromHours(1) })
            {
                // The last store returns two records for one key, which none should do. The one that counts still wins.
                RevocationRecord[] lapsed = [.. scopes.Where(scope => scope != counts).Select(scope => Record(scope, Lapsed, "lapsed"))];
                var live = Record(counts, lifetime, "counts");
                foreach (var records in new RevocationRecord[][]
                         {
                             [live, .. lapsed], [.. lapsed, live], [live, .. lapsed, Record(counts, Lapsed, "lapsed")],
                             [Record(counts, Lapsed, "lapsed"), .. lapsed, live]
                         })
                {
                    foreach (var lookups in new RevocationLookup[][] { [new(id, alice), new(id, bob)], [new(id, bob), new(id, alice)] })
                    {
                        (await new RevocationService(new FixedStore(records)).FindRevocationAsync(lookups))!.Reason.Should().Be("counts");
                    }
                }
            }
        }

        (await new RevocationService(new FixedStore([.. scopes.Select(scope => Record(scope, Lapsed, "lapsed"))]))
            .FindRevocationAsync([new(id, alice), new(id, bob)])).Should().BeNull();
    }

    [Theory(DisplayName = "The first revoked lookup is reported, whatever the order of the store")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FirstRevokedLookup_IsReported(bool reversed)
    {
        RevocationRecord[] records = [Entry("urn:uuid:one", DateTime.UtcNow, null), Entry("urn:uuid:two", DateTime.UtcNow, null)];
        var service = new RevocationService(new FixedStore(reversed ? [records[1], records[0]] : records));

        (await service.FindRevocationAsync([new("urn:uuid:none", RevocationScope.Root), new("urn:uuid:one", RevocationScope.Root),
            new("urn:uuid:two", RevocationScope.Root)]))!.CapabilityId.Should().Be("urn:uuid:one");
    }

    // ─────────────────── the in-memory store ───────────────────

    private static RevocationRecord Entry(string id, DateTime revokedAt, DateTime? expiresAt) => new()
    {
        CapabilityId = id, Scope = RevocationScope.Root, RevokedBy = "did:example:operator", RevokedAt = revokedAt, ExpiresAt = expiresAt
    };

    private static async Task<bool> HoldsAsync(InMemoryRevocationStore store, RevocationRecord record)
        => (await store.GetAsync([record.Key])).Count == 1;

    [Fact(DisplayName = "The in-memory store drops lapsed records as it is written to, and no other")]
    public async Task InMemoryStore_DropsLapsedRecords()
    {
        var store = new InMemoryRevocationStore();
        var now = DateTime.UtcNow;
        var lapsed = Entry("urn:uuid:lapsed", now, now.AddMinutes(-1));
        var live = Entry("urn:uuid:live", now, now.AddMinutes(5));
        var permanent = Entry("urn:uuid:permanent", now, null);
        foreach (var record in new[] { lapsed, live, permanent })
            await store.UpsertAsync(record);

        (await HoldsAsync(store, lapsed)).Should().BeTrue("a read removes nothing");
        for (var i = 0; i < 100; i++)
            await store.UpsertAsync(Entry($"urn:uuid:write-{i}", now, null));

        (await HoldsAsync(store, lapsed)).Should().BeFalse();
        (await HoldsAsync(store, live)).Should().BeTrue();
        (await HoldsAsync(store, permanent)).Should().BeTrue();
    }

    [Theory(DisplayName = "It keeps a record that still counts by the clock of the service or by its own")]
    [InlineData(-3)]
    [InlineData(3)]
    public async Task InMemoryStore_FollowsTheSlowerClock(int hours)
    {
        var store = new InMemoryRevocationStore();
        var now = DateTime.UtcNow;
        var record = Entry("urn:uuid:between", now, now.AddHours(hours / 3)); // between the two clocks
        await store.UpsertAsync(record);

        for (var i = 0; i < 200; i++)
            await store.UpsertAsync(Entry($"urn:uuid:write-{i}", now.AddHours(hours), null));

        (await HoldsAsync(store, record)).Should().BeTrue();
    }

    [Fact(DisplayName = "Its cleanup never removes a revocation that replaces a lapsed record at the same moment")]
    public async Task InMemoryStore_CleanupKeepsConcurrentRevocations()
    {
        var store = new InMemoryRevocationStore();
        var now = DateTime.UtcNow;
        using var done = new CancellationTokenSource();
        var writers = Enumerable.Range(0, 4).Select(writer => Task.Run(async () =>
        {
            // Rewriting a few records keeps the store small, so that cleanup runs often and quickly.
            for (var i = 0; !done.IsCancellationRequested; i++)
                await store.UpsertAsync(Entry($"urn:uuid:noise-{writer}-{i % 8}", now, null));
        })).ToArray();

        var lost = 0;
        await Task.WhenAll(Enumerable.Range(0, 4).Select(revoker => Task.Run(async () =>
        {
            for (var i = 0; i < 50_000; i++)
            {
                var id = $"urn:uuid:replaced-{revoker}-{i % 16}";
                await store.UpsertAsync(Entry(id, now, now.AddMinutes(-1)));
                var revocation = Entry(id, now, null);
                await store.UpsertAsync(revocation);
                if (!await HoldsAsync(store, revocation))
                    Interlocked.Increment(ref lost);
            }
        })));
        await done.CancelAsync();
        await Task.WhenAll(writers);

        lost.Should().Be(0);
    }
}

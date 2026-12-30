using FluentAssertions;
using Xunit;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;

namespace ZcapLd.Core.Tests.Services;

public class RevocationServiceTests
{
    private static readonly RevocationScope Alice = RevocationScope.Delegated("did:key:z6MkAlice");
    private static readonly RevocationScope Mallory = RevocationScope.Delegated("did:key:z6MkMallory");

    [Fact]
    public async Task RevokeAsync_ShouldPersistRevocationRecordUnderItsKey()
    {
        // Arrange
        var store = new InMemoryRevocationStore();
        var service = new RevocationService(store);
        var request = new RevocationRequest
        {
            CapabilityId = "urn:uuid:abc-123",
            Scope = Alice,
            RootCapabilityId = "urn:zcap:root:https%3A%2F%2Fexample.com%2Fresource",
            RevokedBy = "did:key:z6MkRevoker",
            ExpiresAt = DateTime.UtcNow.AddDays(3),
            Reason = "Compromised key",
            Metadata = new Dictionary<string, string>
            {
                ["source"] = "security-monitor"
            }
        };

        // Act
        var record = await service.RevokeAsync(request);
        var persisted = await store.GetAsync([record.Key]);

        // Assert
        record.CapabilityId.Should().Be(request.CapabilityId);
        record.Scope.Should().Be(Alice);
        record.Key.Should().Be(Alice.KeyFor(request.CapabilityId));
        record.RootCapabilityId.Should().Be(request.RootCapabilityId);
        record.RevokedBy.Should().Be(request.RevokedBy);
        record.Reason.Should().Be(request.Reason);
        record.Metadata.Should().NotBeNull();
        record.Metadata!["source"].Should().Be("security-monitor");
        persisted.Should().ContainSingle().Which.RevokedAt.Should().BeCloseTo(DateTime.UtcNow, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task RevokeAsync_RequiresAScope()
    {
        var service = new RevocationService(new InMemoryRevocationStore());

        var act = () => service.RevokeAsync(new RevocationRequest
        {
            CapabilityId = "urn:uuid:no-scope", Scope = null!, RevokedBy = "did:key:z6MkRevoker"
        });

        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task IsRevokedAsync_ExpiredRecord_ShouldReturnFalseAndDeleteNothing()
    {
        // Arrange
        var store = new InMemoryRevocationStore();
        var service = new RevocationService(store);
        var capabilityId = "urn:uuid:expired-zcap";
        await service.RevokeAsync(new RevocationRequest
        {
            CapabilityId = capabilityId, Scope = Alice, RevokedBy = "did:key:z6MkAlice"
        });
        await service.RevokeAsync(new RevocationRequest
        {
            CapabilityId = capabilityId, Scope = Mallory, RevokedBy = "did:key:z6MkMallory",
            ExpiresAt = DateTime.UtcNow.AddSeconds(-1)
        });

        // Act
        var isRevoked = await service.IsRevokedAsync(capabilityId, Mallory);

        // Assert: a check only ignores the lapsed record (#195), and it says nothing about Alice's record
        // for the same id (#158).
        isRevoked.Should().BeFalse();
        (await store.GetAsync([Mallory.KeyFor(capabilityId)])).Should().ContainSingle();
        (await store.GetAsync([Alice.KeyFor(capabilityId)])).Should().ContainSingle();
        (await service.IsRevokedAsync(capabilityId, Alice)).Should().BeTrue();
    }

    [Fact]
    public async Task IsRevokedAsync_UnknownCapability_ShouldReturnFalse()
    {
        var service = new RevocationService(new InMemoryRevocationStore());

        (await service.IsRevokedAsync("urn:uuid:missing", Alice)).Should().BeFalse();
        (await service.IsRevokedAsync("urn:uuid:missing", RevocationScope.Root)).Should().BeFalse();
        (await service.IsRevokedAsync("urn:uuid:missing", RevocationScope.Unscoped)).Should().BeFalse();
    }

    [Fact]
    public async Task Scopes_IsolateRecordsForTheSameId()
    {
        var service = new RevocationService(new InMemoryRevocationStore());
        const string id = "urn:uuid:shared-id";
        await service.RevokeAsync(new RevocationRequest { CapabilityId = id, Scope = Mallory, RevokedBy = "did:key:z6MkMallory" });

        (await service.IsRevokedAsync(id, Mallory)).Should().BeTrue();
        (await service.IsRevokedAsync(id, Alice)).Should().BeFalse(
            "a record in Mallory's scope says nothing about a capability Alice delegated");
        (await service.IsRevokedAsync(id, RevocationScope.Root)).Should().BeFalse();
        (await service.IsRevokedAsync(id, RevocationScope.Unscoped)).Should().BeFalse();
    }

    [Fact]
    public async Task UnscopedRecord_AppliesInEveryScope()
    {
        var service = new RevocationService(new InMemoryRevocationStore());
        const string id = "urn:uuid:legacy-id";
        await service.RevokeAsync(new RevocationRequest
        {
            CapabilityId = id, Scope = RevocationScope.Unscoped, RevokedBy = "did:key:z6MkOperator"
        });

        (await service.IsRevokedAsync(id, Alice)).Should().BeTrue();
        (await service.IsRevokedAsync(id, RevocationScope.Root)).Should().BeTrue();
        (await service.IsRevokedAsync(id, RevocationScope.Unscoped)).Should().BeTrue();
    }

    [Fact]
    public async Task FindRevocationAsync_ReturnsTheFirstRevokedLookupInOrder()
    {
        var service = new RevocationService(new InMemoryRevocationStore());
        await service.RevokeAsync(new RevocationRequest { CapabilityId = "urn:uuid:second", Scope = Alice, RevokedBy = "did:key:z6MkAlice" });
        await service.RevokeAsync(new RevocationRequest
        {
            CapabilityId = "urn:uuid:third", Scope = RevocationScope.Unscoped, RevokedBy = "did:key:z6MkOperator"
        });

        var found = await service.FindRevocationAsync(
        [
            new RevocationLookup("urn:uuid:first", RevocationScope.Root),
            new RevocationLookup("urn:uuid:second", Alice),
            new RevocationLookup("urn:uuid:third", Mallory),
        ]);

        found.Should().NotBeNull();
        found!.CapabilityId.Should().Be("urn:uuid:second");

        var viaUnscoped = await service.FindRevocationAsync(
        [
            new RevocationLookup("urn:uuid:second", Mallory),
            new RevocationLookup("urn:uuid:third", Mallory),
        ]);
        viaUnscoped!.CapabilityId.Should().Be("urn:uuid:third", "the unscoped record is honoured under any scope");

        (await service.FindRevocationAsync([new RevocationLookup("urn:uuid:first", Alice)])).Should().BeNull();
        (await service.FindRevocationAsync([])).Should().BeNull();
    }

    [Fact]
    public async Task FindRevocationAsync_StoreReturningAnUnrequestedRecord_FailsClosed()
    {
        // A store that ignores the key and answers by capability id would turn Mallory's record into a
        // global one. The service refuses a record it did not ask for instead of treating it as a match.
        var store = new ByCapabilityIdStore();
        var service = new RevocationService(store);
        await store.UpsertAsync(new RevocationRecord
        {
            CapabilityId = "urn:uuid:x", Scope = Mallory, RevokedBy = "did:key:z6MkMallory", RevokedAt = DateTime.UtcNow
        });

        var act = () => service.IsRevokedAsync("urn:uuid:x", Alice);

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task RevokeAsync_StoreDroppingTheScope_FailsClosed()
    {
        // The record is read back under its key after the write; a backend without a scope column
        // cannot return it there, so the write is reported as failed rather than silently widened.
        var service = new RevocationService(new ScopeDroppingStore());

        var act = () => service.RevokeAsync(new RevocationRequest
        {
            CapabilityId = "urn:uuid:x", Scope = Alice, RevokedBy = "did:key:z6MkAlice"
        });

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    // Seconds from now until the record that was asked for, and the one that reads back, lapse; null: never.
    // The store may round a date by up to a second, but "never" is not a date.
    [Theory]
    [InlineData(null, null, true)]
    [InlineData(null, -3600.0, false)]
    [InlineData(null, 3600.0, false)]
    [InlineData(null, 1e9, false)]
    [InlineData(3600.0, null, true)]
    [InlineData(3600.0, 3600.0, true)]
    [InlineData(3600.0, 7200.0, true)]
    [InlineData(3600.0, 3599.0, true)]
    [InlineData(3600.0, 3598.9, false)]
    [InlineData(3600.0, 1800.0, false)]
    [InlineData(3600.0, -1.0, false)]
    [InlineData(-3600.0, -3600.0, true)]
    [InlineData(-3600.0, -7200.0, false)]
    public async Task RevokeAsync_ConfirmsOnlyARecordThatLastsAsLongAsAsked(double? asked, double? stored, bool confirmed)
    {
        var now = DateTime.UtcNow;
        DateTime? In(double? seconds) => seconds is { } value ? now.AddSeconds(value) : null;
        var act = () => new RevocationService(new AnswersWithStore { ExpiresAt = In(stored) }).RevokeAsync(new RevocationRequest
        {
            CapabilityId = "urn:uuid:lifetime", Scope = Alice, RevokedBy = "did:key:z6MkAlice", ExpiresAt = In(asked)
        });

        if (confirmed)
            await act.Should().NotThrowAsync();
        else
            await act.Should().ThrowAsync<InvalidOperationException>();
    }

    [Theory]
    [InlineData(TimeSpan.TicksPerMicrosecond, true)]
    [InlineData(TimeSpan.TicksPerMillisecond, true)]
    [InlineData(TimeSpan.TicksPerSecond, true)]
    [InlineData(TimeSpan.TicksPerMinute, false)]
    public async Task RevokeAsync_AcceptsAStoreThatRoundsADate(long precision, bool accepted)
    {
        var service = new RevocationService(new AnswersWithStore { Change = date => date.AddTicks(-(date.Ticks % precision)) });
        var expiresAt = new DateTime(2099, 1, 1, 0, 0, 59, DateTimeKind.Utc).AddTicks(TimeSpan.TicksPerSecond - 1);
        Task<RevocationRecord> Revoke(DateTime? date) => service.RevokeAsync(
            new RevocationRequest { CapabilityId = "urn:uuid:rounded", Scope = Alice, RevokedBy = "did:key:z6MkAlice", ExpiresAt = date });

        if (accepted)
            (await Revoke(expiresAt)).ExpiresAt.Should().Be(expiresAt);
        else
            await FluentActions.Awaiting(() => Revoke(expiresAt)).Should().ThrowAsync<InvalidOperationException>();
        (await Revoke(null)).ExpiresAt.Should().BeNull();
    }

    [Fact]
    public async Task RevokeAsync_OfTwoConcurrentWrites_TheOneReplacedByAShorterRecordFails_AndSucceedsOnRetry()
    {
        var store = new AnswersWithStore();
        var service = new RevocationService(store);
        RevocationRequest Asked(DateTime? expiresAt) => new()
        {
            CapabilityId = "urn:uuid:concurrent", Scope = Alice, RevokedBy = "did:key:z6MkAlice", ExpiresAt = expiresAt
        };
        store.AfterNextWrite = () => service.RevokeAsync(Asked(DateTime.UtcNow.AddMinutes(5)));

        await FluentActions.Awaiting(() => service.RevokeAsync(Asked(null))).Should().ThrowAsync<InvalidOperationException>();
        await service.RevokeAsync(Asked(null));
        (await service.GetRevocationAsync("urn:uuid:concurrent", Alice))!.ExpiresAt.Should().BeNull();

        store.AfterNextWrite = () => service.RevokeAsync(Asked(null));
        await FluentActions.Awaiting(() => service.RevokeAsync(Asked(DateTime.UtcNow.AddMinutes(5)))).Should()
            .NotThrowAsync("the record that replaced it lasts longer");
        (await service.GetRevocationAsync("urn:uuid:concurrent", Alice))!.ExpiresAt.Should().BeNull();
    }

    /// <summary>Returns every record with a fixed date, or with its own after a change.</summary>
    internal sealed class AnswersWithStore : IRevocationStore
    {
        private DateTime? _expiresAt;
        private bool _overrides;

        public InMemoryRevocationStore Inner { get; init; } = new();
        public DateTime? ExpiresAt { get => _expiresAt; init => (_expiresAt, _overrides) = (value, true); }
        public Func<DateTime, DateTime> Change { get; init; } = date => date;
        public Func<Task>? AfterNextWrite { get; set; }

        public async Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default)
        {
            await Inner.UpsertAsync(record, cancellationToken);
            if (AfterNextWrite is { } meanwhile)
            {
                AfterNextWrite = null;
                await meanwhile();
            }
        }

        public async Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
            => (await Inner.GetAsync(keys, cancellationToken)).Select(record => record with
            {
                ExpiresAt = _overrides ? _expiresAt : record.ExpiresAt is { } date ? Change(date) : null
            }).ToArray();

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    /// <summary>Keys by bare capability id, as a 5.x backend did.</summary>
    private sealed class ByCapabilityIdStore : IRevocationStore
    {
        private readonly Dictionary<string, RevocationRecord> _records = new(StringComparer.Ordinal);

        public Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default)
        {
            _records[record.CapabilityId] = record;
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<RevocationRecord>>(_records.Values.ToList());

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    /// <summary>Persists every record as unscoped, as a backend without a scope column would.</summary>
    private sealed class ScopeDroppingStore : IRevocationStore
    {
        private readonly InMemoryRevocationStore _inner = new();

        public Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default)
            => _inner.UpsertAsync(record with { Scope = RevocationScope.Unscoped }, cancellationToken);

        public Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
            => _inner.GetAsync(keys, cancellationToken);

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => _inner.DeleteAsync(key, cancellationToken);
    }
}

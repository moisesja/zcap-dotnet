using FluentAssertions;
using Xunit;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// A comparison of two <see cref="DateTime"/> values ignores their <see cref="DateTime.Kind"/>. An operator west of UTC
/// who wrote <c>DateTime.Now.AddHours(2)</c> was given a record that had lapsed already, so the capability still verified
/// (#195). The date of a record means the same instant whatever its kind, in a request and from a store; without a
/// kind it is UTC.
/// </summary>
[Collection(LocalTimeZone.Collection)]
public class RevocationDateKindTests
{
    private readonly InMemoryDidProvider _dids = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;
    private readonly InMemoryRootCapabilityResolver _roots = new();

    public RevocationDateKindTests()
    {
        _signing = new SigningService(_dids, _dids);
        _caps = new CapabilityService(_signing);
    }

    public static TheoryData<string, int, DateTimeKind> ZonesAndKinds()
    {
        var data = new TheoryData<string, int, DateTimeKind>();
        foreach (var (zone, offset) in new[] { ("America/New_York", -5), ("Asia/Tokyo", 9), ("Etc/UTC", 0) })
            foreach (var kind in Enum.GetValues<DateTimeKind>())
                data.Add(zone, offset, kind);
        return data;
    }

    private static DateTime As(DateTimeKind kind, DateTime utc)
        => kind == DateTimeKind.Local ? utc.ToLocalTime() : DateTime.SpecifyKind(utc, kind);

    private static RevocationRequest Request(string id, RevocationScope scope, DateTime? expiresAt)
        => new() { CapabilityId = id, Scope = scope, RevokedBy = "did:example:operator", ExpiresAt = expiresAt };

    private VerificationService NewVerifier(IRevocationService revocations)
        => new(_dids, revocations, new InMemoryNonceStore(), relationshipResolver: _dids, rootResolver: _roots);

    private async Task<(Capability Capability, string Delegator)> DelegateAsync()
    {
        var alice = _dids.GenerateDidKey();
        var root = _roots.Register(await _caps.CreateRootCapabilityAsync(alice, $"https://example.com/{Guid.NewGuid()}"));
        return (await _caps.DelegateCapabilityAsync(root, _dids.GenerateDidKey(), ["read"], DateTime.UtcNow.AddDays(1)), alice);
    }

    [Theory(DisplayName = "An operator's record lapses when its date says, whatever the kind of the date and the local time zone")]
    [MemberData(nameof(ZonesAndKinds))]
    public async Task RequestedDate(string zone, int offset, DateTimeKind kind)
    {
        using var _ = new LocalTimeZone(zone, offset);
        var store = new InMemoryRevocationStore();
        var service = new RevocationService(store);
        var verifier = NewVerifier(service);
        foreach (var (minutes, outcome) in new[] { (2, VerificationOutcome.Revoked), (-2, VerificationOutcome.Valid) })
        {
            var (capability, delegator) = await DelegateAsync();
            var (scope, date) = (RevocationScope.Delegated(delegator), DateTime.UtcNow.AddMinutes(minutes));

            var returned = await service.RevokeAsync(Request(capability.Id, scope, As(kind, date)));

            (await verifier.VerifyCapabilityChainDetailedAsync(capability)).Outcome.Should().Be(outcome);
            var stored = (await store.GetAsync([scope.KeyFor(capability.Id)])).Single();
            foreach (var record in new[] { returned, stored })
            {
                record.ExpiresAt.Should().Be(date);
                record.ExpiresAt!.Value.Kind.Should().Be(DateTimeKind.Utc, "a store is always given UTC");
            }
        }
    }

    [Theory(DisplayName = "A store may return the date with another kind")]
    [MemberData(nameof(ZonesAndKinds))]
    public async Task ReturnedDate(string zone, int offset, DateTimeKind kind)
    {
        using var _ = new LocalTimeZone(zone, offset);
        var inner = new InMemoryRevocationStore();
        var service = new RevocationService(new RevocationServiceTests.AnswersWithStore { Inner = inner, Change = date => As(kind, date) });
        foreach (var (id, minutes) in new[] { ("urn:uuid:live", 2), ("urn:uuid:lapsed", -2) })
        {
            await service.RevokeAsync(Request(id, RevocationScope.Unscoped, DateTime.UtcNow.AddMinutes(minutes)));
            (await service.IsRevokedAsync(id, RevocationScope.Root)).Should().Be(minutes > 0);
        }

        await service.RevokeAsync(Request("urn:uuid:end-of-time", RevocationScope.Unscoped, DateTime.MaxValue));
        (await service.IsRevokedAsync("urn:uuid:end-of-time", RevocationScope.Root)).Should().BeTrue();

        var shortening = new RevocationService(new RevocationServiceTests.AnswersWithStore { Change = date => As(kind, date.AddMinutes(-1)) });
        await FluentActions.Awaiting(() => shortening.RevokeAsync(Request("urn:uuid:shortened", RevocationScope.Unscoped, DateTime.UtcNow.AddDays(1))))
            .Should().ThrowAsync<InvalidOperationException>("the record that reads back lapses a minute early");
    }

    [Theory(DisplayName = "A signed revocation replaces an operator's record only if that one lapses before the capability")]
    [MemberData(nameof(ZonesAndKinds))]
    public async Task ComparedWithTheCapability(string zone, int offset, DateTimeKind kind)
    {
        using var _ = new LocalTimeZone(zone, offset);
        var service = new RevocationService(new RevocationServiceTests.AnswersWithStore { Change = date => As(kind, date) });
        var verifier = NewVerifier(service);
        foreach (var minutes in new[] { 0, -1 })
        {
            var (capability, delegator) = await DelegateAsync();
            var scope = RevocationScope.Delegated(delegator);
            await service.RevokeAsync(Request(capability.Id, scope, capability.ExpiresAt!.Value.AddMinutes(minutes)));

            (await verifier.RevokeCapabilityAsync(
                capability, await _signing.SignRevocationAsync(capability.Id, delegator, capability.InvocationTarget))).Should().BeTrue();

            (await service.GetRevocationAsync(capability.Id, scope))!.RevokedBy.Should().Be(minutes == 0 ? "did:example:operator" : delegator);
        }
    }

    [Theory(DisplayName = "The in-memory store removes only what has lapsed, also when it is used without the service")]
    [MemberData(nameof(ZonesAndKinds))]
    public async Task InMemoryCleanup(string zone, int offset, DateTimeKind kind)
    {
        using var _ = new LocalTimeZone(zone, offset);
        RevocationRecord Record(string id, int? minutes) => new()
        {
            CapabilityId = id, Scope = RevocationScope.Unscoped, RevokedBy = "did:example:operator", RevokedAt = As(kind, DateTime.UtcNow),
            ExpiresAt = minutes is { } value ? As(kind, DateTime.UtcNow.AddMinutes(value)) : null
        };
        var store = new InMemoryRevocationStore();
        await store.UpsertAsync(Record("urn:uuid:lapsed", -2));
        await store.UpsertAsync(Record("urn:uuid:live", 2));

        for (var i = 0; i < 100; i++)
            await store.UpsertAsync(Record($"urn:uuid:write-{i}", null));

        (await store.GetAsync([RevocationScope.Unscoped.KeyFor("urn:uuid:lapsed"), RevocationScope.Unscoped.KeyFor("urn:uuid:live")]))
            .Should().ContainSingle().Which.CapabilityId.Should().Be("urn:uuid:live");
    }
}

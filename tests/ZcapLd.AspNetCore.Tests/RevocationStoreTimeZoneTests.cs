using FluentAssertions;
using Microsoft.Data.Sqlite;
using Xunit;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;
using ZcapLd.RevocationEndpointsDemo;

namespace ZcapLd.AspNetCore.Tests;

/// <summary>
/// A store that writes dates as text converts them, and reads one without a kind as local time. The service gives it
/// UTC only, so a record lapses, and is cleaned up, at the same instant in every local time zone (#195).
/// </summary>
[Collection(LocalTimeZone.Collection)]
public sealed class RevocationStoreTimeZoneTests : IDisposable
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"zcap-revocation-{Guid.NewGuid():N}.db");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        foreach (var suffix in new[] { "", "-wal", "-shm", "-journal" })
        {
            File.Delete(_dbPath + suffix);
        }
    }

    [Theory]
    [InlineData("America/New_York", -5)]
    [InlineData("Asia/Tokyo", 9)]
    [InlineData("Etc/UTC", 0)]
    public async Task Sqlite_ARecordLapsesAtTheRequestedInstant(string zone, int offset)
    {
        using var _ = new LocalTimeZone(zone, offset);
        var store = new SqliteRevocationStore($"Data Source={_dbPath}");
        var service = new RevocationService(store);
        foreach (var kind in Enum.GetValues<DateTimeKind>())
        {
            foreach (var minutes in new[] { 2, -2 })
            {
                var date = DateTime.UtcNow.AddMinutes(minutes);
                var id = $"urn:uuid:{kind}-{minutes}";
                await service.RevokeAsync(new RevocationRequest
                {
                    CapabilityId = id, Scope = RevocationScope.Unscoped, RevokedBy = "did:example:operator",
                    ExpiresAt = kind == DateTimeKind.Local ? date.ToLocalTime() : DateTime.SpecifyKind(date, kind)
                });

                (await service.IsRevokedAsync(id, RevocationScope.Root)).Should().Be(minutes > 0, $"{kind}, {minutes} minutes from now");
                (await store.GetAsync([RevocationScope.Unscoped.KeyFor(id)])).Should().ContainSingle().Which.ExpiresAt.Should().Be(date);
            }

            (await store.DeleteLapsedAsync(DateTime.UtcNow)).Should().Be(1, $"{kind}");
            (await service.IsRevokedAsync($"urn:uuid:{kind}-2", RevocationScope.Root)).Should().BeTrue();
        }
    }

    [Theory]
    [InlineData("America/New_York", -5)]
    [InlineData("Asia/Tokyo", 9)]
    [InlineData("Etc/UTC", 0)]
    public async Task Sqlite_TakesADateWithoutAKindAsUtc(string zone, int offset)
    {
        using var _ = new LocalTimeZone(zone, offset);
        var connectionString = $"Data Source={_dbPath}";
        var date = new DateTime(2099, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var withoutKind = DateTime.SpecifyKind(date, DateTimeKind.Unspecified);
        var store = new SqliteRevocationStore(connectionString);
        await store.UpsertAsync(new RevocationRecord
        {
            CapabilityId = "urn:uuid:direct", Scope = RevocationScope.Unscoped, RevokedBy = "did:example:operator",
            RevokedAt = withoutKind, ExpiresAt = withoutKind
        });
        await using (var connection = new SqliteConnection(connectionString))
        {
            await connection.OpenAsync();
            await using var create = connection.CreateCommand();
            create.CommandText = """
                CREATE TABLE revocation_registry
                (
                    capability_id TEXT PRIMARY KEY, root_capability_id TEXT NULL, revoked_by TEXT NOT NULL,
                    revoked_at TEXT NOT NULL, expires_at TEXT NULL, reason TEXT NULL, metadata_json TEXT NULL
                );
                INSERT INTO revocation_registry VALUES
                    ('urn:uuid:migrated', NULL, 'did:key:z6MkOwner', '2099-01-01 00:00:00', '2099-01-01 00:00:00', NULL, NULL);
                """;
            await create.ExecuteNonQueryAsync();
        }

        store = new SqliteRevocationStore(connectionString);

        foreach (var id in new[] { "urn:uuid:direct", "urn:uuid:migrated" })
        {
            var stored = (await store.GetAsync([RevocationScope.Unscoped.KeyFor(id)])).Should().ContainSingle().Subject;
            stored.RevokedAt.Should().Be(date);
            stored.ExpiresAt.Should().Be(date).And.BeIn(DateTimeKind.Utc);
        }

        (await store.DeleteLapsedAsync(withoutKind.AddTicks(-1))).Should().Be(0);
        (await store.DeleteLapsedAsync(withoutKind)).Should().Be(2);
    }
}

using System.Collections.Concurrent;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Services;

/// <summary>
/// Default in-memory revocation store for development/testing, keyed by <see cref="RevocationRecord.Key"/>.
/// One write in 100 also removes the records that had lapsed at the <see cref="RevocationRecord.RevokedAt"/> of the
/// record being written, or by now if that is earlier.
/// </summary>
public sealed class InMemoryRevocationStore : IRevocationStore
{
    private const int PurgeInterval = 100;

    private readonly ConcurrentDictionary<string, RevocationRecord> _records = new(StringComparer.Ordinal);
    private int _writesSinceLastPurge;

    public Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.Increment(ref _writesSinceLastPurge) >= PurgeInterval)
        {
            Interlocked.Exchange(ref _writesSinceLastPurge, 0);
            // RevokedAt is the time of the service, which decides when a record lapses. If its clock is behind this
            // one, it still counts what has lapsed here.
            var (now, revokedAt) = (DateTime.UtcNow, ZcapTimestamps.AsUtc(record.RevokedAt));
            PurgeLapsed(revokedAt < now ? revokedAt : now);
        }

        _records[record.Key] = record;
        return Task.CompletedTask;
    }

    private void PurgeLapsed(DateTime now)
    {
        foreach (var entry in _records)
        {
            if (entry.Value.ExpiresAtUtc <= now)
            {
                _records.TryRemove(entry); // this record only: another may have taken its place since
            }
        }
    }

    public Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keys);
        cancellationToken.ThrowIfCancellationRequested();

        var found = new List<RevocationRecord>();
        foreach (var key in keys.Distinct(StringComparer.Ordinal))
        {
            if (!string.IsNullOrEmpty(key) && _records.TryGetValue(key, out var record))
            {
                found.Add(record);
            }
        }

        return Task.FromResult<IReadOnlyList<RevocationRecord>>(found);
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(key))
        {
            return Task.CompletedTask;
        }

        _records.TryRemove(key, out _);
        return Task.CompletedTask;
    }
}

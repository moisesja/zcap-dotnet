using System.Collections.ObjectModel;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Services;

/// <summary>
/// Default revocation workflow implementation using a pluggable store.
/// </summary>
/// <remarks>
/// Guards the store contract (#158): a record the store returns must be one this service asked for,
/// keyed consistently with its own id and scope, and a record just written must read back with that id and scope and
/// last as long as asked: for good if it was written without <see cref="RevocationRecord.ExpiresAt"/>, else until that
/// date or longer. A store may round the date by up to a second.
/// A violation throws, so the verifier fails closed (<c>CouldNotVerify</c>, or a false revocation
/// result with the replay nonce unconsumed) rather than treating a scoped revocation as global or as
/// missing.
/// <para>
/// A record past its <see cref="RevocationRecord.ExpiresAt"/> is ignored and never deleted (#195): between the
/// read and the delete, a revocation could replace it with one that counts. Removing such records is up to the store.
/// </para>
/// </remarks>
public sealed class RevocationService : IRevocationService
{
    // What a store may round off a date. It never applies to a record that was written to last for good.
    private static readonly TimeSpan StoredPrecision = TimeSpan.FromSeconds(1);

    private readonly IRevocationStore _store;
    private readonly TimeProvider _timeProvider;

    public RevocationService(IRevocationStore store, TimeProvider? timeProvider = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<RevocationRecord> RevokeAsync(RevocationRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.CapabilityId))
        {
            throw new ArgumentException("Capability ID cannot be null or empty.", nameof(request));
        }

        if (request.Scope is null)
        {
            throw new ArgumentException("Revocation scope cannot be null.", nameof(request));
        }

        if (string.IsNullOrWhiteSpace(request.RevokedBy))
        {
            throw new ArgumentException("Revoker identifier cannot be null or empty.", nameof(request));
        }

        cancellationToken.ThrowIfCancellationRequested();

        IReadOnlyDictionary<string, string>? metadata = null;
        if (request.Metadata != null && request.Metadata.Count > 0)
        {
            metadata = new ReadOnlyDictionary<string, string>(
                new Dictionary<string, string>(request.Metadata, StringComparer.Ordinal));
        }

        var record = new RevocationRecord
        {
            CapabilityId = request.CapabilityId,
            Scope = request.Scope,
            RootCapabilityId = request.RootCapabilityId,
            RevokedBy = request.RevokedBy,
            RevokedAt = _timeProvider.GetUtcNow().UtcDateTime,
            ExpiresAt = request.ExpiresAt is { } expires ? ZcapTimestamps.AsUtc(expires) : null,
            Reason = request.Reason,
            Metadata = metadata
        };

        await _store.UpsertAsync(record, cancellationToken);

        // Read the record back under its key. A store that drops the scope, rewrites it, or keys by the
        // bare id would otherwise turn this scoped revocation into a global one or into nothing, and the
        // signed path would consume its replay nonce believing the write succeeded. A record under the key need
        // not be this one: the write may have been lost and left a lapsed record there, or a concurrent one that
        // lapses earlier may have replaced it. So it has to last as long as this one.
        var requested = new HashSet<string>(StringComparer.Ordinal) { record.Key };
        if (!(await _store.GetAsync(requested, cancellationToken)).Any(stored =>
                ValidateReturned(stored, requested) &&
                string.Equals(stored.CapabilityId, record.CapabilityId, StringComparison.Ordinal) &&
                record.Scope.Equals(stored.Scope) &&
                LastsAsLongAs(stored, record)))
        {
            throw new InvalidOperationException(
                $"The revocation store did not persist the record for '{record.CapabilityId}' ({record.Scope}) under its key, " +
                "or it holds one that lapses earlier.");
        }

        return record;
    }

    private static bool LastsAsLongAs(RevocationRecord stored, RevocationRecord asked)
        => stored.ExpiresAtUtc is not { } until || asked.ExpiresAtUtc - until <= StoredPrecision; // false if asked never lapses

    public Task<RevocationRecord?> GetRevocationAsync(string capabilityId, RevocationScope scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (string.IsNullOrWhiteSpace(capabilityId))
        {
            return Task.FromResult<RevocationRecord?>(null);
        }

        return FindRevocationAsync([new RevocationLookup(capabilityId, scope)], cancellationToken);
    }

    public async Task<bool> IsRevokedAsync(string capabilityId, RevocationScope scope, CancellationToken cancellationToken = default)
    {
        var record = await GetRevocationAsync(capabilityId, scope, cancellationToken);
        return record != null;
    }

    public async Task<RevocationRecord?> FindRevocationAsync(IReadOnlyList<RevocationLookup> lookups, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lookups);
        if (lookups.Count == 0)
        {
            return null;
        }

        cancellationToken.ThrowIfCancellationRequested();

        // Each lookup asks for its own scope and, unless it is already unscoped, for the unscoped record
        // of the same id. Keys keep lookup order so the first revoked lookup is the one reported.
        var ordered = new List<string>();
        var requested = new HashSet<string>(StringComparer.Ordinal);
        foreach (var lookup in lookups)
        {
            if (string.IsNullOrWhiteSpace(lookup.CapabilityId) || lookup.Scope is null)
            {
                throw new ArgumentException("Every lookup needs a capability id and a scope.", nameof(lookups));
            }

            if (requested.Add(lookup.Scope.KeyFor(lookup.CapabilityId)))
            {
                ordered.Add(lookup.Scope.KeyFor(lookup.CapabilityId));
            }

            if (lookup.Scope.Kind != RevocationScopeKind.Unscoped &&
                requested.Add(RevocationScope.Unscoped.KeyFor(lookup.CapabilityId)))
            {
                ordered.Add(RevocationScope.Unscoped.KeyFor(lookup.CapabilityId));
            }
        }

        var byKey = new Dictionary<string, RevocationRecord>(StringComparer.Ordinal);
        foreach (var record in await _store.GetAsync(ordered, cancellationToken))
        {
            if (!ValidateReturned(record, requested))
            {
                throw new InvalidOperationException(
                    "The revocation store returned a record that was not requested or is keyed inconsistently with its id and scope.");
            }

            if (!IsExpired(record))
            {
                byKey[record.Key] = record;
            }
        }

        return ordered.Where(byKey.ContainsKey).Select(key => byKey[key]).FirstOrDefault();
    }

    /// <summary>True when the store returned a well-formed record under one of the requested keys.</summary>
    private static bool ValidateReturned(RevocationRecord? record, HashSet<string> requested)
        => record is not null
           && !string.IsNullOrWhiteSpace(record.CapabilityId)
           && record.Scope is not null
           && requested.Contains(record.Key);

    private bool IsExpired(RevocationRecord record) => record.ExpiresAtUtc <= _timeProvider.GetUtcNow().UtcDateTime;
}

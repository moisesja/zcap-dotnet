using ZcapLd.Core.Models;

namespace ZcapLd.Core.Services;

/// <summary>
/// Pluggable persistence abstraction for capability revocation records.
/// </summary>
/// <remarks>
/// Records are keyed by <see cref="RevocationRecord.Key"/> <b>only</b>: an opaque lowercase hex digest
/// of the capability id and its <see cref="RevocationScope"/> (#158). A store must never key, merge or
/// look records up by the bare capability id: two records for one id in different scopes are
/// distinct, and a backend whose primary key is the capability id would let a record written under an
/// attacker's scope overwrite a legitimate one. Store every field of the record and return it
/// unchanged; <see cref="RevocationService"/> refuses a returned record whose key it did not request
/// or whose stored id and scope disagree with its key, so a store that drops or rewrites the scope fails
/// verification closed instead of widening a revocation. Keys are fixed-width hex, so collation does not
/// matter, but compare them exactly. A lookup asks for a few dozen keys at most (two per chain link).
/// <para>
/// The store must be read-your-writes for the writer. The service reads a record back immediately after
/// <see cref="UpsertAsync"/>, and the revocation fails unless the store returns that id and scope with a record that
/// lasts as long as the one written (#195). An eventually consistent backend, a lost write and a record that lapses
/// earlier and replaces this one before it is read back all fail it. The request can be retried; its nonce is not consumed.
/// Such a record that is written later shortens the revocation.
/// </para>
/// <para>
/// A verifier that takes revocations also has to see what others wrote and deleted, so do not give it a replica. If it
/// finds a record that lasts in the delegator's scope, it writes nothing.
/// </para>
/// <para>
/// Dates are written in UTC and may come back with any <see cref="DateTime.Kind"/>; one that is unspecified is taken as
/// UTC. A backend that keeps fewer digits may round <see cref="RevocationRecord.ExpiresAt"/> by up to a second. A
/// record without that date never lapses and must come back without one.
/// </para>
/// <para>
/// The library reads and writes records but never deletes one (#195), so verification also works on a read-only
/// replica. A record past its <see cref="RevocationRecord.ExpiresAt"/> is ignored and stays until the store
/// removes it. Do that outside of verification, in one step that removes a record only if it has still lapsed, for example
/// <c>DELETE … WHERE expires_at &lt;= now</c>. Reading a record and then deleting by its key can remove a revocation
/// that was written in between, and the capability would verify again. If verifiers share the store, leave a margin for the
/// one with the slowest clock.
/// </para>
/// </remarks>
public interface IRevocationStore
{
    /// <summary>
    /// Inserts the record, or replaces every field of the one stored under the same <see cref="RevocationRecord.Key"/>,
    /// also when that one has lapsed. Keeping the earlier record would lose a revocation.
    /// </summary>
    Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets the records stored under any of <paramref name="keys"/>, each at most once and in any
    /// order. Unknown keys contribute nothing.
    /// </summary>
    Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes the record stored under <paramref name="key"/>, if any. The library does not call this. It is for
    /// the application, to take a revocation back or to clear test data: the capability can verify again
    /// afterwards. Do not use it to remove lapsed records; see the remarks on <see cref="IRevocationStore"/>.
    /// </summary>
    Task DeleteAsync(string key, CancellationToken cancellationToken = default);
}

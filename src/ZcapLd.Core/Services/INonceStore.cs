namespace ZcapLd.Core.Services;

/// <summary>
/// Pluggable persistence abstraction for invocation nonce tracking (replay protection).
/// Implementations MUST be thread-safe.
/// </summary>
/// <remarks>
/// A verifier accepts a captured invocation again as soon as the store has forgotten it, for as long as its
/// signed date is still accepted. An implementation therefore:
/// <list type="bullet">
///   <item>checks and records in one atomic operation, across all replicas that share it;</item>
///   <item>keeps a record until the requested end, also under memory pressure and across a restart;</item>
///   <item>when it replaces or removes a record that has ended, makes sure that it is still that record: another
///   caller may have recorded the same nonce again in between;</item>
///   <item>throws when it cannot tell. The verifier then reports <c>CouldNotVerify</c> for an invocation and
///   <c>false</c> for a revocation.</item>
/// </list>
/// Verifiers that share a store need the same nonce window and clock tolerance, and clocks that differ from
/// each other and from the store's by less than the margin described on
/// <see cref="VerificationService.DefaultFreshnessClockSkew"/>.
/// </remarks>
public interface INonceStore
{
    /// <summary>
    /// Atomically checks whether a nonce has been used and records it if not.
    /// Returns <c>true</c> if the nonce was already used (replay detected).
    /// Returns <c>false</c> if the nonce was fresh and has now been recorded.
    /// If <paramref name="expiresAt"/> is provided, the record MAY be evicted after that time, and MUST NOT
    /// be evicted before it.
    /// </summary>
    /// <param name="nonce">The id of the invocation or revocation request.</param>
    /// <param name="expiresAt">The UTC time until which the record is needed. The verifier passes the later of
    /// the current time and the signed <c>created</c>, plus the nonce window and a margin for clocks that
    /// differ: 6 to 7 minutes from now with the default settings. Do not shorten it, and do not replace it
    /// with a fixed lifetime.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    Task<bool> TryMarkAsUsedAsync(string nonce, DateTime? expiresAt = null, CancellationToken cancellationToken = default);
}

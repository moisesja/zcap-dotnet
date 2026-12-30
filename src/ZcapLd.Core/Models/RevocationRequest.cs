namespace ZcapLd.Core.Models;

/// <summary>
/// Request payload used to persist a revocation.
/// </summary>
public sealed class RevocationRequest
{
    /// <summary>
    /// Capability ID to revoke.
    /// </summary>
    public string CapabilityId { get; set; } = string.Empty;

    /// <summary>
    /// The scope to record the revocation in (#158). The signed revocation path supplies the scope the
    /// capability was authorized under; an operator writing a record directly must choose one
    /// deliberately. <see cref="RevocationScope.Unscoped"/> applies to the id on every chain, which is
    /// the 5.x behaviour and is appropriate only for an id the operator knows to be unique.
    /// </summary>
    public required RevocationScope Scope { get; set; }

    /// <summary>
    /// The root of the chain the revocation was authorized on, when known. Informational only.
    /// </summary>
    public string? RootCapabilityId { get; set; }

    /// <summary>
    /// DID or identifier of the actor requesting revocation.
    /// </summary>
    public string RevokedBy { get; set; } = string.Empty;

    /// <summary>
    /// When the revocation lapses, or null if it never does. Leave it null to stop a capability for good: a store may
    /// round the date, so the record can lapse up to a second early. Local time is converted to UTC, and a value of
    /// unspecified <see cref="DateTime.Kind"/> is taken as UTC, not as local time like the expiry of a new
    /// capability. The new record replaces one in the same scope, also one that lasts longer.
    /// </summary>
    public DateTime? ExpiresAt { get; set; }

    /// <summary>
    /// Optional free-form reason associated with the revocation request.
    /// </summary>
    public string? Reason { get; set; }

    /// <summary>
    /// Optional storage-provider-specific metadata.
    /// </summary>
    public IDictionary<string, string>? Metadata { get; set; }
}

using ZcapLd.Core.Models;

namespace ZcapLd.Core.Services;

/// <summary>
/// Resolves DID public keys and verification method URIs.
/// This is a read-only, secret-free interface — implementations never access private keys.
///
/// The library ships <see cref="DidKeyResolver"/> for the did:key method.
/// Implement this interface for other DID methods (did:web, did:ion, etc.)
/// and compose them via <see cref="CompositeDidResolver"/>. An implementation that also
/// implements NetDid's <c>IVerificationRelationshipResolver</c> lets the verifier authorize that
/// method's controllers; the composite routes those checks to the adapter registered for the
/// controller's method and fails closed for key-only adapters (Issue #148).
/// </summary>
public interface IDidResolver
{
    /// <summary>
    /// Resolves a DID or verification method URI to its public key material.
    /// </summary>
    /// <param name="didOrVerificationMethod">A DID or verification method URI (e.g. did:key:z...#z...)</param>
    /// <returns>A <see cref="ResolvedKey"/> containing the raw public key bytes and key type</returns>
    /// <exception cref="Exceptions.CapabilityValidationException">
    /// The argument can never resolve to a key: it is malformed, its DID method is not handled here, or the DID
    /// document does not list it. The verifier denies the proof for good (<c>InvalidSignature</c> for an invoker,
    /// <c>InvalidDelegation</c> for a delegator), so throw it, without an inner exception, only for a permanent
    /// answer. Let any other failure (network, timeout, storage) propagate, or pass it as the inner exception:
    /// the verifier then reports <c>CouldNotVerify</c>, which a caller may retry (#179). Check what your backend
    /// reports: NetDid's did:webvh resolver returns <c>notFound</c> for an outage too.
    /// </exception>
    Task<ResolvedKey> ResolvePublicKeyAsync(string didOrVerificationMethod);

    /// <summary>
    /// Gets the verification method URI for a DID.
    /// This URI is embedded in proofs as the verificationMethod field.
    /// </summary>
    /// <param name="did">The DID to resolve</param>
    /// <returns>The full verification method URI (e.g. did:key:z...#z...)</returns>
    Task<string> GetVerificationMethodAsync(string did);
}

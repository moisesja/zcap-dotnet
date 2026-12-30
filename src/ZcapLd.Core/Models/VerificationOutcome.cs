namespace ZcapLd.Core.Models;

/// <summary>
/// The distinct outcome of a capability / invocation / chain verification. <see cref="Valid"/> is the
/// single success value; every other member is a specific failure reason that previously collapsed to a
/// bare <c>false</c> (Issue #70). Returned inside a <see cref="VerificationResult"/> by the
/// <c>...DetailedAsync</c> methods on <see cref="Services.IVerificationService"/> so callers can react
/// programmatically — e.g. distinguish a <see cref="Revoked"/> capability from an
/// <see cref="InvalidDelegation"/> chain — instead of re-deriving the reason themselves. Verification
/// remains fail-closed: any non-<see cref="Valid"/> outcome denies.
/// </summary>
public enum VerificationOutcome
{
    /// <summary>Verification succeeded; the capability / invocation / chain is valid.</summary>
    Valid = 0,

    /// <summary>
    /// Structurally invalid input: a missing/empty id, a root capability that carries a delegation
    /// proof, a malformed root, a non-spec <c>capabilityChain</c> shape, a delegated capability whose
    /// <c>expires</c> is missing or is not an <c>xsd:dateTime</c> (#185), or an invocation whose
    /// body/proof binding (capability reference, action, target, proofPurpose) is inconsistent. Also a
    /// capability or invocation document that needs more canonicalization work than the limit allows, and a
    /// Data Integrity document whose <c>id</c> the signed statements do not single out.
    /// </summary>
    MalformedCapability,

    /// <summary>
    /// A proof signature did not verify, its type names no supported suite, or the resolved key type did not
    /// match that suite. Also an invocation whose <c>verificationMethod</c> can never resolve to a key: it is
    /// empty or malformed, is not in the DID document, or has a DID method no resolver handles (#179). Such a
    /// request fails again when retried. A delegator's key like that is <see cref="InvalidDelegation"/>.
    /// </summary>
    InvalidSignature,

    /// <summary>
    /// The proof's <c>verificationMethod</c> is not authorized by the relevant controller for the
    /// required verification relationship (<c>capabilityInvocation</c> / <c>capabilityDelegation</c>).
    /// </summary>
    UnauthorizedController,

    /// <summary>
    /// A delegation link could not be validated (a broken chain link): the immediate parent could not
    /// be resolved/authorized, or the delegation proof was otherwise invalid.
    /// </summary>
    InvalidDelegation,

    /// <summary>
    /// A delegated capability exceeds its parent's authority — a broader <c>invocationTarget</c>,
    /// extra <c>allowedAction</c>s, or a later <c>expires</c> than its parent permits.
    /// </summary>
    AttenuationViolation,

    /// <summary>The delegation chain exceeds the maximum permitted length.</summary>
    ChainTooLong,

    /// <summary>
    /// The capability (or a link in its chain) is past its <c>expires</c> timestamp, or a delegation proof
    /// is past its own (#176).
    /// </summary>
    Expired,

    /// <summary>
    /// A delegated capability's <c>expires</c> is further in the future than the verifier's configured
    /// ceiling allows (the opt-in W3C ZCAP-LD 3-month SHOULD). Only produced when
    /// <see cref="Services.VerificationPolicy.EnforceMaxDelegationExpiration"/> is enabled (Issue #73);
    /// distinct from <see cref="Expired"/>, which is the past-expiry MUST.
    /// </summary>
    ExpirationTooFarInFuture,

    /// <summary>The capability, or one of its ancestors in the chain, has been revoked.</summary>
    Revoked,

    /// <summary>The invocation nonce has already been seen within the replay window — a replay.</summary>
    Replayed,

    /// <summary>
    /// The invocation/revocation proof's <c>created</c> timestamp failed freshness (Issue #71): it is
    /// missing/unparseable, in the future beyond the allowed clock skew, or older than the replay
    /// window. Bounds replay independently of nonce-store eviction. Also returned when that proof's own
    /// <c>expires</c> has passed or is unparseable (#176).
    /// </summary>
    StaleProof,

    /// <summary>
    /// A <b>delegation</b> proof's <c>created</c> timestamp is unacceptable (Issue #99): it is in the
    /// future beyond the allowed clock skew, present but unparseable, or — only when
    /// <see cref="Services.VerificationPolicy.RequireDelegationProofCreated"/> is enabled — missing. Also
    /// returned when the delegation proof's own <c>expires</c> is present but unparseable (#176).
    /// Distinct from <see cref="StaleProof"/>: a delegation proof is <b>durable</b>, so there is
    /// deliberately <b>no</b> staleness lower-bound (a capability delegated months ago is legitimately
    /// valid until it <c>expires</c>); and distinct from <see cref="Expired"/>, which means that the
    /// <c>expires</c> of the capability, or of its delegation proof, has passed.
    /// </summary>
    InvalidProofTime,

    /// <summary>The requested invocation target is not permitted by the capability's <c>invocationTarget</c>.</summary>
    InvalidTarget,

    /// <summary>The requested action is not present in the capability's <c>allowedAction</c>.</summary>
    ActionNotAllowed,

    /// <summary>
    /// Verification could not be completed because of a configuration, transient, or infrastructure
    /// fault (e.g. a missing canonicalizer/crypto-suite registration, a DID resolver that failed rather than
    /// answered, or an unobtainable root capability). A key that can never resolve is a denial instead (see
    /// <see cref="InvalidSignature"/> and <see cref="Services.IDidResolver"/>). Distinct from an invalid capability: the request was neither
    /// proven valid nor proven invalid. Still denied (fail-closed); the cause is logged (Issue #64).
    /// </summary>
    CouldNotVerify,

    /// <summary>
    /// A capability carries a caveat type this verifier cannot enforce: the type is not registered in
    /// its <see cref="CaveatTypeRegistry"/>, or (on invocation) no <see cref="Services.ICaveatHandler"/>
    /// is registered for it (#157).
    /// </summary>
    UnsupportedCaveat,

    /// <summary>A resource's <see cref="Services.ICaveatHandler"/> denied the invocation (#157).</summary>
    CaveatNotSatisfied,

    /// <summary>
    /// The capability and its whole chain are authentic and within their parents' authority, but the
    /// chain carries caveats that only invocation verification enforces, so this result is not an
    /// authorization (#157). <see cref="VerificationResult.Caveats"/> lists the authenticated caveats.
    /// Standalone proof verification also returns it, without caveats, for a valid link that carries
    /// caveats or, when a caveat registry is configured, sits below the first delegation level (its
    /// embedded parent is not verified there, so inherited caveats cannot be ruled out).
    /// </summary>
    CaveatEnforcementRequired,
}

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZcapLd.Core.Cryptography;
using CapabilityValidationException = ZcapLd.Core.Exceptions.CapabilityValidationException;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Services;

/// <summary>
/// Assembles ZCAP-LD cryptographic proofs: it builds the proof metadata, delegates DID resolution
/// to an <see cref="IDidResolver"/>, and delegates the actual canonicalization + signing to
/// DataProofs' legacy cryptosuites via <see cref="LegacyProofCrypto"/> (which signs through the
/// consumer's <see cref="IDidSigner"/>).
/// </summary>
public class SigningService : ISigningService
{
    private readonly IDidSigner _signer;
    private readonly IDidResolver _resolver;
    private readonly CaveatTypeRegistry? _caveats;
    private readonly LegacyProofCrypto _legacyProofCrypto;

    /// <summary>
    /// Creates a signing service. Every proof it produces uses RDFC-1.0 canonicalization — the only
    /// canonicalization ZCAP-LD supports, and what makes proofs interoperable with
    /// <c>@digitalbazaar/zcap</c>.
    /// </summary>
    /// <param name="signer">The consumer's signer.</param>
    /// <param name="resolver">Resolves signer DIDs to keys and verification methods.</param>
    /// <param name="caveats">Optional caveat types (#157). Without it, a capability carrying a
    /// <c>caveat</c> is refused; with it, registered caveats are signed. The registry is frozen.</param>
    public SigningService(IDidSigner signer, IDidResolver resolver, CaveatTypeRegistry? caveats = null)
    {
        _signer = signer ?? throw new ArgumentNullException(nameof(signer));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        caveats?.Freeze();
        _caveats = caveats;
        _legacyProofCrypto = new LegacyProofCrypto(caveats);
    }

    /// <summary>
    /// Signs a capability with the specified signing key.
    /// SECURITY FIX S-03: Binds proof metadata cryptographically per Data Integrity spec.
    /// </summary>
    public Task<Proof> SignCapabilityAsync(
        Capability capability,
        string signerDid,
        string proofPurpose,
        object[]? capabilityChain = null)
        => SignCapabilityAsync(capability, signerDid, proofPurpose, capabilityChain, createdOverride: null);

    /// <summary>
    /// Determinism overload of
    /// <see cref="SignCapabilityAsync(Capability, string, string, object[])"/> that stamps an explicit
    /// proof <c>created</c> instant instead of the current UTC time. Provided for deterministic signing
    /// (test vectors, delegation-proof freshness tests — Issue #99). Not on
    /// <see cref="ISigningService"/>; production callers should use the four-argument overload.
    /// </summary>
    public async Task<Proof> SignCapabilityAsync(
        Capability capability,
        string signerDid,
        string proofPurpose,
        object[]? capabilityChain,
        DateTime? createdOverride)
    {
        if (capability == null)
            throw new ArgumentNullException(nameof(capability));
        if (string.IsNullOrEmpty(signerDid))
            throw new ArgumentException("Signer DID cannot be null or empty", nameof(signerDid));
        if (string.IsNullOrWhiteSpace(proofPurpose))
            throw new ArgumentException("Proof purpose cannot be null or empty", nameof(proofPurpose));

        CapabilityProfile.EnsureSupported(capability, capabilityChain, _caveats);
        if (!CanonicalIri.IsCanonical(capability.Id))
            throw new CapabilityValidationException($"Capability id {CanonicalIri.RequirementMessage}.");
        // Only the capability being issued: parents in the chain that already refer to themselves stay usable.
        CapabilityProfile.EnsureDoesNotNameItself(capability);
        // Every verifier path refuses a delegation whose `expires` is missing or unreadable, so signing one only
        // issues a dead capability (#185).
        if (capability.Expires is null && !string.IsNullOrEmpty(capability.ParentCapability))
            throw new CapabilityValidationException(
                $"A delegated capability needs an expires, which {ZcapTimestamps.RequirementMessage}.");
        if (capability.Expires is not null && capability.ExpiresAt is null)
            throw new CapabilityValidationException($"Capability expires {ZcapTimestamps.RequirementMessage}.");
        var capabilityWithoutProof = ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability);
        var resolvedKey = await _resolver.ResolvePublicKeyAsync(signerDid);
        var suite = ZcapSuiteCatalog.GetByKeyType(resolvedKey.KeyType)
            ?? throw new CryptographicException($"No signature suite for key type: {resolvedKey.KeyType}");
        var verificationMethod = await _resolver.GetVerificationMethodAsync(signerDid);
        var created = ZcapTimestamps.Format(createdOverride ?? DateTime.UtcNow);
        var proofType = suite.ProofType;
        var normalizedChain = capabilityChain ?? Array.Empty<object>();

        var proof = new Proof
        {
            Type = proofType,
            Created = created,
            ProofPurpose = proofPurpose,
            VerificationMethod = verificationMethod,
            CapabilityChain = normalizedChain,
            ProofValue = string.Empty
        };

        // The verifier charges the capability and its proof together, so check them together before signing.
        var signed = ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability);
        signed.Proof = proof;
        if (!CanonicalizationBudget.Allows(signed))
            throw new CapabilityValidationException(CanonicalizationBudget.LimitMessage);

        var didSigner = CreateLegacySigner(signerDid, resolvedKey, proofType);
        proof.ProofValue = await _legacyProofCrypto.CreateProofValueAsync(
            capabilityWithoutProof, proof, didSigner);

        ConfirmSignature(capabilityWithoutProof, proof, resolvedKey);
        return proof;
    }

    /// <summary>
    /// Signs an invocation request.
    /// COMPLIANCE FIX C-05: Populates required invocation proof fields per W3C ZCAP-LD spec.
    /// </summary>
    public Task<Proof> SignInvocationAsync(Invocation invocation, string signerDid)
        => SignInvocationAsync(invocation, signerDid, createdOverride: null);

    /// <summary>
    /// Determinism overload of <see cref="SignInvocationAsync(Invocation, string)"/> that stamps an
    /// explicit proof <c>created</c> instant instead of the current UTC time. Provided for deterministic
    /// signing (test vectors, freshness tests). Not on <see cref="ISigningService"/>; production callers
    /// should use the two-argument overload.
    /// </summary>
    public async Task<Proof> SignInvocationAsync(Invocation invocation, string signerDid, DateTime? createdOverride)
    {
        if (invocation == null)
            throw new ArgumentNullException(nameof(invocation));
        if (string.IsNullOrEmpty(signerDid))
            throw new ArgumentException("Signer DID cannot be null or empty", nameof(signerDid));

        return await SignInvocationProofAsync(invocation, signerDid, Proof.CapabilityInvocationPurpose,
            createdOverride: createdOverride);
    }

    /// <summary>
    /// Produces a signed capability revocation request (proof-of-possession). The returned
    /// <see cref="Invocation"/> carries a <see cref="Proof.CapabilityRevocationPurpose"/> proof
    /// over <c>{id, capability, capabilityAction="revoke", invocationTarget}</c> plus any signed
    /// <paramref name="reason"/>/<paramref name="metadata"/>. Present it (with the full capability
    /// being revoked) to <c>IVerificationService.RevokeCapabilityAsync(Capability, Invocation)</c>.
    /// Possession of <paramref name="signerDid"/>'s private key is what authenticates the revoker.
    /// </summary>
    /// <param name="capabilityId">The id of the capability to revoke (bound into the signed payload).</param>
    /// <param name="signerDid">The DID whose key signs the request — must control the capability or an ancestor.</param>
    /// <param name="invocationTarget">The capability's invocation target (bound into the signed payload; informational for revocation).</param>
    /// <param name="reason">Optional human-readable reason, signed and recorded on the revocation.</param>
    /// <param name="metadata">Optional audit metadata, signed and recorded on the revocation.</param>
    public Task<Invocation> SignRevocationAsync(
        string capabilityId,
        string signerDid,
        string invocationTarget,
        string? reason = null,
        IDictionary<string, string>? metadata = null)
        => SignRevocationAsync(capabilityId, signerDid, invocationTarget, reason, metadata, createdOverride: null);

    /// <summary>
    /// Determinism overload of
    /// <see cref="SignRevocationAsync(string, string, string, string?, IDictionary{string, string}?)"/>
    /// that stamps an explicit proof <c>created</c> instant instead of the current UTC time. Provided for
    /// deterministic signing (test vectors, freshness tests). Not on <see cref="ISigningService"/>;
    /// production callers should use the five-argument overload.
    /// </summary>
    public async Task<Invocation> SignRevocationAsync(
        string capabilityId,
        string signerDid,
        string invocationTarget,
        string? reason,
        IDictionary<string, string>? metadata,
        DateTime? createdOverride)
    {
        if (string.IsNullOrEmpty(capabilityId))
            throw new ArgumentException("Capability ID cannot be null or empty", nameof(capabilityId));
        if (string.IsNullOrEmpty(signerDid))
            throw new ArgumentException("Signer DID cannot be null or empty", nameof(signerDid));
        if (string.IsNullOrEmpty(invocationTarget))
            throw new ArgumentException("Invocation target cannot be null or empty", nameof(invocationTarget));

        var revocation = new Invocation
        {
            Capability = capabilityId,
            CapabilityAction = Invocation.RevokeAction,
            InvocationTarget = invocationTarget
        };

        revocation.Proof = await SignInvocationProofAsync(
            revocation, signerDid, Proof.CapabilityRevocationPurpose,
            BuildRevocationExtensionData(reason, metadata), createdOverride);

        return revocation;
    }

    /// <summary>
    /// Signs an application document with a Data Integrity <c>capabilityInvocation</c> proof, producing
    /// a <c>@digitalbazaar/zcap</c>-compatible ("Path A") invocation. Unlike the self-contained
    /// <see cref="Invocation"/> envelope (used in-stack and for revocation), the invocation metadata
    /// (<paramref name="capability"/>/<paramref name="capabilityAction"/>/<paramref name="invocationTarget"/>)
    /// lives ONLY in the proof; the signed document is the application payload. The signing input is
    /// <c>SHA-256(RDFC(proofOptions)) || SHA-256(RDFC(applicationDocument))</c> with the proof options
    /// canonicalized under the document's <c>@context</c> — byte-compatible with what
    /// <c>@digitalbazaar/zcap</c> verifies. Returns the secured document (the application document with
    /// the proof attached).
    /// </summary>
    /// <param name="capability">Root zcap id string (root invocation) or the full embedded delegated
    /// zcap object (delegated invocation).</param>
    /// <param name="capabilityAction">The action requested at the resource.</param>
    /// <param name="invocationTarget">The absolute target URI.</param>
    /// <param name="signerDid">The invoking controller's signer.</param>
    /// <param name="applicationDocument">Optional JSON-LD application payload to invoke against. When
    /// <see langword="null"/>, a minimal default request document is generated. A supplied document MUST
    /// carry an <c>@context</c> containing <c>https://w3id.org/zcap/v1</c> and the signing suite context, and
    /// an <c>id</c> with at least one property (e.g. an absolute-IRI <c>type</c>). The id is the replay nonce,
    /// so it must be the only node of the document that no other node refers to: a second top-level node
    /// (<c>@included</c>) or a nested reference back to the id is refused, as the verifier would refuse it.</param>
    /// <exception cref="CapabilityValidationException">The document's id is not one the signature binds. The signer
    /// is not called for such a document.</exception>
    public Task<JsonObject> SignCapabilityInvocationAsync(
        InvocationCapability capability,
        string capabilityAction,
        string invocationTarget,
        string signerDid,
        JsonObject? applicationDocument = null)
        => SignCapabilityInvocationAsync(
            capability, capabilityAction, invocationTarget, signerDid, applicationDocument, createdOverride: null);

    /// <summary>
    /// Determinism overload of
    /// <see cref="SignCapabilityInvocationAsync(InvocationCapability, string, string, string, JsonObject?)"/>
    /// that stamps an explicit proof <c>created</c> instant. Not on <see cref="ISigningService"/>.
    /// </summary>
    public async Task<JsonObject> SignCapabilityInvocationAsync(
        InvocationCapability capability,
        string capabilityAction,
        string invocationTarget,
        string signerDid,
        JsonObject? applicationDocument,
        DateTime? createdOverride)
    {
        ArgumentNullException.ThrowIfNull(capability);
        CapabilityProfile.EnsureInvokedSupported(capability, _caveats);
        if (string.IsNullOrEmpty(capabilityAction))
            throw new ArgumentException("Capability action cannot be null or empty", nameof(capabilityAction));
        if (string.IsNullOrEmpty(invocationTarget))
            throw new ArgumentException("Invocation target cannot be null or empty", nameof(invocationTarget));
        if (string.IsNullOrEmpty(signerDid))
            throw new ArgumentException("Signer DID cannot be null or empty", nameof(signerDid));

        var resolvedKey = await _resolver.ResolvePublicKeyAsync(signerDid);
        var suite = ZcapSuiteCatalog.GetByKeyType(resolvedKey.KeyType)
            ?? throw new CryptographicException($"No signature suite for key type: {resolvedKey.KeyType}");
        var verificationMethod = await _resolver.GetVerificationMethodAsync(signerDid);
        var created = ZcapTimestamps.Format(createdOverride ?? DateTime.UtcNow);

        if (!CanonicalIri.IsSignedTarget(invocationTarget))
            throw new CapabilityValidationException($"The invocation target {CanonicalIri.TargetMessage}.");
        var document = BuildInvocationRequestDocument(applicationDocument, suite.ContextUrl);
        var documentId = TryGetString(document, "id");
        if (!CanonicalIri.IsCanonical(documentId))
            throw new CapabilityValidationException(
                $"The invocation document id is the replay nonce and {CanonicalIri.RequirementMessage}.");

        // Invocation proof: capability/action/target live ONLY here. No capabilityChain (that is a
        // delegation-proof field), and no @context (the verifier derives it from the document).
        var proof = new Proof
        {
            Type = suite.ProofType,
            Created = created,
            ProofPurpose = Proof.CapabilityInvocationPurpose,
            VerificationMethod = verificationMethod,
            ProofValue = string.Empty,
            Capability = capability,
            InvocationTarget = invocationTarget,
            CapabilityAction = capabilityAction,
        };
        if (CapabilityProfile.GetProofRejectionReason(proof, _caveats) is { } profileReason)
            throw new CapabilityValidationException(profileReason);
        if (CanonicalizationBudget.GetRejectionReason(document, proof) is { } budgetReason)
            throw new CapabilityValidationException(budgetReason);

        // The verifier's own check, so an issuer learns of a document it would refuse here and not there. It is the
        // last step before the key is used, which may be a remote and audited call. DataProofs has canonicalized the
        // document and the proof by then, so what it refuses keeps its own exception.
        var didSigner = CreateLegacySigner(signerDid, resolvedKey, suite.ProofType, beforeSigning: () =>
        {
            if (!_legacyProofCrypto.IsDocumentRoot(document, proof, documentId))
                throw new CapabilityValidationException(
                    $"The invocation document id is the replay nonce and {SignedDocumentRoot.RequirementMessage}.");
        });
        proof.ProofValue = await _legacyProofCrypto.CreateProofValueAsync(document, proof, didSigner);
        ConfirmSignature(document, proof, resolvedKey);

        var secured = document.DeepClone()!.AsObject();
        secured["proof"] = JsonSerializer.SerializeToNode(proof, ZcapJsonOptions.TypeInfo<Proof>());
        return secured;
    }

    /// <summary>
    /// Builds the JSON-LD application document a Path-A invocation signs. A supplied document is used
    /// as-is (the caller owns its contents). The generated default carries the zcap + suite contexts and
    /// an <c>id</c> + absolute-IRI <c>type</c> — both required because the signature binds an id only
    /// through a statement about it: a document that is only an <c>id</c> has no triples to sign.
    /// </summary>
    private static JsonObject BuildInvocationRequestDocument(JsonObject? applicationDocument, string suiteContextUrl)
    {
        if (applicationDocument is not null)
            return applicationDocument.DeepClone()!.AsObject();

        return new JsonObject
        {
            ["@context"] = new JsonArray("https://w3id.org/zcap/v1", suiteContextUrl),
            ["id"] = $"urn:uuid:{Guid.NewGuid()}",
            ["type"] = "https://w3id.org/zcap#CapabilityInvocationRequest",
        };
    }

    private static string? TryGetString(JsonObject document, string name)
        => document.TryGetPropertyValue(name, out var node) && node is JsonValue value
           && value.TryGetValue<string>(out var text) ? text : null;

    private async Task<Proof> SignInvocationProofAsync(
        Invocation invocation,
        string signerDid,
        string proofPurpose,
        IReadOnlyDictionary<string, JsonElement>? additionalProperties = null,
        DateTime? createdOverride = null)
    {
        CapabilityProfile.EnsureInvokedSupported(invocation.Capability, _caveats);
        CapabilityProfile.EnsureInvokedSupported(invocation.Proof?.Capability, _caveats);
        if (!CanonicalIri.IsCanonical(invocation.Id))
            throw new CapabilityValidationException(
                $"The invocation id is the replay nonce and {CanonicalIri.RequirementMessage}.");
        if (!CanonicalIri.IsSignedTarget(invocation.InvocationTarget))
            throw new CapabilityValidationException($"The invocation target {CanonicalIri.TargetMessage}.");
        var invocationWithoutProof = ProofSigningPayloadBuilder.CloneInvocationWithoutProof(invocation);
        var resolvedKey = await _resolver.ResolvePublicKeyAsync(signerDid);
        var suite = ZcapSuiteCatalog.GetByKeyType(resolvedKey.KeyType)
            ?? throw new CryptographicException($"No signature suite for key type: {resolvedKey.KeyType}");
        var verificationMethod = await _resolver.GetVerificationMethodAsync(signerDid);
        var created = ZcapTimestamps.Format(createdOverride ?? DateTime.UtcNow);
        var proofType = suite.ProofType;

        // COMPLIANCE FIX C-05: invocation proofs MUST include capability, invocationTarget, and
        // capabilityAction. CapabilityChain is intentionally unset — invocation proofs don't carry one,
        // and emitting `"capabilityChain": []` breaks strict cross-language parsers (#37).
        var proof = new Proof
        {
            Type = proofType,
            Created = created,
            ProofPurpose = proofPurpose,
            VerificationMethod = verificationMethod,
            ProofValue = string.Empty,
            Capability = invocation.Capability,
            InvocationTarget = invocation.InvocationTarget,
            CapabilityAction = invocation.CapabilityAction
        };

        // Preserve extension fields on the wire. Revocation reason/metadata are signed under the
        // revocation context (LegacyProofCrypto.EnvelopeContext) but remain informational.
        if (additionalProperties is { Count: > 0 })
        {
            proof.AdditionalProperties = new Dictionary<string, JsonElement>(additionalProperties, StringComparer.Ordinal);
        }

        if (CapabilityProfile.GetProofRejectionReason(proof, _caveats) is { } profileReason)
            throw new CapabilityValidationException(profileReason);

        var didSigner = CreateLegacySigner(signerDid, resolvedKey, proofType);
        proof.ProofValue = await _legacyProofCrypto.CreateProofValueAsync(
            invocationWithoutProof, proof, didSigner);

        ConfirmSignature(invocationWithoutProof, proof, resolvedKey);
        return proof;
    }

    /// <summary>
    /// Defense-in-depth: confirm the just-produced <c>proofValue</c> actually verifies against the
    /// public key the signer DID resolved to, before returning the proof. The signature bytes are
    /// produced by the consumer's <see cref="IDidSigner"/> (HSM/KMS), whose private key is resolved
    /// independently of the public verification method — a key mix-up across a multi-key signer, or a
    /// wrong DID→key mapping, would otherwise emit a structurally valid proof stamped with a
    /// verificationMethod the signature does not correspond to, only discovered (as an
    /// InvalidSignature) at verify time, possibly long after issuance. Turning that silent
    /// mis-issuance into an immediate, localized failure costs one cheap local verify.
    /// </summary>
    private void ConfirmSignature(object documentWithoutProof, Proof proof, ResolvedKey resolvedKey)
    {
        if (!_legacyProofCrypto.Verify(documentWithoutProof, proof, resolvedKey))
        {
            throw new CryptographicException(
                "The produced signature did not verify against the public key resolved for the signer " +
                "DID. The signing key does not correspond to the resolved verificationMethod " +
                "(check the IDidSigner ↔ DID key mapping).");
        }
    }

    /// <summary>
    /// Builds the signed proof extension fields that carry a revocation's reason/metadata.
    /// Returns <c>null</c> when there is nothing to carry.
    /// </summary>
    private static IReadOnlyDictionary<string, JsonElement>? BuildRevocationExtensionData(
        string? reason, IDictionary<string, string>? metadata)
    {
        var hasReason = !string.IsNullOrEmpty(reason);
        var hasMetadata = metadata is { Count: > 0 };
        if (!hasReason && !hasMetadata)
            return null;

        var data = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        if (hasReason)
            data[Proof.RevocationReasonField] = JsonSerializer.SerializeToElement(reason!, ZcapJsonOptions.TypeInfo<string>());
        if (hasMetadata)
            data[Proof.RevocationMetadataField] = JsonSerializer.SerializeToElement(
                metadata!, ZcapJsonOptions.TypeInfo<IDictionary<string, string>>());
        return data;
    }

    /// <summary>
    /// Resolves the JSON-LD security suite context URL for a signer's key type.
    /// </summary>
    public async Task<string> ResolveSuiteContextUrlAsync(string signerDid)
    {
        if (string.IsNullOrEmpty(signerDid))
            throw new ArgumentException("Signer DID cannot be null or empty", nameof(signerDid));

        var resolvedKey = await _resolver.ResolvePublicKeyAsync(signerDid);
        var suite = ZcapSuiteCatalog.GetByKeyType(resolvedKey.KeyType)
            ?? throw new CryptographicException($"No signature suite for key type: {resolvedKey.KeyType}");

        return suite.ContextUrl;
    }

    private DidSignerAdapter CreateLegacySigner(
        string signerDid, ResolvedKey resolvedKey, string expectedProofType, Action? beforeSigning = null)
        => new(
            _signer,
            signerDid,
            ResolvedKeyTypeMap.ToNetCryptoKeyType(resolvedKey.KeyType),
            expectedProofType,
            resolvedKey.PublicKeyBytes,
            beforeSigning);
}

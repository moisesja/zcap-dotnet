using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Tests.Helpers;

/// <summary>
/// Signs an RDFC-1.0 payload with a raw key, bypassing <c>SigningService</c>'s issuer-side checks.
/// An attacker uses their own signer, so adversarial tests must be able to produce a valid
/// signature over input the library would refuse to sign. By default the payload comes from
/// <see cref="LenientRdfcCanonicalizer"/>, as on an attacker's lenient stack, so a document
/// DataProofs refuses to canonicalize still gets the signature such a stack would produce.
/// </summary>
internal static class RawProofSigner
{
    public static async Task<Proof> SignCapabilityAsync(
        InMemoryDidProvider keys, Capability capability, string signerDid, object[] capabilityChain,
        IDocumentCanonicalizer? canonicalizer = null)
    {
        var proof = new Proof
        {
            Type = await ProofTypeForAsync(keys, signerDid),
            Created = ZcapTimestamps.Format(DateTime.UtcNow),
            ProofPurpose = Proof.CapabilityDelegationPurpose,
            VerificationMethod = await keys.GetVerificationMethodAsync(signerDid),
            CapabilityChain = capabilityChain,
            ProofValue = string.Empty,
        };
        var payload = ProofSigningPayloadBuilder.CanonicalizeCapabilityPayload(
            ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability), proof,
            canonicalizer ?? LenientRdfcCanonicalizer.Instance);
        proof.ProofValue = MultibaseCodec.Encode((await keys.SignAsync(signerDid, payload)).Signature);
        return proof;
    }

    public static async Task<Proof> SignInvocationAsync(
        InMemoryDidProvider keys, Invocation invocation, string signerDid,
        string proofPurpose = Proof.CapabilityInvocationPurpose)
    {
        var proof = new Proof
        {
            Type = await ProofTypeForAsync(keys, signerDid),
            Created = ZcapTimestamps.Format(DateTime.UtcNow),
            ProofPurpose = proofPurpose,
            VerificationMethod = await keys.GetVerificationMethodAsync(signerDid),
            Capability = invocation.Capability,
            CapabilityAction = invocation.CapabilityAction,
            InvocationTarget = invocation.InvocationTarget,
            ProofValue = string.Empty,
        };
        var payload = ProofSigningPayloadBuilder.CanonicalizeInvocationPayload(
            ProofSigningPayloadBuilder.CloneInvocationWithoutProof(invocation), proof, LenientRdfcCanonicalizer.Instance);
        proof.ProofValue = MultibaseCodec.Encode((await keys.SignAsync(signerDid, payload)).Signature);
        return proof;
    }

    /// <summary>
    /// Signs a Data Integrity invocation document that <c>SigningService</c> refuses because the signature
    /// would not bind its id. DataProofs canonicalizes such a document, so this uses the production payload.
    /// </summary>
    public static async Task<JsonObject> SignDocumentAsync(
        InMemoryDidProvider keys, JsonObject document, InvocationCapability capability, string action, string target, string signerDid)
    {
        var key = await keys.ResolvePublicKeyAsync(signerDid);
        var proofType = await ProofTypeForAsync(keys, signerDid);
        var proof = new Proof
        {
            Type = proofType,
            Created = ZcapTimestamps.Format(DateTime.UtcNow),
            ProofPurpose = Proof.CapabilityInvocationPurpose,
            VerificationMethod = await keys.GetVerificationMethodAsync(signerDid),
            Capability = capability,
            CapabilityAction = action,
            InvocationTarget = target,
            ProofValue = string.Empty,
        };
        proof.ProofValue = await new LegacyProofCrypto().CreateProofValueAsync(document, proof,
            new DidSignerAdapter(keys, signerDid, ResolvedKeyTypeMap.ToNetCryptoKeyType(key.KeyType), proofType, key.PublicKeyBytes));
        var secured = document.DeepClone().AsObject();
        secured["proof"] = JsonSerializer.SerializeToNode(proof, ZcapJsonOptions.Default);
        return secured;
    }

    /// <summary>
    /// Signs a Data Integrity invocation: the proof alone carries the capability, action and target.
    /// <paramref name="extraContext"/> is one more context the invoker puts on the application document.
    /// </summary>
    public static async Task<JsonObject> SignDataIntegrityInvocationAsync(
        InMemoryDidProvider keys, Capability capability, string action, string signerDid, string? extraContext = null)
    {
        var suite = ZcapSuiteCatalog.GetByKeyType((await keys.ResolvePublicKeyAsync(signerDid)).KeyType)!;
        var context = new JsonArray(ZcapSuiteCatalog.ZcapContextUrl, suite.ContextUrl);
        if (extraContext is not null)
            context.Add(extraContext);
        var document = new JsonObject
        {
            ["@context"] = context,
            ["id"] = $"urn:uuid:{Guid.NewGuid()}",
            ["type"] = "https://w3id.org/zcap#CapabilityInvocationRequest",
        };
        var proof = new Proof
        {
            Type = suite.ProofType,
            Created = ZcapTimestamps.Format(DateTime.UtcNow),
            ProofPurpose = Proof.CapabilityInvocationPurpose,
            VerificationMethod = await keys.GetVerificationMethodAsync(signerDid),
            Capability = InvocationCapability.FromCapability(capability),
            CapabilityAction = action,
            InvocationTarget = capability.InvocationTarget,
            ProofValue = string.Empty,
        };
        // The payload builder covers the typed documents only, so hash this one as W3C Data Integrity does.
        var options = JsonSerializer.SerializeToNode(proof, ZcapJsonOptions.Default)!.AsObject();
        options.Remove("proofValue");
        options["@context"] = context.DeepClone();
        byte[] payload =
        [
            .. SHA256.HashData(LenientRdfcCanonicalizer.Instance.Canonicalize(options)),
            .. SHA256.HashData(LenientRdfcCanonicalizer.Instance.Canonicalize(document)),
        ];
        proof.ProofValue = MultibaseCodec.Encode((await keys.SignAsync(signerDid, payload)).Signature);
        document["proof"] = JsonSerializer.SerializeToNode(proof, ZcapJsonOptions.Default);
        return document;
    }

    private static async Task<string> ProofTypeForAsync(InMemoryDidProvider keys, string signerDid)
        => ZcapSuiteCatalog.GetByKeyType((await keys.ResolvePublicKeyAsync(signerDid)).KeyType)!.ProofType;
}

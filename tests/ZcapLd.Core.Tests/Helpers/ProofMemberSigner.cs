using System.Text.Json;
using System.Text.Json.Nodes;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Tests.Helpers;

/// <summary>
/// Re-signs a proof after setting an extension member such as its own <c>expires</c>, which no zcap API
/// writes. The signature comes from the production crypto, so it covers the member as another Data
/// Integrity stack's would.
/// </summary>
internal static class ProofMemberSigner
{
    public static async Task ResignAsync(
        InMemoryDidProvider keys, object documentWithoutProof, Proof proof, string signerDid, string member, JsonElement value)
    {
        (proof.AdditionalProperties ??= new(StringComparer.Ordinal))[member] = value;
        await SignAsync(keys, documentWithoutProof, proof, signerDid);
    }

    /// <summary>Signs exactly the members <paramref name="proof"/> carries, without the issuer-side checks.</summary>
    public static async Task SignAsync(InMemoryDidProvider keys, object documentWithoutProof, Proof proof, string signerDid)
    {
        proof.ProofValue = string.Empty;
        var key = await keys.ResolvePublicKeyAsync(signerDid);
        proof.ProofValue = await new LegacyProofCrypto().CreateProofValueAsync(documentWithoutProof, proof, new DidSignerAdapter(
            keys, signerDid, ResolvedKeyTypeMap.ToNetCryptoKeyType(key.KeyType), proof.Type, key.PublicKeyBytes));
    }

    /// <summary>Re-signs one delegation proof of <paramref name="capability"/> (its first by default).</summary>
    public static Task ResignAsync(
        InMemoryDidProvider keys, Capability capability, string signerDid, string member, JsonElement value, Proof? proof = null)
        => ResignAsync(keys, ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability),
            proof ?? capability.Proof!.Primary, signerDid, member, value);

    /// <summary>Re-signs an envelope invocation or a signed revocation request.</summary>
    public static Task ResignAsync(
        InMemoryDidProvider keys, Invocation invocation, string signerDid, string member, JsonElement value)
        => ResignAsync(keys, ProofSigningPayloadBuilder.CloneInvocationWithoutProof(invocation),
            invocation.Proof!, signerDid, member, value);

    /// <summary>Re-signs a secured Data Integrity application document in place.</summary>
    public static async Task ResignAsync(
        InMemoryDidProvider keys, JsonObject securedDocument, string signerDid, string member, JsonElement value)
    {
        var proof = securedDocument["proof"].Deserialize<Proof>(ZcapJsonOptions.Default)!;
        var document = securedDocument.DeepClone().AsObject();
        document.Remove("proof");
        await ResignAsync(keys, document, proof, signerDid, member, value);
        securedDocument["proof"] = JsonSerializer.SerializeToNode(proof, ZcapJsonOptions.Default);
    }
}

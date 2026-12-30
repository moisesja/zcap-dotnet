using System.Collections.Concurrent;
using System.Reflection;
using System.Text.Json;
using DataProofsDotnet;
using DataProofsDotnet.DataIntegrity;
using NetCrypto;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Services;

namespace ZcapLd.Core.Tests.Helpers;

/// <summary>
/// Counts the signature checks of one verifier, each of which canonicalizes the signed document. A key lookup
/// does not show them all, because a key that is already resolved can be used again. It takes the place of a
/// suite in the verifier's own cache of suites, which is private, so a rename there breaks <see cref="Install"/>.
/// </summary>
internal sealed class CountingCryptosuite : ICryptosuite
{
    private readonly ICryptosuite _inner;

    private CountingCryptosuite(ICryptosuite inner) => _inner = inner;

    /// <summary>The <c>proofValue</c> of each proof whose signature was checked, in order.</summary>
    public ConcurrentQueue<string> Checked { get; } = new();

    public static CountingCryptosuite Install(VerificationService verifier, string proofType)
    {
        const BindingFlags hidden = BindingFlags.NonPublic | BindingFlags.Instance;
        var crypto = typeof(VerificationService).GetField("_legacyProofCrypto", hidden)!.GetValue(verifier)!;
        var suites = (ConcurrentDictionary<string, ICryptosuite>)typeof(LegacyProofCrypto).GetField("_suites", hidden)!.GetValue(crypto)!;
        var original = (ICryptosuite)typeof(LegacyProofCrypto).GetMethod("Resolve", hidden)!.Invoke(crypto, [proofType])!;
        var counting = new CountingCryptosuite(original);
        suites[proofType] = counting;
        return counting;
    }

    public string Name => _inner.Name;

    public IReadOnlyCollection<string> SupportedProofTypes => _inner.SupportedProofTypes;

    public Task<DataIntegrityProof> CreateProofAsync(
        JsonElement unsecuredDocument, DataIntegrityProof proofOptions, ISigner signer, CancellationToken cancellationToken = default)
        => _inner.CreateProofAsync(unsecuredDocument, proofOptions, signer, cancellationToken);

    public ProofVerificationResult VerifyProof(JsonElement unsecuredDocument, DataIntegrityProof proof, PublicKeyMaterial publicKey)
    {
        Checked.Enqueue(proof.ProofValue!);
        return _inner.VerifyProof(unsecuredDocument, proof, publicKey);
    }
}

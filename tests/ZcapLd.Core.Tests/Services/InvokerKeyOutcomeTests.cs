using FluentAssertions;
using Microsoft.Extensions.Logging;
using NetCrypto;
using Xunit;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;
using CompositeDidResolver = ZcapLd.Core.Services.CompositeDidResolver; // NetDid ships a same-named type

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// An invoker or revoker whose key can never resolve is denied for good, <see cref="VerificationOutcome.InvalidSignature"/>;
/// a resolver that failed instead of answering is <see cref="VerificationOutcome.CouldNotVerify"/>, which a
/// caller may retry (#179). Every row runs on both invocation paths. The verifier resolves real did:key
/// documents; <see cref="InMemoryDidProvider"/> only signs, under any DID string.
/// </summary>
public class InvokerKeyOutcomeTests
{
    private const string Target = "https://example.com/api/invoker-keys";
    private const string DidWeb = "did:web:invoker.example";
    private static readonly DefaultKeyGenerator KeyGen = new();

    private readonly InMemoryDidProvider _signerKeys = new();
    private readonly InMemoryRootCapabilityResolver _roots = new();
    private readonly CapturingLogger<VerificationService> _log = new();
    private readonly CountingNonceStore _nonces = new();
    private readonly InMemoryRevocationStore _revocations = new();

    public enum Path { Envelope, DataIntegrity }

    // Fixed, valid public keys: generating one needs the native BLS library, which is missing on a platform that the
    // BLS rows are about (Windows on Arm). G2 is the BLS 12-381 example of the did:key specification
    // (w3c-ccg/did-key-spec at 37f6427). G1 is the standard base point of that group, the public key of secret key 1.
    // NetCrypto 2.0.0 accepts both points.
    private const string BlsG1 = "did:key:z3tEFUdV4D3tCMG6Fr1deVvt32DCS1Y4SxDGoELedXaMUdTdr5FfZvBnbK9bWMhAGj3RHk";
    private const string BlsG2 =
        "did:key:zUC7EK3ZakmukHhuncwkbySmomv3FmrkmS36E4Ks5rsb6VQSRpoCrx6Hb8e2Nk6UvJFSdyw9NK1scFXJp21gNNYFjVWNgaqyGnkyhtagagCpQb5B7tagJu3HDbjQ8h5ypoHjwBb";

    private static string DidKey(KeyType keyType) => keyType switch
    {
        KeyType.Bls12381G1 => BlsG1,
        KeyType.Bls12381G2 => BlsG2,
        _ => $"did:key:{KeyGen.Generate(keyType).MultibasePublicKey}"
    };

    private string RegisterSigner(string did)
    {
        _signerKeys.RegisterKey(did, KeyGen.Generate(KeyType.Ed25519).PrivateKey);
        return did;
    }

    private string RegisterRealDidKey()
    {
        var pair = KeyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{pair.MultibasePublicKey}";
        _signerKeys.RegisterKey(did, pair.PrivateKey);
        return did;
    }

    private static CompositeDidResolver Composite(IDidResolver? didWeb = null)
    {
        var composite = new CompositeDidResolver();
        composite.Register("did:key:", new DidKeyResolver());
        if (didWeb is not null)
            composite.Register("did:web:", didWeb);
        return composite;
    }

    private VerificationService Verifier(
        IDidResolver resolver, IRevocationService? revocations = null, IRootCapabilityResolver? roots = null) =>
        new(resolver, revocations ?? new RevocationService(_revocations), _nonces, nonceWindow: null, logger: _log,
            rootResolver: roots ?? _roots);

    private async Task<Capability> GrantToAsync(string invoker)
    {
        var owner = RegisterRealDidKey();
        var capabilities = new CapabilityService(new SigningService(_signerKeys, _signerKeys));
        var root = _roots.Register(await capabilities.CreateRootCapabilityAsync(owner, Target));
        return await capabilities.DelegateCapabilityAsync(root, invoker, new[] { "read" }, DateTime.UtcNow.AddDays(1));
    }

    /// <summary>
    /// One signed request, ready to verify more than once. The proof is signed under
    /// <paramref name="verificationMethod"/> when given, so its signature is authentic for that method and only the
    /// key lookup can refuse it; <paramref name="editProof"/> changes it after signing.
    /// </summary>
    private async Task<Func<VerificationService, Task<VerificationResult>>> InvokeAsync(
        Path path, Capability grant, string invoker, string? verificationMethod = null, Action<Proof>? editProof = null)
    {
        var signer = new NamedMethodSigner(_signerKeys, verificationMethod);
        var signing = new SigningService(signer, signer);
        if (path == Path.Envelope)
        {
            var invocation = new Invocation
            {
                Capability = InvocationCapability.FromCapability(grant), CapabilityAction = "read", InvocationTarget = Target
            };
            invocation.Proof = await signing.SignInvocationAsync(invocation, invoker);
            editProof?.Invoke(invocation.Proof);
            return verifier => verifier.VerifyInvocationDetailedAsync(invocation, grant);
        }

        var document = await signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(grant), "read", Target, invoker);
        if (editProof is not null)
        {
            // The two members these tests edit; the rest of the wire proof stays as signed.
            var edited = new Proof { Type = "Ed25519Signature2020", VerificationMethod = "unchanged" };
            editProof(edited);
            if (edited.Type != "Ed25519Signature2020")
                document["proof"]!["type"] = edited.Type;
            if (edited.VerificationMethod != "unchanged")
                document["proof"]!["verificationMethod"] = edited.VerificationMethod;
        }

        return verifier => verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", Target);
    }

    public static TheoryData<Path, string> PermanentFailures()
    {
        var data = new TheoryData<Path, string>();
        foreach (var path in Enum.GetValues<Path>())
            foreach (var name in new[]
                     {
                         "malformed did:key", "fragment not in the document", "did:web without a composite",
                         "did:web not registered", "P-521 did:key", "BLS did:key", "empty", "null"
                     })
                data.Add(path, name);
        return data;
    }

    [Theory]
    [MemberData(nameof(PermanentFailures))]
    public async Task InvokerKeyNeverResolves_IsInvalidSignature(Path path, string failure)
    {
        var good = RegisterRealDidKey();
        string invoker = good;
        string? method = null;
        Action<Proof>? edit = null;
        IDidResolver resolver = new DidKeyResolver();
        var reason = "names no usable key";
        switch (failure)
        {
            case "malformed did:key": invoker = RegisterSigner("did:key:z6MkNotAKey"); break;
            case "fragment not in the document": method = $"{good}#z6MkSomeOtherKey"; break;
            case "did:web without a composite": invoker = RegisterSigner(DidWeb); break;
            case "did:web not registered": invoker = RegisterSigner(DidWeb); resolver = Composite(); break;
            case "P-521 did:key": invoker = RegisterSigner(DidKey(KeyType.P521)); break;
            case "BLS did:key": invoker = RegisterSigner(DidKey(KeyType.Bls12381G2)); break;
            case "empty": edit = proof => proof.VerificationMethod = ""; reason = "no verificationMethod"; break;
            case "null": edit = proof => proof.VerificationMethod = null!; reason = "no verificationMethod"; break;
        }

        var grant = await GrantToAsync(invoker);
        var verifier = Verifier(resolver);
        (await verifier.VerifyCapabilityChainDetailedAsync(grant)).Outcome.Should().Be(VerificationOutcome.Valid,
            "the chain never resolves the invoker's key, so only the invocation can be refused");

        var result = await (await InvokeAsync(path, grant, invoker, method, edit))(verifier);

        result.Outcome.Should().Be(VerificationOutcome.InvalidSignature, result.Message);
        result.Message.Should().Contain(reason, "the key lookup, not the signature check, refused it");
        _nonces.Writes.Should().Be(0);
        _log.Entries.Should().NotContain(e => e.Level >= LogLevel.Warning, "any client can send this");
        _log.Entries.Should().ContainSingle().Which.Message.Should().Contain(reason);
    }

    [Theory]
    [InlineData(Path.Envelope)]
    [InlineData(Path.DataIntegrity)]
    public async Task NativeLibraryDoesNotLoad_IsCouldNotVerify_ForAKeyThatIsFine(Path path)
    {
        // NetDid reports this as internalError in the resolution metadata, beside answers such as invalidDid.
        var keys = new UnloadableKeyGenerator();
        var resolver = new DidKeyResolver(new NetDid.Method.Key.DidKeyMethod(keys));
        var invoker = RegisterRealDidKey();
        var invoke = await InvokeAsync(path, await GrantToAsync(invoker), invoker);
        var verifier = new VerificationService(resolver, new RevocationService(_revocations), _nonces, nonceWindow: null,
            logger: _log, relationshipResolver: new DidKeyResolver(), rootResolver: _roots);

        // Only the invoker's lookup fails: the delegator's comes first and is let through.
        keys.LoadedFor = 1;
        var result = await invoke(verifier);

        result.Outcome.Should().Be(VerificationOutcome.CouldNotVerify, result.Message);
        _log.Entries.Should().ContainSingle().Which.Level.Should().Be(LogLevel.Warning);
        _nonces.Writes.Should().Be(0);

        keys.LoadedFor = int.MaxValue;
        (await invoke(verifier)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Theory]
    [InlineData(KeyType.Ed25519, "internalError", true)]
    [InlineData(KeyType.P256, "internalError", true)]
    [InlineData(KeyType.Ed25519, "invalidDid", false)]
    [InlineData(KeyType.Bls12381G1, "internalError", false)]
    [InlineData(KeyType.Bls12381G2, "internalError", false)]
    public void ResolutionFailure_IsAFaultOnlyForAKeyTypeZcapAccepts(KeyType keyType, string error, bool fault)
    {
        // A platform without the BLS library (Windows on Arm) reports internalError for every BLS did:key. Any client
        // can name one and no retry helps. NetDid loads that library itself, so the metadata is given here.
        var failure = DidKeyResolver.ResolutionFailure(DidKey(keyType), error);

        (failure.InnerException is not null).Should().Be(fault);
    }

    /// <summary>Derives the X25519 key of a did:key document <see cref="LoadedFor"/> times, then fails to load.</summary>
    private sealed class UnloadableKeyGenerator : IKeyGenerator
    {
        public int LoadedFor { get; set; }

        public KeyPair Generate(KeyType keyType) => KeyGen.Generate(keyType);
        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey) => KeyGen.FromPrivateKey(keyType, privateKey);
        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey) => KeyGen.FromPublicKey(keyType, publicKey);
        public KeyPair DeriveX25519FromEd25519(KeyPair keyPair) => KeyGen.DeriveX25519FromEd25519(keyPair);
        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> publicKey) =>
            LoadedFor-- > 0 ? KeyGen.DeriveX25519PublicKeyFromEd25519(publicKey) : throw new DllNotFoundException("libsodium");
    }

    [Theory]
    [InlineData(Path.Envelope)]
    [InlineData(Path.DataIntegrity)]
    public async Task InvokerKeyResolves_IsValid(Path path)
    {
        var invoker = RegisterRealDidKey();
        var invoke = await InvokeAsync(path, await GrantToAsync(invoker), invoker);

        (await invoke(Verifier(new DidKeyResolver()))).Outcome.Should().Be(VerificationOutcome.Valid);
        _nonces.Writes.Should().Be(1);
    }

    public static TheoryData<Path, string, LogLevel> Faults()
    {
        var data = new TheoryData<Path, string, LogLevel>();
        foreach (var path in Enum.GetValues<Path>())
        {
            data.Add(path, "network", LogLevel.Warning);
            data.Add(path, "timeout", LogLevel.Warning);
            data.Add(path, "no key", LogLevel.Warning);
            data.Add(path, "wrapped network", LogLevel.Warning);
            data.Add(path, "parse error", LogLevel.Debug);
        }

        return data;
    }

    internal static void Break<T>(FaultingKeyResolver<T> resolver, string did, string fault)
        where T : IDidResolver, NetDid.Core.Resolution.IVerificationRelationshipResolver
    {
        switch (fault)
        {
            case "network": resolver.Fail(did, new HttpRequestException("host unreachable")); break;
            case "timeout": resolver.TimeOut(did); break;
            case "no key": resolver.Failures[did] = () => Task.FromResult<ResolvedKey>(null!); break;
            case "wrapped network":
                resolver.Fail(did, new CapabilityValidationException("lookup failed", new HttpRequestException("host unreachable")));
                break;
            case "parse error": resolver.Fail(did, new FormatException("unreadable DID document")); break;
            default: throw new ArgumentOutOfRangeException(nameof(fault), fault, null);
        }
    }

    [Theory]
    [MemberData(nameof(Faults))]
    public async Task ResolverFault_StaysCouldNotVerify_AndTheSameRequestVerifiesOnceItEnds(Path path, string fault, LogLevel level)
    {
        var alice = DidWebIdentities.Create(_signerKeys, DidWeb);
        var web = new FaultingKeyResolver<StaticDidWebAdapter>(new StaticDidWebAdapter(alice.Document));
        Break(web, DidWeb, fault);
        var verifier = Verifier(Composite(web));
        var invoke = await InvokeAsync(path, await GrantToAsync(DidWeb), DidWeb);

        var result = await invoke(verifier);

        result.Outcome.Should().Be(VerificationOutcome.CouldNotVerify, result.Message);
        _nonces.Writes.Should().Be(0);
        _log.Entries.Should().ContainSingle().Which.Level.Should().Be(level);

        web.Failures.Clear();
        (await invoke(verifier)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Theory]
    [InlineData(Path.Envelope)]
    [InlineData(Path.DataIntegrity)]
    public async Task UnsupportedProofType_IsInvalidSignature_WithoutResolvingAKey(Path path)
    {
        var alice = DidWebIdentities.Create(_signerKeys, DidWeb);
        var web = new FaultingKeyResolver<StaticDidWebAdapter>(new StaticDidWebAdapter(alice.Document));
        var invoke = await InvokeAsync(
            path, await GrantToAsync(DidWeb), DidWeb, editProof: proof => proof.Type = "JsonWebSignature2020");

        var result = await invoke(Verifier(Composite(web)));

        result.Outcome.Should().Be(VerificationOutcome.InvalidSignature, result.Message);
        result.Message.Should().Contain("Unsupported invocation proof type");
        web.KeyLookups.Should().BeEmpty("no key makes an unsupported type verify, so a client cannot cause a lookup");
    }

    [Theory]
    [InlineData(Path.Envelope, "root resolver")]
    [InlineData(Path.Envelope, "revocation service")]
    [InlineData(Path.Envelope, "nonce store")]
    [InlineData(Path.DataIntegrity, "root resolver")]
    [InlineData(Path.DataIntegrity, "revocation service")]
    [InlineData(Path.DataIntegrity, "nonce store")]
    public async Task ValidationExceptionOutsideKeyResolution_StaysCouldNotVerify(Path path, string source)
    {
        var failure = new CapabilityValidationException($"{source} failed");
        var invoker = RegisterRealDidKey();
        var invoke = await InvokeAsync(path, await GrantToAsync(invoker), invoker);
        if (source == "nonce store")
            _nonces.Failure = failure;
        var verifier = Verifier(
            new DidKeyResolver(),
            source == "revocation service" ? new ThrowingLookups(failure) : null,
            source == "root resolver" ? new ThrowingRoots(failure) : null);

        var result = await invoke(verifier);

        result.Outcome.Should().Be(VerificationOutcome.CouldNotVerify);
        result.Message.Should().Be(failure.Message);
    }

    [Theory]
    [InlineData("did:key:z6MkNotAKey", "names no usable key")]
    [InlineData("", "no verificationMethod")]
    public async Task Revoke_UnresolvableKey_IsRefused_LogsReason_RecordsNothing(string method, string reason)
    {
        var holder = RegisterRealDidKey();
        var grant = await GrantToAsync(holder);
        var request = await new SigningService(_signerKeys, _signerKeys).SignRevocationAsync(grant.Id, holder, Target);
        var verifier = Verifier(new DidKeyResolver());
        var genuine = request.Proof!.VerificationMethod;
        request.Proof.VerificationMethod = method;

        (await verifier.RevokeCapabilityAsync(grant, request)).Should().BeFalse();

        _log.Entries.Should().ContainSingle().Which.Should().Match<(LogLevel Level, Exception? Exception, string Message)>(
            e => e.Level == LogLevel.Debug && e.Message.Contains(reason));
        _nonces.Writes.Should().Be(0);
        (await verifier.VerifyCapabilityChainDetailedAsync(grant)).Outcome.Should().Be(VerificationOutcome.Valid);

        request.Proof.VerificationMethod = genuine;
        (await verifier.RevokeCapabilityAsync(grant, request)).Should().BeTrue("only the verificationMethod was wrong");
        (await verifier.VerifyCapabilityChainDetailedAsync(grant)).Outcome.Should().Be(VerificationOutcome.Revoked);
    }

    /// <summary>Signs with the provider's keys and states <paramref name="method"/> as the verification method.</summary>
    private sealed class NamedMethodSigner(InMemoryDidProvider keys, string? method) : IDidSigner, IDidResolver
    {
        public Task<SignatureResult> SignAsync(string did, byte[] data) => keys.SignAsync(did, data);
        public Task<ResolvedKey> ResolvePublicKeyAsync(string did) => keys.ResolvePublicKeyAsync(did);
        public Task<string> GetVerificationMethodAsync(string did) =>
            method is null ? keys.GetVerificationMethodAsync(did) : Task.FromResult(method);
    }

    internal sealed class CountingNonceStore : INonceStore
    {
        private readonly InMemoryNonceStore _inner = new();
        public int Writes { get; private set; }
        public DateTime? LastEnd { get; private set; }
        public Exception? Failure { get; set; }

        public Task<bool> TryMarkAsUsedAsync(string nonce, DateTime? expiresAt = null, CancellationToken cancellationToken = default)
        {
            if (Failure is not null)
                throw Failure;
            Writes++;
            LastEnd = expiresAt;
            return _inner.TryMarkAsUsedAsync(nonce, expiresAt, cancellationToken);
        }
    }

    private sealed class ThrowingLookups(Exception failure) : IRevocationService
    {
        public Task<RevocationRecord> RevokeAsync(RevocationRequest request, CancellationToken cancellationToken = default) => throw failure;
        public Task<RevocationRecord?> GetRevocationAsync(string capabilityId, RevocationScope scope, CancellationToken cancellationToken = default) => throw failure;
        public Task<bool> IsRevokedAsync(string capabilityId, RevocationScope scope, CancellationToken cancellationToken = default) => throw failure;
        public Task<RevocationRecord?> FindRevocationAsync(IReadOnlyList<RevocationLookup> lookups, CancellationToken cancellationToken = default) => throw failure;
    }

    private sealed class ThrowingRoots(Exception failure) : IRootCapabilityResolver
    {
        public Task<Capability?> ResolveRootAsync(string rootCapabilityId) => throw failure;
    }
}

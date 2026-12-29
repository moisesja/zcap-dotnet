using FluentAssertions;
using NetCid;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Method.Key;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;
using Xunit;

namespace ZcapLd.Core.Tests.Integration;

/// <summary>
/// Integration tests verifying the DidKeyResolver adapter correctly
/// delegates to NetDid's DidKeyMethod for did:key resolution.
/// </summary>
public class NetDidIntegrationTests
{
    private readonly DidKeyResolver _resolver = new();
    private readonly DefaultKeyGenerator _keyGen = new();

    #region Ed25519 Resolution

    [Fact]
    public async Task ResolvePublicKeyAsync_Ed25519_ShouldReturnCorrectKeyTypeAndBytes()
    {
        // Arrange
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";

        // Act
        var resolved = await _resolver.ResolvePublicKeyAsync(did);

        // Assert
        resolved.KeyType.Should().Be("Ed25519VerificationKey2020");
        resolved.PublicKeyBytes.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public async Task ResolvePublicKeyAsync_Ed25519_WithVerificationMethodFragment_ShouldResolve()
    {
        // Arrange
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";
        var verificationMethod = $"{did}#{keyPair.MultibasePublicKey}";

        // Act
        var resolved = await _resolver.ResolvePublicKeyAsync(verificationMethod);

        // Assert
        resolved.KeyType.Should().Be("Ed25519VerificationKey2020");
        resolved.PublicKeyBytes.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public async Task ResolvePublicKeyAsync_X25519KeyAgreementFragment_ReturnsX25519KeyNotEd25519()
    {
        // Issue #67: an Ed25519 did:key resolves to two verification methods — the Ed25519
        // signing key and a derived X25519 key-agreement key. Resolving a specific method by
        // #fragment must return THAT method's key, not always the first one.
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";

        var didKeyMethod = new DidKeyMethod(new DefaultKeyGenerator());
        var doc = await didKeyMethod.ResolveAsync(did);
        var vms = doc.DidDocument!.VerificationMethod!;
        vms.Count.Should().BeGreaterThanOrEqualTo(2,
            "an Ed25519 did:key derives an X25519 key-agreement verification method");

        var first = await _resolver.ResolvePublicKeyAsync(vms[0].Id);
        var second = await _resolver.ResolvePublicKeyAsync(vms[1].Id);

        first.KeyType.Should().Be("Ed25519VerificationKey2020");
        second.KeyType.Should().Be("X25519KeyAgreementKey2020",
            "the X25519 fragment must resolve to the X25519 key, not the first (Ed25519) method");
        second.PublicKeyBytes.Should().NotEqual(first.PublicKeyBytes);
    }

    [Fact]
    public async Task ResolvePublicKeyAsync_UnknownFragment_Throws()
    {
        // Issue #67: a fragment that matches no verification method must throw, not silently
        // substitute the first method.
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";
        var bogus = $"{did}#zNotARealFragment";

        var act = async () => await _resolver.ResolvePublicKeyAsync(bogus);
        await act.Should().ThrowAsync<CapabilityValidationException>();
    }

    [Fact]
    public async Task ResolvePublicKeyAsync_EmptyFragment_Throws()
    {
        // Issue #67 hardening: a trailing '#' with no fragment names no verification method and
        // must fail closed, not fall back to the primary method.
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";
        var emptyFragment = $"{did}#";

        var act = async () => await _resolver.ResolvePublicKeyAsync(emptyFragment);
        await act.Should().ThrowAsync<CapabilityValidationException>();
    }

    [Fact]
    public async Task ResolvePublicKeyAsync_MultipleHashFragment_Throws()
    {
        // Issue #67 hardening: input with more than one '#' splits at the first one; the resulting
        // fragment matches no verification method and must fail closed rather than mis-resolve.
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";
        var malformed = $"{did}#a#b";

        var act = async () => await _resolver.ResolvePublicKeyAsync(malformed);
        await act.Should().ThrowAsync<CapabilityValidationException>();
    }

    [Fact]
    public async Task DidKeyDocument_DerivedX25519Method_IsNotListedUnderCapabilityRelationships()
    {
        // Issue #67 defense-in-depth guard: the fix returns the correct key per #fragment, and the
        // verifier's relationship gate (Issue #65) is the second line of defense — it relies on the
        // derived X25519 key-agreement method NOT appearing under capabilityInvocation /
        // capabilityDelegation in a did:key document. If a future NetDid change placed it there,
        // that backstop would silently erode; this test pins the assumption against NetDid 1.3.1.
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";

        var didKeyMethod = new DidKeyMethod(new DefaultKeyGenerator());
        var doc = (await didKeyMethod.ResolveAsync(did)).DidDocument!;
        var vms = doc.VerificationMethod!;
        vms.Count.Should().BeGreaterThanOrEqualTo(2,
            "an Ed25519 did:key derives an X25519 key-agreement verification method");

        // Identify the X25519 method by its resolved key type (not by index position).
        var x25519Id = vms[1].Id;
        (await _resolver.ResolvePublicKeyAsync(x25519Id)).KeyType
            .Should().Be("X25519KeyAgreementKey2020");

        static IEnumerable<string> Ids(IReadOnlyList<VerificationRelationshipEntry>? entries) =>
            (entries ?? Array.Empty<VerificationRelationshipEntry>())
                .Select(e => e.IsReference ? e.Reference! : e.EmbeddedMethod!.Id);

        Ids(doc.CapabilityInvocation).Should().NotContain(x25519Id,
            "a key-agreement method must never authorize capability invocation");
        Ids(doc.CapabilityDelegation).Should().NotContain(x25519Id,
            "a key-agreement method must never authorize capability delegation");
        Ids(doc.KeyAgreement).Should().Contain(x25519Id,
            "the derived X25519 method belongs under keyAgreement");
    }

    #endregion

    #region P-256 Resolution

    [Fact]
    public async Task ResolvePublicKeyAsync_P256_ShouldReturnCorrectKeyTypeAndBytes()
    {
        // Arrange
        var keyPair = _keyGen.Generate(KeyType.P256);
        var did = $"did:key:{keyPair.MultibasePublicKey}";

        // Act
        var resolved = await _resolver.ResolvePublicKeyAsync(did);

        // Assert
        resolved.KeyType.Should().Be("EcdsaSecp256r1VerificationKey2019");
        resolved.PublicKeyBytes.Should().Equal(keyPair.PublicKey);
    }

    #endregion

    #region Round-trip: Generate → Resolve → Sign → Verify

    [Fact]
    public async Task RoundTrip_GenerateDidKey_ResolveAndVerifySignature()
    {
        // Arrange — generate an Ed25519 key pair and build a did:key
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";
        var data = "Hello, ZCAP-LD!"u8.ToArray();

        // Act — resolve the DID and sign data with the private key
        var resolved = await _resolver.ResolvePublicKeyAsync(did);
        var crypto = new DefaultCryptoProvider();
        var signature = crypto.Sign(KeyType.Ed25519, keyPair.PrivateKey, data);

        // Assert — verify the signature with the resolved public key
        var isValid = crypto.Verify(KeyType.Ed25519, resolved.PublicKeyBytes, data, signature);
        isValid.Should().BeTrue();
    }

    #endregion

    #region GetVerificationMethodAsync

    [Fact]
    public async Task GetVerificationMethodAsync_ShouldReturnDidWithFragment()
    {
        // Arrange
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var did = $"did:key:{keyPair.MultibasePublicKey}";

        // Act
        var vm = await _resolver.GetVerificationMethodAsync(did);

        // Assert
        vm.Should().Be($"{did}#{keyPair.MultibasePublicKey}");
    }

    #endregion

    #region One DID string per key (#174)

    // did:key v0.9 lists every key type zcap supports under the base58btc header, "so that each public key
    // has exactly one did:key value". Before NetDid 5.0.0 the other multibase spellings of a key resolved and
    // were authorized, so one key could act under several DID strings and pass a check that compares them,
    // such as a deny list.

    public static TheoryData<KeyType, MultibaseEncoding> AliasSpellings()
    {
        var data = new TheoryData<KeyType, MultibaseEncoding>();
        foreach (var keyType in new[] { KeyType.Ed25519, KeyType.P256 })
            foreach (var encoding in new[] { MultibaseEncoding.Base64Url, MultibaseEncoding.Base32Lower, MultibaseEncoding.Base36Lower })
                data.Add(keyType, encoding);
        return data;
    }

    private static string Spell(KeyPair keyPair, MultibaseEncoding encoding) =>
        $"did:key:{Multibase.Encode(Multibase.Decode(keyPair.MultibasePublicKey), encoding)}";

    [Theory]
    [MemberData(nameof(AliasSpellings))]
    public async Task ResolvePublicKeyAsync_KeyInAnotherMultibase_IsRefused(KeyType keyType, MultibaseEncoding encoding)
    {
        var alias = Spell(_keyGen.Generate(keyType), encoding);

        var act = async () => await _resolver.ResolvePublicKeyAsync(alias);

        await act.Should().ThrowAsync<CapabilityValidationException>();
    }

    [Theory]
    [MemberData(nameof(AliasSpellings))]
    public async Task VerifyChain_DelegatedByAControllerInAnotherMultibase_IsDenied(KeyType keyType, MultibaseEncoding encoding)
    {
        // The same key signs both chains; only the spelling of the root controller's DID differs.
        var keyPair = _keyGen.Generate(keyType);

        (await VerifyChainDelegatedBy(keyPair, MultibaseEncoding.Base58Btc))
            .Should().Be(VerificationOutcome.Valid, "the base58btc spelling is the key's did:key");
        (await VerifyChainDelegatedBy(keyPair, encoding))
            .Should().Be(VerificationOutcome.InvalidDelegation,
                "no other spelling is a did:key, so the delegation proof names no key; a denial, not CouldNotVerify");
    }

    private async Task<VerificationOutcome> VerifyChainDelegatedBy(KeyPair keyPair, MultibaseEncoding encoding)
    {
        var controller = Spell(keyPair, encoding);
        var keys = new InMemoryDidProvider(); // signs under any registered DID string; the verifier resolves for real
        keys.RegisterKey(controller, keyPair.PrivateKey, keyPair.KeyType);
        var capabilities = new CapabilityService(new SigningService(keys, keys));
        var root = await capabilities.CreateRootCapabilityAsync(controller, "https://example.com/api/items");
        var delegated = await capabilities.DelegateCapabilityAsync(
            root, keys.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));

        return (await new VerificationService(_resolver).VerifyCapabilityChainDetailedAsync(delegated, root)).Outcome;
    }

    [Theory]
    [MemberData(nameof(AliasSpellings))]
    public async Task VerifyInvocation_ByARecipientInAnotherMultibase_IsDeniedThoughTheChainIsValid(
        KeyType keyType, MultibaseEncoding encoding)
    {
        // Chain verification never resolves the leaf's controller, so only an invocation exposes the alias.
        var keyPair = _keyGen.Generate(keyType);

        (await VerifyInvokedBy(keyPair, MultibaseEncoding.Base58Btc)).Should().Be(
            (VerificationOutcome.Valid, VerificationOutcome.Valid, VerificationOutcome.Valid));
        (await VerifyInvokedBy(keyPair, encoding)).Should().Be(
            (VerificationOutcome.Valid, VerificationOutcome.InvalidSignature, VerificationOutcome.InvalidSignature),
            "an invoker whose key can never resolve is denied for good on both invocation paths (#179)");
    }

    private async Task<(VerificationOutcome Chain, VerificationOutcome Envelope, VerificationOutcome DataIntegrity)>
        VerifyInvokedBy(KeyPair keyPair, MultibaseEncoding encoding)
    {
        const string target = "https://example.com/api/items";
        var recipient = Spell(keyPair, encoding);
        var keys = new InMemoryDidProvider();
        keys.RegisterKey(recipient, keyPair.PrivateKey, keyPair.KeyType);
        var signing = new SigningService(keys, keys);
        var capabilities = new CapabilityService(signing);
        var root = keys.RegisterRoot(await capabilities.CreateRootCapabilityAsync(keys.GenerateDidKey(), target));
        var delegated = await capabilities.DelegateCapabilityAsync(
            root, recipient, new[] { "read" }, DateTime.UtcNow.AddDays(1));

        var envelope = new Invocation
        {
            Capability = InvocationCapability.FromCapability(delegated),
            CapabilityAction = "read",
            InvocationTarget = target
        };
        envelope.Proof = await signing.SignInvocationAsync(envelope, recipient);
        var document = await signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(delegated), "read", target, recipient);

        var verifier = new VerificationService(
            _resolver, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore(), rootResolver: keys);
        return (
            (await verifier.VerifyCapabilityChainDetailedAsync(delegated)).Outcome,
            (await verifier.VerifyInvocationDetailedAsync(envelope, delegated)).Outcome,
            (await verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", target)).Outcome);
    }

    #endregion

    #region Error Handling

    [Fact]
    public async Task ResolvePublicKeyAsync_NonDidKeyDid_ShouldThrowCapabilityValidationException()
    {
        // Act & Assert
        var act = async () => await _resolver.ResolvePublicKeyAsync("did:web:example.com");
        await act.Should().ThrowAsync<CapabilityValidationException>()
            .WithMessage("*only handles did:key*");
    }

    [Fact]
    public async Task ResolvePublicKeyAsync_InvalidDidKey_ShouldThrowCapabilityValidationException()
    {
        // Arrange — valid did:key prefix but invalid multibase content
        var invalidDid = "did:key:abc123";

        // Act & Assert
        var act = async () => await _resolver.ResolvePublicKeyAsync(invalidDid);
        await act.Should().ThrowAsync<CapabilityValidationException>();
    }

    [Fact]
    public async Task ResolvePublicKeyAsync_EmptyString_ShouldThrowArgumentException()
    {
        // Act & Assert
        var act = async () => await _resolver.ResolvePublicKeyAsync("");
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task ResolvePublicKeyAsync_NullString_ShouldThrowArgumentException()
    {
        // Act & Assert
        var act = async () => await _resolver.ResolvePublicKeyAsync(null!);
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public void GetVerificationMethodAsync_NonDidKeyDid_ShouldThrow()
    {
        // Act & Assert
        var act = async () => await _resolver.GetVerificationMethodAsync("did:web:example.com");
        act.Should().ThrowAsync<CapabilityValidationException>();
    }

    #endregion

    #region KeyType Mapping

    [Theory]
    [InlineData(KeyType.Ed25519, "Ed25519VerificationKey2020")]
    [InlineData(KeyType.P256, "EcdsaSecp256r1VerificationKey2019")]
    public async Task ResolvePublicKeyAsync_ShouldMapKeyTypeCorrectly(KeyType keyType, string expectedKeyTypeString)
    {
        // Arrange
        var keyPair = _keyGen.Generate(keyType);
        var did = $"did:key:{keyPair.MultibasePublicKey}";

        // Act
        var resolved = await _resolver.ResolvePublicKeyAsync(did);

        // Assert
        resolved.KeyType.Should().Be(expectedKeyTypeString);
    }

    #endregion
}

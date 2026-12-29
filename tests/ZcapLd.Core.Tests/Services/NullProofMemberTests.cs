using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// JSON null makes no RDF statement, so a holder can add <c>"expires": null</c> to a signed proof without
/// breaking its signature (#176). The profile refuses a null extension member on every proof path, typed
/// and as wire JSON. Members the typed <see cref="Proof"/> models keep reading null as absent.
/// </summary>
public class NullProofMemberTests
{
    private const string Target = "https://null-member.example/resource";
    private static readonly JsonElement Null = JsonDocument.Parse("null").RootElement.Clone();

    private readonly InMemoryDidProvider _did = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;

    public NullProofMemberTests()
    {
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
    }

    private VerificationService Verifier() =>
        new(_did, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore());

    // Terms the suite context defines, terms zcap/v1 defines, and one no context defines.
    public static TheoryData<string> Members => new()
    {
        "expires", "domain", "nonce", "challenge", "id", "previousProof", "cryptosuite", "invoker", "publicAlias", "foo",
    };

    private async Task<(Capability Root, Capability Link, string Owner, string Holder)> LinkAsync()
    {
        var owner = _did.GenerateDidKey();
        var holder = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(owner, Target));
        var link = await _caps.DelegateCapabilityAsync(root, holder, new[] { "read" }, DateTime.UtcNow.AddDays(2));
        return (root, link, owner, holder);
    }

    private static void ShouldBeNullMember(VerificationResult result)
    {
        result.Outcome.Should().Be(VerificationOutcome.MalformedCapability);
        result.Message.Should().Contain(CapabilityProfile.NullProofMemberMessage);
    }

    private async Task AssertDelegationRefusedAsync(Capability capability)
    {
        ShouldBeNullMember(await Verifier().VerifyCapabilityChainDetailedAsync(capability));
        ShouldBeNullMember(await Verifier().VerifyCapabilityProofDetailedAsync(capability));
    }

    [Theory(DisplayName = "A null member added to a delegation proof is refused, and removing it restores the proof")]
    [MemberData(nameof(Members))]
    public async Task DelegationProof(string member)
    {
        var (_, link, _, _) = await LinkAsync();

        var altered = CapabilityJson.Edit(link, node => node["proof"]![member] = null);
        await AssertDelegationRefusedAsync(altered);

        altered.Proof!.Primary.AdditionalProperties!.Remove(member);
        (await Verifier().VerifyCapabilityChainDetailedAsync(altered)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Theory(DisplayName = "One null member refuses the whole proof set, whichever proof carries it")]
    [InlineData(0)]
    [InlineData(1)]
    public async Task ProofArray(int index)
    {
        var a = _did.GenerateDidKey();
        var b = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(new[] { a, b }, Target));
        var link = await _caps.DelegateCapabilityAsync(
            root, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(2), signerDid: a);
        var second = await _signing.SignCapabilityAsync(link, b, Proof.CapabilityDelegationPurpose, new object[] { root.Id });
        link.Proof = ProofSet.FromValues(new[] { link.Proof!.Primary, second });
        (await Verifier().VerifyCapabilityChainDetailedAsync(link)).Outcome.Should().Be(VerificationOutcome.Valid);

        await AssertDelegationRefusedAsync(CapabilityJson.Edit(link, node => node["proof"]![index]!["expires"] = null));
    }

    [Theory(DisplayName = "A null member on an embedded ancestor's proof is refused as wire JSON and as a typed parent")]
    [MemberData(nameof(Members))]
    public async Task EmbeddedAncestorProof(string member)
    {
        var (root, parent, _, holder) = await LinkAsync();
        var middle = await _caps.DelegateCapabilityAsync(parent, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var middleHolder = middle.Controller!.Primary;
        var leaf = await _caps.DelegateCapabilityAsync(middle, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddHours(1));
        (await Verifier().VerifyCapabilityChainDetailedAsync(leaf)).Outcome.Should().Be(VerificationOutcome.Valid);

        await AssertDelegationRefusedAsync(CapabilityJson.Edit(middle,
            node => node["proof"]!["capabilityChain"]![1]!["proof"]![member] = null));
        await AssertDelegationRefusedAsync(CapabilityJson.Edit(leaf,
            node => node["proof"]!["capabilityChain"]![2]!["proof"]!["capabilityChain"]![1]!["proof"]![member] = null));

        // The typed representation, and issuance over it.
        parent.Proof!.Primary.AdditionalProperties = new() { [member] = Null };
        middle.Proof!.Primary.CapabilityChain = new object[] { root.Id, parent };
        await AssertDelegationRefusedAsync(middle);
        var delegate_ = () => _caps.DelegateCapabilityAsync(parent, middleHolder, new[] { "read" }, DateTime.UtcNow.AddHours(1), signerDid: holder);
        (await delegate_.Should().ThrowAsync<CapabilityValidationException>())
            .WithMessage($"*{CapabilityProfile.NullProofMemberMessage}*");
    }

    [Theory(DisplayName = "A null member is refused on both invocation paths, on the proof and on the embedded capability's")]
    [MemberData(nameof(Members))]
    public async Task InvocationProof(string member)
    {
        var (_, link, _, holder) = await LinkAsync();
        var envelope = _caps.CreateInvocation(link, "read");
        envelope.Proof = await _signing.SignInvocationAsync(envelope, holder);
        var document = await _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(link), "read", Target, holder);
        (await Verifier().VerifyInvocationDetailedAsync(envelope, link)).Outcome.Should().Be(VerificationOutcome.Valid);
        (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", new[] { Target })).Outcome.Should().Be(VerificationOutcome.Valid);

        var alteredDocument = document.DeepClone().AsObject();
        alteredDocument["proof"]![member] = null;
        ShouldBeNullMember(await Verifier().VerifyCapabilityInvocationDetailedAsync(alteredDocument, "read", new[] { Target }));
        alteredDocument = document.DeepClone().AsObject();
        alteredDocument["proof"]!["capability"]!["proof"]![member] = null;
        ShouldBeNullMember(await Verifier().VerifyCapabilityInvocationDetailedAsync(alteredDocument, "read", new[] { Target }));

        var altered = Wire(envelope, node => node["capability"]!["proof"]![member] = null);
        ShouldBeNullMember(await Verifier().VerifyInvocationDetailedAsync(altered, link));
        altered = Wire(envelope, node => node["proof"]![member] = null);
        ShouldBeNullMember(await Verifier().VerifyInvocationDetailedAsync(altered, link));
    }

    [Theory(DisplayName = "A null member is refused on a signed revocation request and on the capability it presents")]
    [MemberData(nameof(Members))]
    public async Task RevocationRequest(string member)
    {
        var (_, link, owner, _) = await LinkAsync();
        var request = await _signing.SignRevocationAsync(link.Id, owner, Target);
        var verifier = Verifier();

        (await verifier.RevokeCapabilityAsync(link, Wire(request, node => node["proof"]![member] = null))).Should().BeFalse();
        (await verifier.RevokeCapabilityAsync(CapabilityJson.Edit(link, node => node["proof"]![member] = null), request)).Should().BeFalse();
        (await verifier.IsCapabilityRevokedAsync(link.Id, RevocationScope.Delegated(owner))).Should().BeFalse();

        (await verifier.RevokeCapabilityAsync(link, request)).Should().BeTrue("only the null member was at fault");
    }

    // Metadata is one JSON literal, so a null in it is signed like any other value. The profile lets it through as
    // data, and the revocation path, which records strings only, refuses the request with or without a signature.
    [Theory(DisplayName = "A null inside a revocation's metadata is signed, and the request is refused")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RevocationMetadata_NullValue(bool signed)
    {
        var (_, link, owner, _) = await LinkAsync();
        Task<Invocation> Request(string? note) => _signing.SignRevocationAsync(
            link.Id, owner, Target, metadata: new Dictionary<string, string> { ["ticket"] = "T-1", ["note"] = note! });
        static byte[] Bytes(Invocation request) => ProofSigningPayloadBuilder.CanonicalizeInvocationPayload(
            request, request.Proof!, new RdfcDocumentCanonicalizer());

        var original = await Request("x");
        var request = signed
            ? await Request(null)
            : Wire(original, node => node["proof"]!["revocationMetadata"]!["note"] = null);
        CapabilityProfile.GetProofRejectionReason(request.Proof).Should().BeNull();
        var without = Wire(request, node => node["proof"]!["revocationMetadata"]!.AsObject().Remove("note"));
        Bytes(request).Should().NotEqual(Bytes(without), "the null is part of the signed literal");

        var verifier = Verifier();
        (await verifier.RevokeCapabilityAsync(link, request)).Should().BeFalse();
        (await verifier.IsCapabilityRevokedAsync(link.Id, RevocationScope.Delegated(owner))).Should().BeFalse();
        (await verifier.RevokeCapabilityAsync(link, original)).Should().BeTrue("only the null was at fault");
    }

    [Fact(DisplayName = "Members the typed proof models read null as absent, at the leaf and in an embedded ancestor")]
    public async Task ModeledMembers_ReadNullAsAbsent()
    {
        CapabilityProfile.ModeledProofMembers.Should().BeEquivalentTo(
            "type", "created", "proofPurpose", "verificationMethod", "capabilityChain", "proofValue",
            "capability", "invocationTarget", "capabilityAction");

        var (_, parent, _, _) = await LinkAsync();
        var child = await _caps.DelegateCapabilityAsync(parent, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));

        foreach (var candidate in new[]
                 {
                     CapabilityJson.Edit(parent, node => node["proof"]!["capabilityAction"] = null),
                     CapabilityJson.Edit(child, node => node["proof"]!["capabilityChain"]![1]!["proof"]!["capabilityAction"] = null),
                 })
        {
            (await Verifier().VerifyCapabilityChainDetailedAsync(candidate)).Outcome.Should().Be(VerificationOutcome.Valid);
            (await Verifier().VerifyCapabilityProofDetailedAsync(candidate)).Outcome.Should().Be(VerificationOutcome.Valid);
        }
    }

    private static Invocation Wire(Invocation invocation, Action<JsonObject> edit)
    {
        var node = JsonSerializer.SerializeToNode(invocation, ZcapJsonOptions.Default)!.AsObject();
        edit(node);
        return node.Deserialize<Invocation>(ZcapJsonOptions.Default)!;
    }
}

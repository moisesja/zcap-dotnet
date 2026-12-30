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
/// A capability's proof reaches the profile check typed, or as wire JSON when the capability is embedded in a
/// chain. The vocabulary rules must give both forms the same answer (#175 review). A revocation's metadata is a
/// JSON literal, so its member names are not inspected; the second half shows that this lets nothing into a
/// delegation proof.
/// </summary>
public class ProofMemberParityTests
{
    private const string OwnId = "$own";
    private readonly InMemoryDidProvider _did = new();
    private readonly CapabilityService _caps;
    private readonly SigningService _signing;
    private readonly string _owner;
    private readonly string _middle;
    private readonly string _holder;

    public ProofMemberParityTests()
    {
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
        _owner = _did.GenerateDidKey();
        _middle = _did.GenerateDidKey();
        _holder = _did.GenerateDidKey();
    }

    private VerificationService Verifier() => new(_did, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore());

    /// <summary>A link from the root, held by the middle controller, and a leaf that embeds it as wire JSON.</summary>
    private async Task<(Capability Root, Capability Parent, Capability Leaf)> ChainAsync()
    {
        var root = await TestRoots.CreateAndRegisterRootAsync(_caps, _did, _owner, $"https://example.com/parity/{Guid.NewGuid()}");
        var expires = DateTime.UtcNow.AddHours(1);
        var parent = await _caps.DelegateCapabilityAsync(root, _middle, ["read"], expires, signerDid: _owner);
        var leaf = await _caps.DelegateCapabilityAsync(parent, _holder, ["read"], expires, signerDid: _middle);
        return (root, CapabilityJson.Parse(CapabilityJson.Serialize(parent)), CapabilityJson.Parse(CapabilityJson.Serialize(leaf)));
    }

    private static Capability WithProofMember(Capability capability, string name, string json)
        => CapabilityJson.Edit(capability, node => node["proof"]![name] = JsonNode.Parse(json.Replace(OwnId, capability.Id)));

    // ─── The same answer in both forms ───────────────────────────────────────────────────────────────

    public static TheoryData<string, string, string?> ProofMembers => new()
    {
        // A JSON object of metadata is data, whatever its member names are.
        { "revocationMetadata", """{"allowedAction":"read"}""", null },
        { "revocationMetadata", """{"invocationTarget":"https://example.com/x"}""", null },
        { "revocationMetadata", """{"parentCapability":"urn:example:parent"}""", null },
        { "revocationMetadata", """{"nested":{"allowedAction":["read"],"id":"$own"}}""", null },
        { "revocationMetadata", """{"id":"$own"}""", null },
        { "revocationMetadata", """{"jira:id":"x","@nest":{"caveat":[]},"@context":{}}""", null },
        { "revocationMetadata", "{}", null },
        // A null inside it is data too, unlike a null member (#176).
        { "revocationMetadata", """{"note":null,"nested":[null]}""", null },
        // Any other kind is not what the signer writes.
        { "revocationMetadata", "null", CapabilityProfile.RejectionMessage },
        { "revocationMetadata", "\"text\"", CapabilityProfile.RejectionMessage },
        { "revocationMetadata", "7", CapabilityProfile.RejectionMessage },
        { "revocationMetadata", "[]", CapabilityProfile.RejectionMessage },
        { "revocationMetadata", """[{"allowedAction":"read"}]""", CapabilityProfile.RejectionMessage },
        // The exemption is for that one member.
        { "revocationReason", "\"text\"", null },
        { "revocationReason", """{"allowedAction":"read"}""", CapabilityProfile.NestedAuthorityMessage },
        { "delegator", """{"invocationTarget":"https://example.com/x"}""", CapabilityProfile.NestedAuthorityMessage },
        { "delegator", """{"revocationMetadata":{"parentCapability":"urn:example:parent"}}""", CapabilityProfile.NestedAuthorityMessage },
        { "delegator", """{"id":"urn:example:parent","proof":{"capabilityChain":["urn:example:root"]}}""", CapabilityProfile.NestedAuthorityMessage },
        { "@context", "null", CapabilityProfile.ProofContextMessage },
        { "@context", "\"https://w3id.org/zcap/v1\"", CapabilityProfile.ProofContextMessage },
        { "caveat", "[]", CapabilityProfile.RejectionMessage },
        { "sec:caveat", "[]", CapabilityProfile.RejectionMessage },
        { "https://w3id.org/security#caveat", "null", CapabilityProfile.RejectionMessage },
        { "@nest", "{}", CapabilityProfile.KeywordKeyMessage },
        { "example:term", "\"x\"", CapabilityProfile.KeywordKeyMessage },
        // A null extension member is unsigned (#176). One that Proof models reads as absent.
        { "expires", "null", CapabilityProfile.NullProofMemberMessage },
        // The date must be a string in both forms (#176). Whether it is a date, and has passed, is decided per proof.
        { "expires", "123", CapabilityProfile.ProofMemberTypeMessage },
        { "expires", "true", CapabilityProfile.ProofMemberTypeMessage },
        { "expires", "[]", CapabilityProfile.ProofMemberTypeMessage },
        { "expires", """{"value":"2099-01-01T00:00:00Z"}""", CapabilityProfile.ProofMemberTypeMessage },
        { "expires", """{"allowedAction":"read"}""", CapabilityProfile.NestedAuthorityMessage },
        { "expires", "\"garbage\"", null },
        { "expires", "\"2020-01-01T00:00:00Z\"", null },
        { "domain", "null", CapabilityProfile.NullProofMemberMessage },
        { "publicAlias", "null", CapabilityProfile.NullProofMemberMessage },
        { "revocationReason", "null", CapabilityProfile.NullProofMemberMessage },
        { "capabilityAction", "null", null },
        { "capability", "null", null },
    };

    [Theory(DisplayName = "A proof member gets the same answer typed and as wire JSON")]
    [MemberData(nameof(ProofMembers))]
    public async Task ProofMember_TypedAndRaw_SameAnswer(string name, string json, string? expected)
    {
        var (_, parent, _) = await ChainAsync();
        var typed = WithProofMember(parent, name, json);
        using var wire = JsonDocument.Parse(CapabilityJson.Serialize(typed));

        foreach (var caveats in new[] { null, CaveatTestBed.NewRegistry() })
        {
            CapabilityProfile.GetRejectionReason(typed, caveats: caveats).Should().Be(expected, "of the typed form");
            CapabilityProfile.GetRejectionReason(parent, [wire.RootElement], caveats).Should().Be(expected, "of the wire form");
        }
    }

    // The names inside metadata are data, but its values still count: an embedded ancestor's proof is read again at
    // every level of the chain, so uncounted metadata would let a caller buy work the limit exists to refuse.
    [Theory(DisplayName = "Metadata counts towards the inspection limits, typed and as wire JSON")]
    [InlineData(60_000, 1, null)]
    [InlineData(70_000, 1, CapabilityProfile.InspectionLimitMessage)]
    [InlineData(1, 50, null)]
    [InlineData(1, 70, CapabilityProfile.InspectionLimitMessage)]
    public async Task Metadata_CountsTowardsInspectionLimits(int width, int depth, string? expected)
    {
        var (_, parent, _) = await ChainAsync();
        var json = "[" + string.Join(",", Enumerable.Repeat("0", width)) + "]";
        for (var i = 0; i < depth; i++)
            json = $$"""{"allowedAction":{{json}}}""";
        using var metadata = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 256 });
        using var wire = JsonDocument.Parse(
            CapabilityJson.Serialize(parent).Replace("\"proofValue\"", $"\"revocationMetadata\":{json},\"proofValue\""),
            new JsonDocumentOptions { MaxDepth = 256 });
        parent.Proof!.Primary.AdditionalProperties = new() { ["revocationMetadata"] = metadata.RootElement.Clone() };

        CapabilityProfile.GetRejectionReason(parent).Should().Be(expected, "of the typed form");
        CapabilityProfile.GetRejectionReason(new Capability(), [wire.RootElement]).Should().Be(expected, "of the wire form");
    }

    [Theory(DisplayName = "The id rule gives the same answer for a capability without an id, typed and as wire JSON")]
    [InlineData("""{"@context":["https://w3id.org/zcap/v1"],"publicAlias":{"id":""}}""")]
    [InlineData("""{"id":null,"@context":["https://w3id.org/zcap/v1"],"publicAlias":{"id":""}}""")]
    public void MissingId_TypedAndRaw_SameAnswer(string json)
    {
        using var wire = JsonDocument.Parse(json);

        CapabilityProfile.GetRejectionReason(CapabilityJson.Parse(json)).Should().Be(CapabilityProfile.SelfReferenceMessage);
        CapabilityProfile.GetRejectionReason(new Capability(), [wire.RootElement]).Should().Be(CapabilityProfile.SelfReferenceMessage);
    }

    [Theory(DisplayName = "A junk proof does not veto the genuine one because of a metadata name inside an embedded ancestor")]
    [InlineData("allowedAction", true)]
    [InlineData("invocationTarget", false)]
    [InlineData("parentCapability", true)]
    public async Task JunkProof_WithMetadataInEmbeddedAncestor_DoesNotVeto(string term, bool junkFirst)
    {
        var (_, _, leaf) = await ChainAsync();
        Capability WithJunk(string member) => CapabilityJson.Edit(leaf, json =>
        {
            var genuine = json["proof"]!.DeepClone();
            var junk = genuine.DeepClone();
            junk["capabilityChain"]![1]!["proof"]![member] = new JsonObject { [term] = "data" };
            json["proof"] = junkFirst ? new JsonArray(junk, genuine) : new JsonArray(genuine, junk);
        });

        (await Verifier().VerifyCapabilityChainDetailedAsync(WithJunk("revocationMetadata"))).Outcome.Should().Be(VerificationOutcome.Valid);
        var refused = await Verifier().VerifyCapabilityChainDetailedAsync(WithJunk("delegator"));
        refused.Outcome.Should().Be(VerificationOutcome.MalformedCapability);
        refused.Message.Should().Be(CapabilityProfile.NestedAuthorityMessage);
    }

    // ─── Metadata is never part of a delegation proof ────────────────────────────────────────────────

    // A capability may not use the context that defines revocationMetadata, so in a delegation proof it is an
    // undefined term. A lenient stack drops it, and the signed bytes stay the same, as the SignedBytes assertion
    // shows. DataProofs' data-loss check is what refuses the proof.
    [Theory(DisplayName = "revocationMetadata added to a delegation proof is refused on every path")]
    [InlineData("""{"allowedAction":["read"]}""")]
    [InlineData("""{"invocationTarget":"https://example.com/x"}""")]
    [InlineData("""{"parentCapability":"urn:example:parent"}""")]
    [InlineData("""{"id":"$own","allowedAction":["read"]}""")]
    [InlineData("""{"jira:id":"x"}""")]
    [InlineData("""{"@nest":{"allowedAction":["read"]}}""")]
    [InlineData("""{"note":"x"}""")]
    [InlineData("{}")]
    public async Task MetadataAddedToDelegationProof_Refused(string metadata)
    {
        var (_, parent, _) = await ChainAsync();
        (await OutcomesAsync(parent, _middle)).Should().AllBeEquivalentTo(VerificationOutcome.Valid);
        var altered = WithProofMember(parent, "revocationMetadata", metadata);

        SignedBytes(altered).Should().Equal(SignedBytes(parent));
        (await OutcomesAsync(altered, _middle)).Should().AllBeEquivalentTo(VerificationOutcome.InvalidSignature);
        await AssertOnlyOriginalRevocableAsync(parent, altered, _middle);
    }

    [Theory(DisplayName = "revocationMetadata added to an embedded ancestor's proof is refused on every path")]
    [InlineData("""{"allowedAction":["read"]}""", false)]
    [InlineData("""{"allowedAction":["read"]}""", true)]
    [InlineData("""{"parentCapability":"urn:example:parent"}""", false)]
    [InlineData("""{"parentCapability":"urn:example:parent"}""", true)]
    [InlineData("""{"id":"$own","allowedAction":["read"]}""", false)]
    [InlineData("""{"id":"$own","allowedAction":["read"]}""", true)]
    [InlineData("""{"jira:id":"x"}""", true)]
    [InlineData("""{"@nest":{"allowedAction":["read"]}}""", true)]
    [InlineData("""{"note":"x"}""", true)]
    public async Task MetadataAddedToEmbeddedAncestor_Refused(string metadata, bool resignedByMiddle)
    {
        var (root, parent, leaf) = await ChainAsync();
        (await OutcomesAsync(leaf, _holder)).Should().AllBeEquivalentTo(VerificationOutcome.Valid);
        var alteredParent = WithProofMember(parent, "revocationMetadata", metadata);
        var altered = CapabilityJson.Edit(leaf, json =>
            json["proof"]!["capabilityChain"]![1] = JsonNode.Parse(CapabilityJson.Serialize(alteredParent)));
        if (resignedByMiddle)
        {
            // The middle controller signs the leaf over the altered parent, on a stack that drops the term.
            altered.Proof = await RawProofSigner.SignCapabilityAsync(_did, altered, _middle, [root.Id, alteredParent]);
            altered = CapabilityJson.Parse(CapabilityJson.Serialize(altered));
        }

        (await OutcomesAsync(altered, _holder)).Should().AllBeEquivalentTo(VerificationOutcome.InvalidSignature);
        await AssertOnlyOriginalRevocableAsync(leaf, altered, _holder);
    }

    [Fact(DisplayName = "A capability cannot bring in the revocation context to have metadata signed")]
    public async Task RevocationContextOnCapability_Refused()
    {
        var (root, parent, _) = await ChainAsync();
        var link = CapabilityJson.Edit(parent, json =>
        {
            json["@context"]!.AsArray().Add(RdfcContextDocumentLoader.RevocationContextUrl);
            json["proof"]!["revocationMetadata"] = new JsonObject { ["allowedAction"] = "read" };
        });
        link.Proof!.Primary.ProofValue = string.Empty;
        link.Proof.Primary.ProofValue = MultibaseCodec.Encode((await _did.SignAsync(_owner, SignedBytes(link))).Signature);

        (await OutcomesAsync(link, _middle)).Should().AllBeEquivalentTo(VerificationOutcome.MalformedCapability);
        using var wire = JsonDocument.Parse(CapabilityJson.Serialize(link));
        CapabilityProfile.GetRejectionReason(root, [wire.RootElement]).Should().Be(CapabilityProfile.RejectionMessage);
    }

    private static byte[] SignedBytes(Capability capability)
        => ProofSigningPayloadBuilder.CanonicalizeCapabilityPayload(
            ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability), capability.Proof!.Primary, LenientRdfcCanonicalizer.Instance);

    /// <summary>
    /// Chain, standalone proof, envelope invocation and Data Integrity invocation, in that order. The last entry is a
    /// Data Integrity invocation whose own document brings the revocation context: its signature then covers the
    /// metadata, so only the delegation proof's own check is left to refuse it.
    /// </summary>
    private async Task<VerificationOutcome[]> OutcomesAsync(Capability capability, string holder)
    {
        var envelope = new Invocation
        {
            Capability = InvocationCapability.FromCapability(capability),
            CapabilityAction = "read",
            InvocationTarget = capability.InvocationTarget,
        };
        envelope.Proof = await RawProofSigner.SignInvocationAsync(_did, envelope, holder);
        var secured = await RawProofSigner.SignDataIntegrityInvocationAsync(_did, capability, "read", holder);
        var withContext = await RawProofSigner.SignDataIntegrityInvocationAsync(
            _did, capability, "read", holder, RdfcContextDocumentLoader.RevocationContextUrl);
        return
        [
            (await Verifier().VerifyCapabilityChainDetailedAsync(capability)).Outcome,
            (await Verifier().VerifyCapabilityProofDetailedAsync(capability)).Outcome,
            (await Verifier().VerifyInvocationDetailedAsync(envelope, capability)).Outcome,
            (await Verifier().VerifyCapabilityInvocationDetailedAsync(secured, "read", [capability.InvocationTarget])).Outcome,
            (await Verifier().VerifyCapabilityInvocationDetailedAsync(withContext, "read", [capability.InvocationTarget])).Outcome,
        ];
    }

    private async Task AssertOnlyOriginalRevocableAsync(Capability original, Capability altered, string holder)
    {
        var verifier = Verifier();
        var request = await _signing.SignRevocationAsync(original.Id, holder, original.InvocationTarget);
        (await verifier.RevokeCapabilityAsync(altered, request)).Should().BeFalse();
        (await verifier.RevokeCapabilityAsync(original, request)).Should().BeTrue();
    }
}

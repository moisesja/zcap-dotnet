using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using NetCrypto;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// RDFC signs statements, not positions (#195). When a signed proof member names the capability embedded in
/// that proof, a holder can put an object there and move one of the embedded capability's proofs into it: the
/// signature still verifies, and the model no longer sees that co-signer. The profile refuses a delegation
/// proof in a nested object; a plain reference stays valid.
/// </summary>
public class MovedProofTests
{
    private const string Member = "delegator"; // zcap/v1 defines it as an IRI, and zcap never writes it on a proof

    private readonly InMemoryDidProvider _did = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;

    public MovedProofTests()
    {
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
    }

    private VerificationService Verifier() =>
        new(_did, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore());

    private sealed record Chain(
        Capability Root, Capability Parent, Capability Leaf, string Alice, string Bob, string Middle, string Holder);

    // Alice and Bob co-sign the parent; Middle's proof on the leaf also names the parent, plainly or in an object.
    private async Task<Chain> ChainAsync(bool nested = false)
    {
        string alice = _did.GenerateDidKey(), bob = _did.GenerateDidKey(), middle = _did.GenerateDidKey(), holder = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(new[] { alice, bob }, "https://moved-proof.example/resource"));
        var parent = await CoSignedAsync(root, alice, bob, middle);
        var leaf = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(2));
        await ProofMemberSigner.ResignAsync(_did, leaf, middle, Member, JsonSerializer.SerializeToElement(
            nested ? new JsonObject { ["id"] = "urn:example:note", ["publicAlias"] = parent.Id } : JsonValue.Create(parent.Id) as JsonNode));
        return new Chain(root, parent, CapabilityJson.Parse(CapabilityJson.Serialize(leaf)), alice, bob, middle, holder);
    }

    private async Task<Capability> CoSignedAsync(Capability root, string alice, string bob, string to)
    {
        var capability = await _caps.DelegateCapabilityAsync(root, to, new[] { "read" }, DateTime.UtcNow.AddDays(3), signerDid: alice);
        capability.Proof = ProofSet.FromValues(new[]
        {
            capability.Proof!.Primary,
            await _signing.SignCapabilityAsync(capability, bob, Proof.CapabilityDelegationPurpose, new object[] { root.Id }),
        });
        return capability;
    }

    // Moves Bob's proof of `embedded` into an object under `proof`'s member, where the signed reference was.
    private static void MoveSecondProof(JsonNode proof, JsonNode embedded, bool nested = false)
    {
        var moved = new JsonObject { ["id"] = embedded["id"]!.DeepClone(), ["proof"] = embedded["proof"]![1]!.DeepClone() };
        embedded["proof"] = embedded["proof"]![0]!.DeepClone();
        if (nested) proof[Member]!["publicAlias"] = moved;
        else proof[Member] = moved;
    }

    private static Capability Altered(Capability leaf, bool nested = false) => CapabilityJson.Edit(leaf,
        json => MoveSecondProof(json["proof"]!, json["proof"]!["capabilityChain"]![1]!, nested));

    private async Task<VerificationOutcome[]> OutcomesAsync(Capability capability, string holder)
    {
        var envelope = _caps.CreateInvocation(capability, "read");
        envelope.Proof = await _signing.SignInvocationAsync(envelope, holder);
        return new[]
        {
            (await Verifier().VerifyCapabilityChainDetailedAsync(capability)).Outcome,
            (await Verifier().VerifyCapabilityProofDetailedAsync(capability)).Outcome,
            (await Verifier().VerifyInvocationDetailedAsync(envelope, capability)).Outcome,
        };
    }

    [Theory(DisplayName = "A co-signer's proof moved into a proof member is refused, at the leaf and one level deeper")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MovedCoSignerProof_IsRefused(bool nested)
    {
        var chain = await ChainAsync(nested);
        var altered = Altered(chain.Leaf, nested);

        // The original names the parent and stays valid; only the moved proof is refused.
        (await Verifier().VerifyCapabilityChainDetailedAsync(chain.Leaf)).Outcome.Should().Be(VerificationOutcome.Valid);
        var result = await Verifier().VerifyCapabilityChainDetailedAsync(altered);
        result.Outcome.Should().Be(VerificationOutcome.MalformedCapability);
        result.Message.Should().Contain(CapabilityProfile.NestedAuthorityMessage);
        (await Verifier().VerifyCapabilityProofDetailedAsync(altered)).Outcome.Should().Be(VerificationOutcome.MalformedCapability);

        // Below the leaf the altered proof is wire JSON inside the child's own proof.
        var last = _did.GenerateDidKey();
        var child = await _caps.DelegateCapabilityAsync(chain.Leaf, last, new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var alteredChild = CapabilityJson.Edit(child, json =>
        {
            var embedded = json["proof"]!["capabilityChain"]!.AsArray()[^1]!;
            MoveSecondProof(embedded["proof"]!, embedded["proof"]!["capabilityChain"]![1]!, nested);
        });
        (await OutcomesAsync(child, last)).Should().AllBeEquivalentTo(VerificationOutcome.Valid);
        (await Verifier().VerifyCapabilityChainDetailedAsync(alteredChild)).Outcome.Should().Be(VerificationOutcome.MalformedCapability);
        (await Verifier().VerifyCapabilityProofDetailedAsync(alteredChild)).Outcome.Should().Be(VerificationOutcome.MalformedCapability);

        var delegating = () => _caps.DelegateCapabilityAsync(altered, last, new[] { "read" }, DateTime.UtcNow.AddDays(1));
        await delegating.Should().ThrowAsync<CapabilityValidationException>();
    }

    [Theory(DisplayName = "A co-signer's proof moved into the capability member of a delegation proof is refused")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MovedIntoCapabilityMember_IsRefused(bool oneLevelDeeper)
    {
        // Only an invocation embeds a capability there. A delegation proof of another stack may name the parent.
        var chain = await ChainAsync();
        chain.Leaf.Proof!.Primary.Capability = chain.Parent.Id;
        await ProofMemberSigner.ResignAsync(_did, chain.Leaf, chain.Middle, Member, JsonSerializer.SerializeToElement(chain.Middle));
        var copy = oneLevelDeeper
            ? await _caps.DelegateCapabilityAsync(chain.Leaf, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1))
            : chain.Leaf;
        var altered = CapabilityJson.Edit(copy, json =>
        {
            var proof = oneLevelDeeper ? json["proof"]!["capabilityChain"]!.AsArray()[^1]!["proof"]! : json["proof"]!;
            var embedded = proof["capabilityChain"]![1]!;
            var moved = embedded.DeepClone();
            moved["proof"] = embedded["proof"]![1]!.DeepClone();
            embedded["proof"] = embedded["proof"]![0]!.DeepClone();
            proof["capability"] = moved;
        });

        (await Verifier().VerifyCapabilityChainDetailedAsync(copy)).Outcome.Should().Be(VerificationOutcome.Valid);
        (await Verifier().VerifyCapabilityProofDetailedAsync(copy)).Outcome.Should().Be(VerificationOutcome.Valid);
        foreach (var result in new[]
                 {
                     await Verifier().VerifyCapabilityChainDetailedAsync(altered),
                     await Verifier().VerifyCapabilityProofDetailedAsync(altered),
                 })
        {
            result.Outcome.Should().Be(VerificationOutcome.MalformedCapability);
            result.Message.Should().Contain(CapabilityProfile.NestedAuthorityMessage);
        }
    }

    [Fact(DisplayName = "The same move inside an invocation proof is refused")]
    public async Task MovedCoSignerProof_InAnInvocationProof_IsRefused()
    {
        var chain = await ChainAsync();
        var document = await _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(chain.Parent), "read", chain.Parent.InvocationTarget, chain.Middle);
        await ProofMemberSigner.ResignAsync(_did, document, chain.Middle, Member, JsonSerializer.SerializeToElement(chain.Parent.Id));
        var altered = document.DeepClone().AsObject();
        MoveSecondProof(altered["proof"]!, altered["proof"]!["capability"]!);

        (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", new[] { chain.Parent.InvocationTarget }))
            .Outcome.Should().Be(VerificationOutcome.Valid);
        (await Verifier().VerifyCapabilityInvocationDetailedAsync(altered, "read", new[] { chain.Parent.InvocationTarget }))
            .Outcome.Should().Be(VerificationOutcome.MalformedCapability);
    }

    [Fact(DisplayName = "The altered copy cannot be revoked, and the original stays revocable for everyone who may revoke it")]
    public async Task OriginalCopy_StaysRevocable()
    {
        var chain = await ChainAsync();
        var altered = Altered(chain.Leaf);
        foreach (var revoker in new[] { chain.Alice, chain.Bob, chain.Middle, chain.Holder })
        {
            var verifier = Verifier();
            var request = await _signing.SignRevocationAsync(chain.Leaf.Id, revoker, chain.Leaf.InvocationTarget);
            (await verifier.RevokeCapabilityAsync(altered, request)).Should().BeFalse();
            (await verifier.IsCapabilityRevokedAsync(chain.Leaf.Id, RevocationScope.Delegated(chain.Middle))).Should().BeFalse();

            (await verifier.RevokeCapabilityAsync(chain.Leaf, request)).Should().BeTrue("the refusal did not spend the request");
            (await verifier.VerifyCapabilityChainDetailedAsync(chain.Leaf)).Outcome.Should().Be(VerificationOutcome.Revoked);
        }

        // The parent as the original leaf embeds it: either co-signer revokes it for both.
        foreach (var revoker in new[] { chain.Alice, chain.Bob })
        {
            var verifier = Verifier();
            var parent = ((JsonElement)chain.Leaf.Proof!.Primary.CapabilityChain![1]).Deserialize<Capability>(ZcapJsonOptions.Default)!;
            (await verifier.RevokeCapabilityAsync(parent, await _signing.SignRevocationAsync(parent.Id, revoker, parent.InvocationTarget)))
                .Should().BeTrue();
            (await verifier.VerifyCapabilityChainDetailedAsync(chain.Leaf)).Outcome.Should().Be(VerificationOutcome.Revoked);
            (await verifier.VerifyCapabilityProofDetailedAsync(chain.Leaf)).Outcome.Should().Be(VerificationOutcome.Revoked);
        }
    }

    [Theory(DisplayName = "The embedded parent's own terms cannot be moved: its delegation proof covers them")]
    [InlineData("expires")]
    [InlineData("controller")]
    public async Task ParentTerms_CannotBeMoved(string term)
    {
        var chain = await ChainAsync();
        var altered = CapabilityJson.Edit(chain.Leaf, json =>
        {
            var parent = json["proof"]!["capabilityChain"]![1]!.AsObject();
            json["proof"]![Member] = new JsonObject { ["id"] = parent["id"]!.DeepClone(), [term] = parent[term]!.DeepClone() };
            parent.Remove(term);
        });

        (await Verifier().VerifyCapabilityChainDetailedAsync(altered)).IsValid.Should().BeFalse();
        (await Verifier().VerifyCapabilityProofDetailedAsync(altered)).IsValid.Should().BeFalse();
    }

    // DataProofs requires one proof node that nothing refers to. The check of a proof's own expires depends on it.
    [Theory(DisplayName = "A proof that names itself does not verify, so its expires cannot be moved")]
    [InlineData("urn:uuid:5b1a0f0e-53a5-4f0c-9a43-0c8d1f0b7a11", true, VerificationOutcome.InvalidSignature)]
    [InlineData("_:self", true, VerificationOutcome.InvalidSignature)]
    [InlineData("urn:uuid:5b1a0f0e-53a5-4f0c-9a43-0c8d1f0b7a11", false, VerificationOutcome.Valid)]
    public async Task SelfNamingProof_DoesNotVerify(string id, bool namesItself, VerificationOutcome expected)
    {
        var chain = await ChainAsync();
        var capability = await _caps.DelegateCapabilityAsync(
            chain.Root, chain.Holder, new[] { "read" }, DateTime.UtcNow.AddDays(1), signerDid: chain.Alice);
        var proof = capability.Proof!.Primary;
        var past = JsonSerializer.SerializeToElement(ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(-5)));
        proof.AdditionalProperties = new()
        {
            ["id"] = JsonSerializer.SerializeToElement(id),
            [Member] = JsonSerializer.SerializeToElement(namesItself ? id : chain.Alice),
        };
        if (namesItself) proof.AdditionalProperties["expires"] = past;

        // Signed as another stack would, without the checks DataProofs makes when signing.
        var payload = ProofSigningPayloadBuilder.CanonicalizeCapabilityPayload(
            ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability), proof, LenientRdfcCanonicalizer.Instance);
        proof.ProofValue = MultibaseCodec.Encode((await _did.SignAsync(chain.Alice, payload)).Signature);
        if (namesItself)
        {
            proof.AdditionalProperties[Member] = JsonSerializer.SerializeToElement(new { id, expires = past });
            proof.AdditionalProperties.Remove("expires");
        }

        (await Verifier().VerifyCapabilityChainDetailedAsync(capability)).Outcome.Should().Be(expected);
        (await Verifier().VerifyCapabilityProofDetailedAsync(capability)).Outcome.Should().Be(expected);
    }
}

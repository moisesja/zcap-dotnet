using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// RDFC signs statements, not their spelling (#195). A holder without any key can rewrite a co-signer's proof so that
/// its signature still verifies but the verifier refuses to read it, hand that copy to a revoker, and keep the
/// original. The revocation then either records the co-signer or does not report success.
/// </summary>
public class RespelledProofRevocationTests
{
    private const string PurposeIri = "https://w3id.org/security#capabilityDelegationMethod";

    private readonly InMemoryDidProvider _did = new();
    private readonly FaultingKeyResolver<InMemoryDidProvider> _keys;
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;
    private readonly CapturingLogger<VerificationService> _log = new();
    private readonly RevocationService _revocations = new(new InMemoryRevocationStore());
    private readonly VerificationService _verifier;

    public RespelledProofRevocationTests()
    {
        _keys = new(_did);
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
        _verifier = new VerificationService(_keys, _revocations, new InMemoryNonceStore(), nonceWindow: null, logger: _log,
            relationshipResolver: _did, rootResolver: _did);
    }

    private sealed record Leaf(Capability Capability, string Alice, string Bob, string Owner, string Holder)
    {
        public Capability BobOnly => CapabilityJson.Edit(Capability, json => json["proof"] = json["proof"]![1]!.DeepClone());
        public Capability AliceOnly => CapabilityJson.Edit(Capability, json => json["proof"] = json["proof"]![0]!.DeepClone());
    }

    /// <summary>
    /// A capability with a proof of Alice and one of Bob: under a root that both control, under a delegated parent
    /// that both control, or each under their own copy of the parent. "deep" puts a capability that restricts the
    /// actions above that parent, and "two owners" gives Bob's copy a proof that does not verify before the genuine one.
    /// </summary>
    private async Task<Leaf> CoSignedAsync(string shape)
    {
        string alice = _did.GenerateDidKey(), bob = _did.GenerateDidKey(), owner = _did.GenerateDidKey(), holder = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(
            shape == "root" ? new[] { alice, bob } : new[] { owner }, $"https://respelled.example/{Guid.NewGuid()}"));
        Capability parent = root, bobsParent = root;
        object[] ancestors = [root.Id];
        if (shape != "root")
        {
            var above = root;
            if (shape == "deep")
            {
                above = await _caps.DelegateCapabilityAsync(root, owner, new[] { "read", "write" }, DateTime.UtcNow.AddDays(4), owner);
                ancestors = [root.Id, above.Id];
            }

            bobsParent = parent = await _caps.DelegateCapabilityAsync(above,
                shape is "one parent" or "deep" ? ControllerSet.FromValues([alice, bob]) : alice, new[] { "read" }, DateTime.UtcNow.AddDays(3), owner);
            if (HasTwoParents(shape))
            {
                bobsParent = CapabilityJson.Parse(CapabilityJson.Serialize(parent));
                bobsParent.Controller = bob;
                var genuine = await SignAsync(bobsParent, owner, root.Id);
                bobsParent.Proof = shape == "two owners" ? ProofSet.FromValues([parent.Proof!.Primary, genuine]) : genuine;
            }
        }

        var leaf = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(2), alice);
        leaf.Proof = ProofSet.FromValues(new[]
        {
            leaf.Proof!.Primary, await SignAsync(leaf, bob, shape == "root" ? ancestors : [.. ancestors, bobsParent]),
        });
        return new Leaf(CapabilityJson.Parse(CapabilityJson.Serialize(leaf)), alice, bob, owner, holder);
    }

    // Alice then controls nothing above Bob's proof, so the owner revokes.
    private static bool HasTwoParents(string shape) => shape is "two parents" or "two owners";

    private Task<Proof> SignAsync(Capability capability, string signer, params object[] chain)
        => _signing.SignCapabilityAsync(capability, signer, Proof.CapabilityDelegationPurpose, chain);

    // Each of these leaves every signed statement as it was.
    private static void Respell(JsonNode proof, string how)
    {
        var chain = proof["capabilityChain"]!.AsArray();
        switch (how)
        {
            case "purpose": proof["proofPurpose"] = PurposeIri; break;
            case "root": chain[0] = new JsonObject { ["id"] = chain[0]!.DeepClone() }; break;
            case "null first": chain.Insert(0, null); break;
            case "null last": chain.Add(null); break;
            case "parent action null": chain[^1]!["allowedAction"]!.AsArray().Add(null); break;
            case "parent null first": Respell(chain[^1]!["proof"]!, "null first"); break;
            case "parent null last": Respell(chain[^1]!["proof"]!, "null last"); break;
            case "parent's second proof null": Respell(chain[^1]!["proof"]![1]!, "null last"); break;
            case "parent context": chain[^1]!.AsObject().Remove("@context"); break;
            case "parent purpose": chain[^1]!["proof"]!["proofPurpose"] = PurposeIri; break;
            case "parent root": Respell(chain[^1]!["proof"]!, "root"); break;
            case "parent method":
                var parentProof = chain[^1]!["proof"]!;
                parentProof["verificationMethod"] = new JsonArray(parentProof["verificationMethod"]!.DeepClone());
                break;
            case "parent chain": chain[^1]!["proof"]!["capabilityChain"] = chain[^1]!["proof"]!["capabilityChain"]![0]!.DeepClone(); break;
            default: throw new ArgumentOutOfRangeException(nameof(how), how, null);
        }
    }

    private async Task<bool> RevokeAsync(Capability capability, string revoker)
        => await _verifier.RevokeCapabilityAsync(
            capability, await _signing.SignRevocationAsync(capability.Id, revoker, capability.InvocationTarget));

    private async Task<VerificationOutcome> OutcomeAsync(Capability capability)
        => (await _verifier.VerifyCapabilityChainDetailedAsync(capability)).Outcome;

    private string[] Warnings => _log.Entries.Where(e => e.Level >= LogLevel.Warning).Select(e => e.Message).ToArray();

    public static TheoryData<string, string, bool, bool> Spellings()
    {
        var data = new TheoryData<string, string, bool, bool>();
        foreach (var bobFirst in new[] { false, true })
        {
            data.Add("root", "purpose", true, bobFirst);
            data.Add("root", "root", true, bobFirst);
            data.Add("one parent", "purpose", true, bobFirst);
            data.Add("one parent", "root", true, bobFirst);
            data.Add("one parent", "parent purpose", true, bobFirst);
            foreach (var how in new[] { "parent context", "parent root", "parent method", "parent chain" })
                data.Add("one parent", how, false, bobFirst);
            foreach (var how in new[] { "purpose", "parent purpose" })
                data.Add("two parents", how, true, bobFirst);
            foreach (var how in new[] { "root", "parent context", "parent root", "parent method", "parent chain" })
                data.Add("two parents", how, false, bobFirst);
            foreach (var how in new[] { "null first", "null last" })
            foreach (var shape in new[] { "root", "one parent", "two parents", "deep" })
                data.Add(shape, how, true, bobFirst);
            foreach (var how in new[] { "parent action null", "parent null first", "parent null last" })
                data.Add("deep", how, true, bobFirst);
            data.Add("two owners", "parent's second proof null", true, bobFirst);
        }

        return data;
    }

    [Theory(DisplayName = "A co-signer's respelled proof is recorded, or keeps the revocation from succeeding")]
    [MemberData(nameof(Spellings))]
    public async Task RespelledCoSigner_IsNotReportedAsRevoked(string shape, string how, bool isRecorded, bool bobFirst)
    {
        var leaf = await CoSignedAsync(shape);
        var respelled = CapabilityJson.Edit(leaf.Capability, json =>
        {
            Respell(json["proof"]![1]!, how);
            if (bobFirst) json["proof"] = new JsonArray(json["proof"]![1]!.DeepClone(), json["proof"]![0]!.DeepClone());
        });
        (await OutcomeAsync(respelled)).Should().Be(VerificationOutcome.Valid);
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
        _log.Entries.Clear();
        var revoker = HasTwoParents(shape) ? leaf.Owner : leaf.Alice;

        (await RevokeAsync(respelled, revoker)).Should().Be(isRecorded);

        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked);
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(isRecorded ? VerificationOutcome.Revoked : VerificationOutcome.Valid);
        if (isRecorded)
            Warnings.Should().BeEmpty();
        else
            Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(leaf.Bob).And.NotContain(leaf.Alice);

        // The copy as it was issued says who else signed, and completes the revocation.
        (await RevokeAsync(leaf.Capability, revoker)).Should().BeTrue();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    // Alice's copy of the parent allows every action, so the null does not stop her chain. Bob's restricts them.
    [Theory(DisplayName = "A null among the capability's own actions does not hide a co-signer")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task NullInTheCapabilitysOwnActions_DoesNotHideTheCoSigner(bool bobFirst)
    {
        string alice = _did.GenerateDidKey(), bob = _did.GenerateDidKey(), owner = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(new[] { owner }, "https://respelled.example/actions"));
        var restricted = await _caps.DelegateCapabilityAsync(root, bob, new[] { "read" }, DateTime.UtcNow.AddDays(3), owner);
        var open = CapabilityJson.Parse(CapabilityJson.Serialize(restricted));
        (open.Controller, open.AllowedAction) = (alice, null);
        open.Proof = await SignAsync(open, owner, root.Id);
        var leaf = await _caps.DelegateCapabilityAsync(restricted, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(2), bob);
        var bobs = leaf.Proof!.Primary;
        var alices = await SignAsync(leaf, alice, root.Id, open);
        leaf.Proof = ProofSet.FromValues(bobFirst ? [bobs, alices] : [alices, bobs]);
        var bobOnly = CapabilityJson.Edit(leaf, json => json["proof"] = json["proof"]![bobFirst ? 0 : 1]!.DeepClone());
        var presented = CapabilityJson.Edit(leaf, json => json["allowedAction"]!.AsArray().Add(null));
        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Valid);
        (await OutcomeAsync(bobOnly)).Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(presented, owner)).Should().BeTrue();

        (await OutcomeAsync(bobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    [Theory(DisplayName = "The same for a parent taken from a leaf that verifies")]
    [InlineData("root", "purpose", true)]
    [InlineData("root", "root", true)]
    [InlineData("one parent", "parent context", false)]
    [InlineData("one parent", "parent root", false)]
    [InlineData("one parent", "parent purpose", true)]
    [InlineData("root", "null last", true)]
    [InlineData("deep", "parent action null", true)]
    public async Task RespelledCoSignerOfAnEmbeddedParent_IsNotReportedAsRevoked(string shape, string how, bool isRecorded)
    {
        var parent = await CoSignedAsync(shape);
        var child = CapabilityJson.Parse(CapabilityJson.Serialize(await _caps.DelegateCapabilityAsync(
            parent.Capability, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1))));
        var respelled = CapabilityJson.Edit(child, json => Respell(json["proof"]!["capabilityChain"]!.AsArray()[^1]!["proof"]![1]!, how));
        (await OutcomeAsync(respelled)).Should().Be(VerificationOutcome.Valid);
        var taken = ((JsonElement)respelled.Proof!.Primary.CapabilityChain![^1]).Deserialize<Capability>(ZcapJsonOptions.Default)!;

        (await RevokeAsync(taken, parent.Alice)).Should().Be(isRecorded);

        (await OutcomeAsync(child)).Should().Be(isRecorded ? VerificationOutcome.Revoked : VerificationOutcome.Valid);
    }

    [Theory(DisplayName = "A respelled proof above the leaf does not hide that a chain is still alive")]
    [InlineData(null, true)]
    [InlineData("purpose", true)]
    [InlineData("null last", true)]
    [InlineData("root", false)]
    public async Task RespelledProofAboveTheLeaf_IsNotReportedAsRevoked(string? how, bool isRecorded)
    {
        // Middle's chain runs through a parent that Alice has revoked for herself, but not for Bob.
        string carol = _did.GenerateDidKey(), x = _did.GenerateDidKey(), alice = _did.GenerateDidKey(), bob = _did.GenerateDidKey();
        string middle = _did.GenerateDidKey(), holder = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(new[] { alice, bob, carol }, "https://respelled.example/above"));
        var parent = await _caps.DelegateCapabilityAsync(root, middle, new[] { "read" }, DateTime.UtcNow.AddDays(3), alice);
        var aliceProof = parent.Proof!.Primary;
        (await RevokeAsync(parent, alice)).Should().BeTrue();
        parent.Proof = ProofSet.FromValues(new[] { aliceProof, await SignAsync(parent, bob, root.Id) });
        var other = CapabilityJson.Parse(CapabilityJson.Serialize(parent));
        other.Controller = x;
        other.Proof = await SignAsync(other, carol, root.Id);
        var leaf = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(2));
        leaf.Proof = ProofSet.FromValues(new[] { await SignAsync(leaf, x, root.Id, other), leaf.Proof!.Primary });
        var middleOnly = CapabilityJson.Edit(leaf, json => json["proof"] = json["proof"]![1]!.DeepClone());
        (await OutcomeAsync(middleOnly)).Should().Be(VerificationOutcome.Valid);
        var presented = how is null ? leaf
            : CapabilityJson.Edit(leaf, json => Respell(json["proof"]![1]!["capabilityChain"]![1]!["proof"]![1]!, how));

        (await RevokeAsync(presented, carol)).Should().Be(isRecorded);

        (await OutcomeAsync(middleOnly)).Should().Be(isRecorded ? VerificationOutcome.Revoked : VerificationOutcome.Valid);
    }

    // Under the same parent the signer is judged as usual. Only under another copy, which cannot be read, does
    // nothing say whether the proof could count.
    [Theory(DisplayName = "An unreadable chain holds a revocation back only when its signer may have signed it")]
    [InlineData("root", "root", "own", true)]
    [InlineData("root", "purpose", "own", true)]
    [InlineData("two parents", "parent context", "forged", true)]
    [InlineData("two parents", "purpose", "forged", true)]
    [InlineData("two parents", "parent context", "own", false)]
    [InlineData("two parents", "parent context", "dead", false)]
    [InlineData("root", "root", "dead", true)]
    public async Task UnreadableJunk(string shape, string how, string signer, bool succeeds)
    {
        var leaf = await CoSignedAsync(shape);
        var mallory = signer == "dead" ? "did:web:dead.example" : _did.GenerateDidKey();
        if (signer == "dead") _keys.Failures[mallory] = () => throw new HttpRequestException("down");
        var junk = leaf.Capability.Proof!.Values[1];
        var signed = signer == "own" ? await SignAsync(leaf.Capability, mallory, junk.CapabilityChain!) : null;
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            var proof = json["proof"]![1]!;
            proof["verificationMethod"] = signed?.VerificationMethod ?? $"{mallory}#{mallory.Split(':')[^1]}";
            if (signed is not null)
            {
                proof["created"] = signed.Created;
                proof["proofValue"] = signed.ProofValue;
            }
            Respell(proof, how);
        });
        var revoker = shape == "two parents" ? leaf.Owner : leaf.Alice;
        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Valid);
        _log.Entries.Clear();

        (await RevokeAsync(presented, revoker)).Should().Be(succeeds);

        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked, "what could be read is recorded either way");
        Warnings.Should().HaveCount(succeeds ? 0 : 1);
        (await RevokeAsync(leaf.AliceOnly, revoker)).Should().BeTrue("the copy without that proof is revoked");
        if (!succeeds)
        {
            await _revocations.RevokeAsync(new RevocationRequest
            {
                CapabilityId = presented.Id, Scope = RevocationScope.Delegated(mallory), RevokedBy = "did:example:operator",
            });
            (await RevokeAsync(presented, revoker)).Should().BeTrue();
        }
    }

    // Verification passes over this spelling, so it finds Alice's proof however many come before it.
    [Fact(DisplayName = "Respelled junk does not use up the limit before the chain that verifies")]
    public async Task RespelledJunk_DoesNotHideTheLiveChain()
    {
        var leaf = await CoSignedAsync("one parent");
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            var junk = Enumerable.Range(0, 3 * VerificationService.MaxChainCandidates).Select(i =>
            {
                var proof = json["proof"]![1]!.DeepClone();
                proof["verificationMethod"] = $"did:web:junk-{i}.example#key";
                Respell(proof, "purpose");
                return proof;
            });
            json["proof"] = new JsonArray([.. junk, json["proof"]![0]!.DeepClone()]);
        });
        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Valid);

        await RevokeAsync(presented, leaf.Alice);

        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Revoked);
    }

    // Only the second walk, which follows expired proofs, meets this one.
    [Theory(DisplayName = "An expired co-signer on a chain that cannot be read withholds success")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExpiredUnreadableCoSigner_WithholdsSuccess(bool bobFirst)
    {
        var leaf = await CoSignedAsync("two parents");
        var bobs = leaf.Capability.Proof!.Values[1];
        await ProofMemberSigner.ResignAsync(_did, leaf.Capability, leaf.Bob, "expires",
            JsonSerializer.SerializeToElement(ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(-5))), bobs);
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            Respell(json["proof"]![1]!, "parent context");
            if (bobFirst) json["proof"] = new JsonArray(json["proof"]![1]!.DeepClone(), json["proof"]![0]!.DeepClone());
        });

        (await RevokeAsync(presented, leaf.Owner)).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain(leaf.Bob).And.NotContain(leaf.Alice);
        (await RevokeAsync(leaf.Capability, leaf.Owner)).Should().BeTrue();
    }

    // The id of the parent is signed, so no other spelling of this chain could name the right one.
    [Fact(DisplayName = "A signed proof on a chain to another parent does not hold a revocation back")]
    public async Task ChainToAnotherParent_DoesNotWithholdSuccess()
    {
        var leaf = await CoSignedAsync("two parents");
        var other = await CoSignedAsync("one parent");
        var stray = await SignAsync(leaf.Capability, _did.GenerateDidKey(), other.Capability.Proof!.Primary.CapabilityChain!);
        var presented = CapabilityJson.Parse(CapabilityJson.Serialize(leaf.Capability));
        presented.Proof = ProofSet.FromValues([stray, .. presented.Proof!.Values]);
        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(presented, leaf.Owner)).Should().BeTrue();

        Warnings.Should().BeEmpty();
    }

    [Fact(DisplayName = "Many unreadable proofs cost a bounded number of lookups and one Warning of bounded size")]
    public async Task ManyUnreadableProofs_AreBounded()
    {
        var leaf = await CoSignedAsync("two parents");
        var name = new string('x', 20_000);
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            var proofs = json["proof"]!.AsArray();
            var junk = proofs[1]!.DeepClone();
            proofs.RemoveAt(1);
            Respell(junk, "parent context");
            for (var i = 0; i < 40; i++)
            {
                junk["verificationMethod"] = $"did:web:dead-{i}.{name}.example#key";
                proofs.Add(junk.DeepClone());
            }
        });
        foreach (var i in Enumerable.Range(0, 40))
            _keys.Failures[$"did:web:dead-{i}.{name}.example"] = () => throw new HttpRequestException("down");
        _keys.KeyLookups.Clear();

        (await RevokeAsync(presented, leaf.Owner)).Should().BeFalse();

        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked);
        _keys.KeyLookups.Count(lookup => lookup.StartsWith("did:web:dead", StringComparison.Ordinal))
            .Should().BeLessThanOrEqualTo(VerificationService.MaxChainCandidates);
        Warnings.Should().ContainSingle().Which.Length.Should().BeLessThan(VerificationService.MaxChainCandidates * 4200);
    }
}

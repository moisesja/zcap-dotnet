using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using NetDid.Core.Model;
using NetDid.Core.Resolution;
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
            case "blank id": proof["id"] = "_:b0"; break;
            case "parent blank id": Respell(chain[^1]!["proof"]!, "blank id"); break;
            case "grandparent blank id": Respell(chain[^1]!["proof"]!, "parent blank id"); break;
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
            foreach (var how in new[] { "null first", "null last", "blank id" })
            foreach (var shape in new[] { "root", "one parent", "two parents", "deep" })
                data.Add(shape, how, true, bobFirst);
            foreach (var how in new[] { "parent action null", "parent null first", "parent null last", "grandparent blank id" })
                data.Add("deep", how, true, bobFirst);
            foreach (var shape in new[] { "one parent", "two parents", "deep" })
                data.Add(shape, "parent blank id", true, bobFirst);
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
    [InlineData("root", "blank id", true)]
    [InlineData("one parent", "parent blank id", true)]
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
    [InlineData("blank id", true)]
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

    // DataProofs refuses some spellings, and the answer then looks like the one for a forged signature.
    [Theory(DisplayName = "A signature above the leaf that does not verify holds a revocation back if the leaf's own does")]
    [InlineData(false, true, false)]
    [InlineData(false, true, true)]
    [InlineData(true, true, false)]
    [InlineData(true, true, true)]
    [InlineData(false, false, false)]
    [InlineData(true, false, true)]
    public async Task SignatureAboveTheLeafThatDoesNotVerify(bool deep, bool bobSigned, bool bobFirst)
    {
        string alice = _did.GenerateDidKey(), bob = _did.GenerateDidKey(), owner = _did.GenerateDidKey(), mid = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(new[] { owner }, "https://respelled.example/signature"));
        var above = deep ? await _caps.DelegateCapabilityAsync(root, mid, new[] { "read" }, DateTime.UtcNow.AddDays(4), owner) : root;
        var parent = await _caps.DelegateCapabilityAsync(above, alice, new[] { "read" }, DateTime.UtcNow.AddDays(3), deep ? mid : owner);
        var bobsParent = CapabilityJson.Edit(parent, json =>
        {
            json["controller"] = bob; // of the two proofs above the leaf, the upper one if there is one
            if (deep) json["proof"]!["capabilityChain"]![1]!["proof"]!["created"] = "2020-01-01T00:00:00Z";
        });
        if (deep) bobsParent.Proof = await SignAsync(bobsParent, mid, bobsParent.Proof!.Primary.CapabilityChain!);
        var leaf = await _caps.DelegateCapabilityAsync(parent, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(2), alice);
        var alices = leaf.Proof!.Primary;
        var bobs = await SignAsync(leaf, bob, deep ? [root.Id, above.Id, bobsParent] : [root.Id, bobsParent]);
        if (!bobSigned) bobs.Created = "2020-01-01T00:00:00Z";
        leaf.Proof = ProofSet.FromValues(bobFirst ? [bobs, alices] : [alices, bobs]);
        var presented = CapabilityJson.Parse(CapabilityJson.Serialize(leaf));
        var aliceOnly = CapabilityJson.Edit(leaf, json => json["proof"] = json["proof"]![bobFirst ? 1 : 0]!.DeepClone());
        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(presented, owner)).Should().Be(!bobSigned);

        (await OutcomeAsync(aliceOnly)).Should().Be(VerificationOutcome.Revoked, "what could be checked is recorded either way");
        if (bobSigned)
            Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(bob).And.NotContain(alice);
        else
            Warnings.Should().BeEmpty();
        (await RevokeAsync(aliceOnly, owner)).Should().BeTrue();
    }

    // The leaf's own signature is known to verify from the first of the parent's proofs, whose chain is refused for good.
    [Theory(DisplayName = "The same when another proof of the parent was tried first")]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task SignatureAboveTheLeafThatDoesNotVerify_AfterAnotherProofOfTheParent(bool badFirst, bool aliceFirst)
    {
        string x = _did.GenerateDidKey(), y = _did.GenerateDidKey(), z = _did.GenerateDidKey(), alice = _did.GenerateDidKey(), bob = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(new[] { x, y, z }, "https://respelled.example/routes"));
        var parent = await _caps.DelegateCapabilityAsync(root, alice, new[] { "read" }, DateTime.UtcNow.AddDays(3), x);
        (await RevokeAsync(parent, x)).Should().BeTrue();
        var (xs, ys) = (parent.Proof!.Primary, await SignAsync(parent, y, root.Id));
        ys.Created = "2020-01-01T00:00:00Z"; // stands for a genuine proof that DataProofs refuses as it is written
        var bobsParent = CapabilityJson.Parse(CapabilityJson.Serialize(parent));
        bobsParent.Controller = bob;
        bobsParent.Proof = await SignAsync(bobsParent, z, root.Id);
        parent.Proof = ProofSet.FromValues(badFirst ? [ys, xs] : [xs, ys]);
        var leaf = await _caps.DelegateCapabilityAsync(parent, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(2), alice);
        var (alices, bobs) = (leaf.Proof!.Primary, await SignAsync(leaf, bob, root.Id, bobsParent));
        leaf.Proof = ProofSet.FromValues(aliceFirst ? [alices, bobs] : [bobs, alices]);
        var presented = CapabilityJson.Parse(CapabilityJson.Serialize(leaf));

        (await RevokeAsync(presented, z)).Should().BeFalse("Alice's signature verifies, and a copy in which y's does too may exist");

        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Revoked);
        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(alice).And.NotContain(bob);
        var bobOnly = CapabilityJson.Edit(leaf, json => json["proof"] = json["proof"]![aliceFirst ? 1 : 0]!.DeepClone());
        (await RevokeAsync(bobOnly, z)).Should().BeTrue();
    }

    [Theory(DisplayName = "A respelled co-signer whose key cannot be looked up withholds success until it can")]
    [InlineData("root", "root", true)]
    [InlineData("root", "root", false)]
    [InlineData("root", "blank id", true)]
    [InlineData("one parent", "null last", false)]
    public async Task RespelledCoSignerDuringAnOutage(string shape, string how, bool bobFirst)
    {
        var leaf = await CoSignedAsync(shape);
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            Respell(json["proof"]![1]!, how);
            if (bobFirst) json["proof"] = new JsonArray(json["proof"]![1]!.DeepClone(), json["proof"]![0]!.DeepClone());
        });
        _keys.Failures[leaf.Bob] = () => throw new HttpRequestException("down");

        (await RevokeAsync(presented, leaf.Alice)).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain(leaf.Bob).And.NotContain(leaf.Alice);
        _keys.Failures.Clear();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
        (await RevokeAsync(presented, leaf.Alice)).Should().BeTrue();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    // The copies are all Alice's, so without Bob nothing past the limit would be missing.
    [Theory(DisplayName = "A respelled co-signer behind copies of a recorded proof is recorded or named")]
    [InlineData("one parent", "purpose", true)]
    [InlineData("one parent", "blank id", true)]
    [InlineData("two parents", "purpose", false)]
    [InlineData("two parents", "null last", false)]
    public async Task RespelledCoSignerBehindCopies_IsRecordedOrNamed(string shape, string how, bool isRecorded)
    {
        var leaf = await CoSignedAsync(shape);
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            var (alices, bobs) = (json["proof"]![0]!.DeepClone(), json["proof"]![1]!.DeepClone());
            Respell(bobs, how);
            json["proof"] = new JsonArray([.. Enumerable.Range(0, VerificationService.MaxChainCandidates + 4).Select(_ => alices.DeepClone()), bobs]);
        });

        (await RevokeAsync(presented, leaf.Owner)).Should().Be(isRecorded);

        (await OutcomeAsync(leaf.BobOnly)).Should().Be(isRecorded ? VerificationOutcome.Revoked : VerificationOutcome.Valid);
        if (!isRecorded)
            Warnings.Should().ContainSingle().Which.Should().Contain(leaf.Bob).And.NotContain(leaf.Alice);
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

    public static TheoryData<string, string, int, bool, bool> RespelledCopies()
    {
        var data = new TheoryData<string, string, int, bool, bool>();
        foreach (var shape in new[] { "one parent", "deep" })
        foreach (var how in new[] { "purpose", "null last" })
        foreach (var copies in new[] { 14, 15, 16, 40 })
        foreach (var junkFirst in new[] { true, false })
        foreach (var ownerRevokes in new[] { true, false })
            data.Add(shape, how, copies, junkFirst, ownerRevokes);
        return data;
    }

    /// <summary>
    /// A proof that never verifies, in the holder's name. The capability it embeds (for "deep" the one above that) keeps
    /// its genuine proof and has <paramref name="copies"/> respelled ones as well. Verification follows only the first.
    /// </summary>
    private static JsonNode JunkWithRespelledCopies(JsonNode proof, Leaf leaf, string shape, string how, int copies)
    {
        var junk = proof.DeepClone();
        junk["verificationMethod"] = $"{leaf.Holder}#{leaf.Holder.Split(':')[^1]}";
        var ancestor = junk["capabilityChain"]!.AsArray()[^1]!;
        if (shape == "deep") ancestor = ancestor["proof"]!["capabilityChain"]!.AsArray()[^1]!;
        var genuine = ancestor["proof"]!;
        ancestor["proof"] = new JsonArray([genuine.DeepClone(), .. Enumerable.Range(0, copies).Select(_ =>
        {
            var copy = genuine.DeepClone();
            Respell(copy, how);
            return copy;
        })]);
        return junk;
    }

    [Theory(DisplayName = "What verification accepts is recorded, however many chains respelled copies add")]
    [MemberData(nameof(RespelledCopies))]
    public async Task RespelledCopiesInAJunkProofsParent_DoNotHideTheLiveChain(
        string shape, string how, int copies, bool junkFirst, bool ownerRevokes)
    {
        var leaf = await CoSignedAsync(shape);
        var presented = CapabilityJson.Edit(leaf.AliceOnly, json =>
        {
            var junk = JunkWithRespelledCopies(json["proof"]!, leaf, shape, how, copies);
            json["proof"] = junkFirst ? new JsonArray(junk, json["proof"]!.DeepClone()) : new JsonArray(json["proof"]!.DeepClone(), junk);
        });
        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Valid);
        _log.Entries.Clear();
        var fits = copies + 2 <= VerificationService.MaxChainCandidates; // with the two genuine chains

        (await RevokeAsync(presented, ownerRevokes ? leaf.Owner : leaf.Alice)).Should().Be(fits);

        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Revoked);
        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked);
        if (fits)
            Warnings.Should().BeEmpty();
        else
            Warnings.Should().ContainSingle().Which.Should().Contain("more than 16 delegation chains")
                .And.Contain("Send the capability without the extra proofs").And.Contain("write a record")
                .And.Contain(leaf.Holder).And.NotContain(leaf.Alice);
        (await RevokeAsync(leaf.AliceOnly, leaf.Alice)).Should().BeTrue("the copy without the extra proof is revoked");
    }

    [Theory(DisplayName = "The same during an outage: the retry records the co-signer, and the trimmed copy completes")]
    [InlineData("purpose", true)]
    [InlineData("purpose", false)]
    [InlineData("null last", true)]
    [InlineData("null last", false)]
    public async Task RespelledCopiesDuringAnOutage(string how, bool junkFirst)
    {
        var leaf = await CoSignedAsync("one parent");
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            var (alices, bobs) = (json["proof"]![0]!.DeepClone(), json["proof"]![1]!.DeepClone());
            var junk = JunkWithRespelledCopies(alices, leaf, "one parent", how, 40);
            json["proof"] = junkFirst ? new JsonArray(junk, alices, bobs) : new JsonArray(alices, bobs, junk);
        });
        _keys.Failures[leaf.Bob] = () => throw new HttpRequestException("down");

        (await RevokeAsync(presented, leaf.Alice)).Should().BeFalse();
        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked);
        Warnings.Should().ContainSingle().Which.Should().Contain(leaf.Bob).And.Contain(leaf.Holder).And.NotContain(leaf.Alice);

        _keys.Failures.Clear();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
        (await RevokeAsync(presented, leaf.Alice)).Should().BeFalse("the junk still names too many chains");
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
        (await RevokeAsync(leaf.Capability, leaf.Alice)).Should().BeTrue();
    }

    [Fact(DisplayName = "When no chain within the limit is the signer's, nothing is recorded and one Warning says why")]
    public async Task NothingWithinTheLimit_IsLoggedAsAWarning()
    {
        var leaf = await CoSignedAsync("one parent");
        var presented = CapabilityJson.Edit(leaf.AliceOnly, json =>
        {
            var junk = json["proof"]!.DeepClone();
            junk["verificationMethod"] = $"{leaf.Holder}#{leaf.Holder.Split(':')[^1]}";
            json["proof"] = new JsonArray([
                .. Enumerable.Range(0, VerificationService.MaxChainCandidates).Select(_ => junk.DeepClone()), json["proof"]!.DeepClone()]);
        });
        (await OutcomeAsync(presented)).Should().NotBe(VerificationOutcome.Valid, "verification stops there too");
        _log.Entries.Clear();

        (await RevokeAsync(presented, leaf.Alice)).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain("recorded nothing").And.Contain("Send the capability without the extra proofs");
        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Valid);
        (await RevokeAsync(leaf.AliceOnly, leaf.Alice)).Should().BeTrue();
    }

    [Theory(DisplayName = "A respelled proof on a chain that is not the revoker's withholds success")]
    [InlineData("purpose")]
    [InlineData("null last")]
    [InlineData("parent purpose")]
    [InlineData("blank id")]
    [InlineData("parent blank id")]
    public async Task RespelledProofOutOfReach_WithholdsSuccess(string how)
    {
        var leaf = await CoSignedAsync("two parents");
        var presented = CapabilityJson.Edit(leaf.Capability, json => Respell(json["proof"]![1]!, how));

        (await RevokeAsync(presented, leaf.Alice)).Should().BeFalse("Bob's chain is not Alice's to revoke");

        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked);
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
        (await RevokeAsync(presented, leaf.Owner)).Should().BeTrue();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    // Verification does not read a chain entry of this type, but it serializes to the JSON that Bob signed.
    [Theory(DisplayName = "A co-signer whose chain was set in code as JSON nodes is recorded")]
    [InlineData("root", true, true)]
    [InlineData("one parent", true, true)]
    [InlineData("deep", true, true)]
    [InlineData("one parent", true, false)]
    [InlineData("one parent", false, true)]
    public async Task ChainOfJsonNodes_IsReadAsSigned(string shape, bool nodes, bool nullElement)
    {
        var leaf = await CoSignedAsync(shape);
        var presented = CapabilityJson.Parse(CapabilityJson.Serialize(leaf.Capability));
        var bobs = presented.Proof!.Values[1];
        if (nodes)
            bobs.CapabilityChain = [.. bobs.CapabilityChain!.Select(entry => JsonSerializer.SerializeToNode(entry, ZcapJsonOptions.Default)!)];
        if (nullElement)
            bobs.CapabilityChain = [.. bobs.CapabilityChain!, JsonSerializer.SerializeToElement<object?>(null)];
        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(presented, leaf.Alice)).Should().BeTrue();

        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    // The walk stops before Bob, and his copy of the parent differs from Alice's by the null.
    [Fact(DisplayName = "A co-signer past the limit whose parent copy differs is named, not recorded")]
    public async Task RespelledParentPastTheLimit_IsNamed()
    {
        var leaf = await CoSignedAsync("deep");
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            var (alices, bobs) = (json["proof"]![0]!.DeepClone(), json["proof"]![1]!.DeepClone());
            var junk = alices.DeepClone();
            junk["verificationMethod"] = $"{leaf.Holder}#{leaf.Holder.Split(':')[^1]}";
            Respell(bobs, "parent action null");
            json["proof"] = new JsonArray([
                alices, .. Enumerable.Range(0, VerificationService.MaxChainCandidates).Select(_ => junk.DeepClone()), bobs]);
        });

        (await RevokeAsync(presented, leaf.Alice)).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain(leaf.Bob);
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
        (await RevokeAsync(leaf.Capability, leaf.Alice)).Should().BeTrue();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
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

    // The profile refuses such a copy as a whole, before either walk (#176).
    [Theory(DisplayName = "A copy with an expires that is not a string is neither verified nor revoked, and the original can be")]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task ExpiresThatIsNotAString_RefusesTheWholeCopy(bool onTheParent, bool bobFirst)
    {
        var leaf = await CoSignedAsync("one parent");
        var presented = CapabilityJson.Edit(leaf.Capability, json =>
        {
            var proof = json["proof"]![1]!;
            (onTheParent ? proof["capabilityChain"]!.AsArray()[^1]!["proof"]! : proof)["expires"] = new JsonArray();
            if (bobFirst) json["proof"] = new JsonArray(json["proof"]![1]!.DeepClone(), json["proof"]![0]!.DeepClone());
        });
        (await OutcomeAsync(presented)).Should().Be(VerificationOutcome.MalformedCapability);

        (await RevokeAsync(presented, leaf.Alice)).Should().BeFalse();

        (await OutcomeAsync(leaf.Capability)).Should().Be(VerificationOutcome.Valid, "nothing is recorded for a refused copy");
        (await RevokeAsync(leaf.Capability, leaf.Alice)).Should().BeTrue();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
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

    [Theory(DisplayName = "The exception of a Warning does not quote a name of any length")]
    [InlineData("unreadable parent")]
    [InlineData("controller")]
    [InlineData("root")]
    public async Task LongNames_AreShortenedInTheException(string what)
    {
        var name = new string('x', 100_000);
        var unreadable = what == "unreadable parent";
        string alice = _did.GenerateDidKey(), bob = _did.GenerateDidKey(), owner = _did.GenerateDidKey();
        var gone = $"did:web:{name}.example";
        var resolver = new ThrowsFor(_did, gone, $"urn:example:root:{name}");
        var verifier = new VerificationService(_keys, _revocations, new InMemoryNonceStore(), nonceWindow: null, logger: _log,
            relationshipResolver: resolver, rootResolver: resolver);
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(new[] { owner }, "https://respelled.example/names"));
        var parent = await _caps.DelegateCapabilityAsync(root, alice, new[] { "read" }, DateTime.UtcNow.AddDays(3), owner);
        parent.Id = $"urn:example:{name}";
        parent.Proof = await SignAsync(parent, owner, root.Id);
        var bobsParent = CapabilityJson.Parse(CapabilityJson.Serialize(parent));
        bobsParent.Controller = what == "controller" ? ControllerSet.FromValues([gone, "did:web:other.example"]) : bob;
        bobsParent.ParentCapability = what == "root" ? $"urn:example:root:{name}" : root.Id;
        bobsParent.Proof = await SignAsync(bobsParent, owner, bobsParent.ParentCapability);
        var leaf = await _caps.DelegateCapabilityAsync(parent, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(2), alice);
        leaf.Proof = ProofSet.FromValues([leaf.Proof!.Primary, await SignAsync(leaf, bob, bobsParent.ParentCapability, bobsParent)]);
        var presented = CapabilityJson.Edit(leaf, json =>
        {
            if (unreadable) Respell(json["proof"]![1]!, "parent context");
        });

        (await verifier.RevokeCapabilityAsync(presented, await _signing.SignRevocationAsync(leaf.Id, owner, leaf.InvocationTarget))).Should().BeFalse();

        var warning = _log.Entries.Where(entry => entry.Level >= LogLevel.Warning).Should().ContainSingle().Which;
        warning.Message.Should().Contain(bob);
        warning.Exception!.ToString().Should().Contain("xxx").And.Subject.Length.Should().BeLessThan(30_000);
    }

    private sealed class ThrowsFor(InMemoryDidProvider inner, string controller, string root) : IVerificationRelationshipResolver, IRootCapabilityResolver
    {
        public Task<Capability?> ResolveRootAsync(string rootCapabilityId)
            => rootCapabilityId == root ? throw new HttpRequestException("down") : inner.ResolveRootAsync(rootCapabilityId);

        public Task<VerificationRelationshipAuthorizationResult> IsAuthorizedForRelationshipAsync(
            string controllerDid, string verificationMethodDidUrl, VerificationRelationship relationship, CancellationToken ct = default)
            => controllerDid == controller ? throw new HttpRequestException("down")
                : inner.IsAuthorizedForRelationshipAsync(controllerDid, verificationMethodDidUrl, relationship, ct);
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

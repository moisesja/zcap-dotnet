using System.Text.Json;
using FluentAssertions;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// A capability whose proofs name different copies of one parent verifies on several chains (#195). A signed
/// revocation records every chain the revoker may revoke, and reports success only when the capability no
/// longer verifies on this verifier, whichever of its proofs a holder keeps.
/// </summary>
public class RevocationOfEveryChainTests
{
    private readonly InMemoryDidProvider _did = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;
    private int _targets;

    public RevocationOfEveryChainTests()
    {
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
    }

    private VerificationService Verifier(IDidResolver? resolver = null) => new(
        resolver ?? _did, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore(),
        relationshipResolver: _did, rootResolver: _did);

    /// <summary>A leaf with one proof per copy of its parent, each copy controlled by its own delegator.</summary>
    private sealed record Leaf(Capability Capability, string Owner, string Holder, string[] Delegators, Proof[] Proofs)
    {
        public Capability With(params Proof[] proofs)
        {
            var copy = ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(Capability);
            copy.Proof = ProofSet.FromValues(proofs);
            return CapabilityJson.Parse(CapabilityJson.Serialize(copy));
        }
    }

    // `lapsed` lists the chains whose parent proof is past its own expires; the leaf's proofs never are.
    private async Task<Leaf> LeafAsync(int chains, params int[] lapsed)
    {
        var owner = _did.GenerateDidKey();
        var holder = _did.GenerateDidKey();
        var delegators = Enumerable.Range(0, chains).Select(_ => _did.GenerateDidKey()).ToArray();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(owner, $"https://every-chain.example/{++_targets}"));
        var parent = await _caps.DelegateCapabilityAsync(root, delegators[0], new[] { "read" }, DateTime.UtcNow.AddDays(2));
        var leaf = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var proofs = new List<Proof>();
        for (var i = 0; i < chains; i++)
        {
            var copy = CapabilityJson.Parse(CapabilityJson.Serialize(parent));
            copy.Controller = delegators[i];
            copy.Proof = ProofSet.FromSingle(await _signing.SignCapabilityAsync(
                copy, owner, Proof.CapabilityDelegationPurpose, new object[] { root.Id }));
            if (lapsed.Contains(i))
                await ProofMemberSigner.ResignAsync(_did, copy, owner, "expires",
                    JsonSerializer.SerializeToElement(ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(-1))));
            proofs.Add(await _signing.SignCapabilityAsync(
                leaf, delegators[i], Proof.CapabilityDelegationPurpose, new object[] { root.Id, copy }));
        }
        return new Leaf(leaf, owner, holder, delegators, proofs.ToArray());
    }

    private async Task<bool> RevokeAsync(VerificationService verifier, Capability capability, string revoker)
        => await verifier.RevokeCapabilityAsync(
            capability, await _signing.SignRevocationAsync(capability.Id, revoker, capability.InvocationTarget));

    private async Task AssertEveryPathAsync(VerificationService verifier, Capability capability, string holder, bool valid)
    {
        var envelope = _caps.CreateInvocation(capability, "read");
        envelope.Proof = await _signing.SignInvocationAsync(envelope, holder);
        var document = await _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(capability), "read", capability.InvocationTarget, holder);

        (await verifier.VerifyCapabilityChainDetailedAsync(capability)).IsValid.Should().Be(valid);
        (await verifier.VerifyCapabilityProofDetailedAsync(capability)).IsValid.Should().Be(valid);
        (await verifier.VerifyInvocationDetailedAsync(envelope, capability)).IsValid.Should().Be(valid);
        (await verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", new[] { capability.InvocationTarget }))
            .IsValid.Should().Be(valid);
    }

    [Theory(DisplayName = "A successful revocation stops the capability on every path, with any subset of its proofs")]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task Owner_RevokesEveryChain(bool firstLapsed, bool reversed)
    {
        var leaf = await LeafAsync(2, firstLapsed ? [0] : []);
        var proofs = reversed ? leaf.Proofs.Reverse().ToArray() : leaf.Proofs;
        var full = leaf.With(proofs);
        var verifier = Verifier();
        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: true);

        (await RevokeAsync(verifier, full, leaf.Owner)).Should().BeTrue();

        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: false);
        foreach (var proof in proofs)
            await AssertEveryPathAsync(verifier, leaf.With(proof), leaf.Holder, valid: false);
        foreach (var delegator in leaf.Delegators)
            (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(delegator))).Should().BeTrue(
                "a lapsed chain is recorded too: a verifier with a slower clock still accepts it");
    }

    [Theory(DisplayName = "A revoker without authority over a live chain neither revokes it nor reports success")]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task DelegatorOfOneChain_DoesNotRevokeTheOther(bool firstLapsed, bool reversed)
    {
        var leaf = await LeafAsync(2, firstLapsed ? [0] : []);
        var (revoker, other) = (leaf.Delegators[0], leaf.Delegators[1]);
        var full = leaf.With(reversed ? leaf.Proofs.Reverse().ToArray() : leaf.Proofs);
        var verifier = Verifier();

        (await RevokeAsync(verifier, full, revoker)).Should().BeFalse("the capability still verifies on the other chain");

        (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(other))).Should().BeFalse();
        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: true);
        await AssertEveryPathAsync(verifier, leaf.With(leaf.Proofs[1]), leaf.Holder, valid: true);

        // The revoker's own chain is revoked all the same; the other needs its own delegator or the owner.
        (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(revoker))).Should().BeTrue();
        await AssertEveryPathAsync(verifier, leaf.With(leaf.Proofs[0]), leaf.Holder, valid: false);
        (await RevokeAsync(verifier, leaf.With(leaf.Proofs[1]), other)).Should().BeTrue();
        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: false);
    }

    [Theory(DisplayName = "A lapsed chain that the revoker may not revoke does not keep the revocation from succeeding")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DelegatorOfTheLiveChain_Succeeds_BesideALapsedOne(bool reversed)
    {
        var leaf = await LeafAsync(2, 0);
        var full = leaf.With(reversed ? leaf.Proofs.Reverse().ToArray() : leaf.Proofs);
        var verifier = Verifier();

        (await RevokeAsync(verifier, full, leaf.Delegators[1])).Should().BeTrue();

        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: false);
        (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(leaf.Delegators[0]))).Should().BeFalse();
    }

    // 6.0.1 never reads a proof's own expires, so on a shared store it accepts the other chain whatever the member says.
    [Theory(DisplayName = "A chain whose proof has an expires that cannot be read counts, unlike a lapsed one")]
    [InlineData("2099-12-31T00:00:00Z", false)]
    [InlineData("2099-12-31", false)]
    [InlineData("23:59:59", false)]
    [InlineData("garbage", false)]
    [InlineData("2020-01-01T00:00:00Z", true)]
    public async Task ChainOutOfReach_WithAnExpiresOfItsOwn(string expires, bool revoked)
    {
        foreach (var reversed in new[] { false, true })
        {
            var leaf = await LeafAsync(2);
            await ProofMemberSigner.ResignAsync(
                _did, leaf.Capability, leaf.Delegators[1], "expires", JsonSerializer.SerializeToElement(expires), leaf.Proofs[1]);
            var full = leaf.With(reversed ? leaf.Proofs.Reverse().ToArray() : leaf.Proofs);
            var verifier = Verifier();

            (await RevokeAsync(verifier, full, leaf.Delegators[0])).Should().Be(revoked);

            (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(leaf.Delegators[0]))).Should().BeTrue();
            (await RevokeAsync(verifier, full, leaf.Owner)).Should().BeTrue("the owner of the root may revoke both");
            (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(leaf.Delegators[1]))).Should().BeTrue();
        }
    }

    [Theory(DisplayName = "An outsider revokes nothing, and a lapsed chain gives no authority over a live one")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Outsider_RevokesNothing(bool reversed)
    {
        var leaf = await LeafAsync(2, 0);
        var full = leaf.With(reversed ? leaf.Proofs.Reverse().ToArray() : leaf.Proofs);
        var verifier = Verifier();

        (await RevokeAsync(verifier, full, _did.GenerateDidKey())).Should().BeFalse();
        (await RevokeAsync(verifier, leaf.With(leaf.Proofs[1]), leaf.Delegators[0])).Should().BeFalse();

        foreach (var delegator in leaf.Delegators)
            (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(delegator))).Should().BeFalse();
        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: true);
    }

    [Theory(DisplayName = "A junk proof neither blocks the revocation nor its success")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task JunkProof_DoesNotVetoTheRevocation(bool unparsableParent)
    {
        var leaf = await LeafAsync(2);
        var junk = Junk(leaf, unparsableParent);

        foreach (var proofs in new[] { leaf.Proofs.Append(junk).ToArray(), leaf.Proofs.Prepend(junk).ToArray() })
        {
            var verifier = Verifier();
            (await RevokeAsync(verifier, leaf.With(proofs), leaf.Owner)).Should().BeTrue();
            await AssertEveryPathAsync(verifier, leaf.With(leaf.Proofs), leaf.Holder, valid: false);
        }
    }

    // The junk proof is the only one not past its date, so the first search follows nothing else.
    [Theory(DisplayName = "A junk proof does not block revoking a lapsed delegation")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task JunkProof_BesideALapsedOne_DoesNotBlockTheRevocation(bool unparsableParent)
    {
        var leaf = await LeafAsync(1);
        var junk = Junk(leaf, unparsableParent);
        await ProofMemberSigner.ResignAsync(_did, leaf.Capability, leaf.Delegators[0], "expires",
            JsonSerializer.SerializeToElement(ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(-1))), leaf.Proofs[0]);

        foreach (var proofs in new[] { new[] { leaf.Proofs[0], junk }, new[] { junk, leaf.Proofs[0] } })
        {
            var verifier = Verifier();
            (await RevokeAsync(verifier, leaf.With(proofs), leaf.Owner)).Should().BeTrue();
            (await verifier.IsCapabilityRevokedAsync(leaf.Capability.Id, RevocationScope.Delegated(leaf.Delegators[0]))).Should().BeTrue();
        }
    }

    private static Proof Junk(Leaf leaf, bool unparsableParent)
    {
        var junk = leaf.With(leaf.Proofs[0]).Proof!.Primary;
        if (unparsableParent)
            junk.CapabilityChain = new object[] { junk.CapabilityChain![0], JsonDocument.Parse("""{"id":5}""").RootElement.Clone() };
        else
            junk.ProofValue = "z" + new string('1', 64);
        return junk;
    }

    [Fact(DisplayName = "A chain that could not be checked is not reported as revoked, and the request can be retried")]
    public async Task ResolverFaultOnOneChain_IsNotReportedAsSuccess()
    {
        var leaf = await LeafAsync(2);
        var full = leaf.With(leaf.Proofs);
        var resolver = new Faulting(_did) { Unavailable = leaf.Delegators[1] };
        var verifier = Verifier(resolver);
        var request = await _signing.SignRevocationAsync(full.Id, leaf.Owner, full.InvocationTarget);

        (await verifier.RevokeCapabilityAsync(full, request)).Should().BeFalse();
        (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(leaf.Delegators[0]))).Should().BeTrue();

        resolver.Unavailable = null;
        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: true);
        (await verifier.RevokeCapabilityAsync(full, request)).Should().BeTrue();
        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: false);
    }

    [Fact(DisplayName = "Past the search limit a revocation succeeds only when every delegator on the leaf is recorded")]
    public async Task MoreChainsThanTheLimit()
    {
        var leaf = await LeafAsync(VerificationService.MaxChainCandidates + 1);
        var verifier = Verifier();

        (await RevokeAsync(verifier, leaf.With(leaf.Proofs), leaf.Owner)).Should().BeFalse("the last chain was not reached");
        await AssertEveryPathAsync(verifier, leaf.With(leaf.Proofs[^1]), leaf.Holder, valid: true);

        (await RevokeAsync(verifier, leaf.With(leaf.Proofs[..^1]), leaf.Owner)).Should().BeTrue("those chains are already revoked");
        (await RevokeAsync(verifier, leaf.With(leaf.Proofs[^1]), leaf.Owner)).Should().BeTrue();
        await AssertEveryPathAsync(verifier, leaf.With(leaf.Proofs), leaf.Holder, valid: false);
    }

    [Fact(DisplayName = "More ancestor routes than the limit do not keep a revocation from succeeding")]
    public async Task CoSignedAncestorsPastTheLimit()
    {
        var controllers = Enumerable.Range(0, 5).Select(_ => _did.GenerateDidKey()).ToArray();
        var holder = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(controllers, "https://every-chain.example/co-signed"));
        var parent = await CoSignAsync(root, 3, new object[] { root.Id });
        var middle = await CoSignAsync(parent, 2, new object[] { root.Id, parent });
        var leaf = await _caps.DelegateCapabilityAsync(
            middle, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1), signerDid: controllers[0]);
        leaf = CapabilityJson.Parse(CapabilityJson.Serialize(leaf));
        var verifier = Verifier();
        await AssertEveryPathAsync(verifier, leaf, holder, valid: true);

        (await RevokeAsync(verifier, leaf, controllers[1])).Should().BeTrue("every route passes through the one leaf proof");

        await AssertEveryPathAsync(verifier, leaf, holder, valid: false);

        // Delegated by all five controllers to the same five, so each level multiplies the routes by five.
        async Task<Capability> CoSignAsync(Capability from, int days, object[] chain)
        {
            var next = await _caps.DelegateCapabilityAsync(
                from, controllers, new[] { "read" }, DateTime.UtcNow.AddDays(days), signerDid: controllers[0]);
            var proofs = new List<Proof> { next.Proof!.Primary };
            foreach (var signer in controllers.Skip(1))
                proofs.Add(await _signing.SignCapabilityAsync(next, signer, Proof.CapabilityDelegationPurpose, chain));
            next.Proof = ProofSet.FromValues(proofs.ToArray());
            return next;
        }
    }

    [Fact(DisplayName = "Lapsed chains do not use up the limit before a live one is recorded")]
    public async Task LapsedChainsPastTheLimit_DoNotHideALiveOne()
    {
        var lapsed = VerificationService.MaxChainCandidates;
        var leaf = await LeafAsync(2);
        var expired = new List<Proof>();
        for (var i = 0; i < lapsed; i++)
        {
            var proof = await _signing.SignCapabilityAsync(
                leaf.Capability, leaf.Delegators[0], Proof.CapabilityDelegationPurpose, leaf.Proofs[0].CapabilityChain!);
            await ProofMemberSigner.ResignAsync(_did, leaf.Capability, leaf.Delegators[0], "expires",
                JsonSerializer.SerializeToElement(ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(-1 - i))), proof);
            expired.Add(proof);
        }
        var full = leaf.With(expired.Append(leaf.Proofs[1]).ToArray());
        var verifier = Verifier();
        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: true);

        (await RevokeAsync(verifier, full, leaf.Owner)).Should().BeTrue();

        await AssertEveryPathAsync(verifier, full, leaf.Holder, valid: false);
        (await verifier.IsCapabilityRevokedAsync(full.Id, RevocationScope.Delegated(leaf.Delegators[0]))).Should().BeTrue();
    }

    private sealed class Faulting(IDidResolver inner) : IDidResolver
    {
        public string? Unavailable { get; set; }

        public Task<ResolvedKey> ResolvePublicKeyAsync(string did)
            => Unavailable is { } down && did.StartsWith(down, StringComparison.Ordinal)
                ? throw new HttpRequestException("The DID host is unavailable.")
                : inner.ResolvePublicKeyAsync(did);

        public Task<string> GetVerificationMethodAsync(string did) => inner.GetVerificationMethodAsync(did);
    }
}

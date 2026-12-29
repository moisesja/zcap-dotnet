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
/// The key lookup of a delegation proof (#179): a key that can never resolve is
/// <see cref="VerificationOutcome.InvalidDelegation"/>, a resolver that failed is
/// <see cref="VerificationOutcome.CouldNotVerify"/> and is logged. A fault in one proof of a set neither
/// refuses a valid chain nor hides a revocation, and a junk proof does not get a Warning of its own.
/// </summary>
public class DelegatorKeyOutcomeTests
{
    private readonly InMemoryDidProvider _dids = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;
    private readonly InMemoryRootCapabilityResolver _roots = new();
    private readonly RevocationService _revocations = new(new InMemoryRevocationStore());
    private readonly CapturingLogger<VerificationService> _log = new();
    private readonly InvokerKeyOutcomeTests.CountingNonceStore _nonces = new();
    private readonly FaultingKeyResolver<InMemoryDidProvider> _resolver;
    private readonly VerificationService _verifier;

    public DelegatorKeyOutcomeTests()
    {
        _signing = new SigningService(_dids, _dids);
        _caps = new CapabilityService(_signing);
        _resolver = new FaultingKeyResolver<InMemoryDidProvider>(_dids);
        _verifier = new VerificationService(
            _resolver, _revocations, _nonces, nonceWindow: null, logger: _log, rootResolver: _roots);
    }

    public enum Entry { Chain, StandaloneProof, Invocation }

    /// <param name="signedCopy">For an invocation, the copy to sign when the signer refuses <paramref name="capability"/>;
    /// it is swapped in afterwards. The chain is refused before the invoker's signature is checked.</param>
    private async Task<VerificationResult> VerifyAsync(
        Entry entry, Capability capability, string holder, Capability? signedCopy = null)
    {
        switch (entry)
        {
            case Entry.Chain: return await _verifier.VerifyCapabilityChainDetailedAsync(capability);
            case Entry.StandaloneProof: return await _verifier.VerifyCapabilityProofDetailedAsync(capability);
            default:
                var document = await _signing.SignCapabilityInvocationAsync(
                    InvocationCapability.FromCapability(signedCopy ?? capability), "read", capability.InvocationTarget, holder);
                if (signedCopy is not null)
                    document["proof"]!["capability"] = JsonNode.Parse(CapabilityJson.Serialize(capability));
                return await _verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", capability.InvocationTarget);
        }
    }

    private static Capability With(Capability capability, params Proof[] proofs)
    {
        var copy = CapabilityJson.Parse(CapabilityJson.Serialize(capability));
        copy.Proof = ProofSet.FromValues(proofs);
        return CapabilityJson.Parse(CapabilityJson.Serialize(copy)); // no Proof is shared between copies
    }

    private Task<Capability> DelegateAsync(Capability parent, string controller, string? signer = null) =>
        _caps.DelegateCapabilityAsync(parent, controller, new[] { "read" },
            parent.ExpiresAt?.AddMinutes(-1) ?? DateTime.UtcNow.AddDays(1), signer);

    /// <summary>A grant that both controllers of its root signed; each proof is valid on its own.</summary>
    private async Task<(Capability Grant, Proof Alice, Proof Bob, string AliceDid, string BobDid, string Holder)> CoSignedAsync()
    {
        var (alice, bob, holder) = (_dids.GenerateDidKey(), _dids.GenerateDidKey(), _dids.GenerateDidKey());
        var root = _roots.Register(await _caps.CreateRootCapabilityAsync(
            new[] { alice, bob }, $"https://example.com/delegator-keys/{Guid.NewGuid()}"));
        var grant = await DelegateAsync(root, holder, alice);
        var bobProof = await _signing.SignCapabilityAsync(
            grant, bob, Proof.CapabilityDelegationPurpose, new object[] { root.Id });
        return (grant, grant.Proof!.Primary, bobProof, alice, bob, holder);
    }

    private async Task RevokeAsync(Capability capability, string revoker)
    {
        var request = await _signing.SignRevocationAsync(capability.Id, revoker, capability.InvocationTarget);
        (await _verifier.RevokeCapabilityAsync(capability, request)).Should().BeTrue();
    }

    private IEnumerable<string> Warnings => _log.Entries.Where(e => e.Level >= LogLevel.Warning).Select(e => e.Message);

    public static TheoryData<Entry, string> EveryEntry(string rows)
    {
        var data = new TheoryData<Entry, string>();
        foreach (var entry in Enum.GetValues<Entry>())
            foreach (var row in rows.Split('|'))
                data.Add(entry, row);
        return data;
    }

    [Theory]
    [MemberData(nameof(EveryEntry), "did:key:z6MkNotAKey#z6MkNotAKey|did:web:nobody.example#key-1||null")]
    public async Task DelegatorKeyNeverResolves_IsInvalidDelegation(Entry entry, string method)
    {
        var (grant, alice, _, _, _, holder) = await CoSignedAsync();
        var broken = With(grant, alice);
        broken.Proof!.Primary.VerificationMethod = method == "null" ? null! : method;

        var result = await VerifyAsync(entry, broken, holder, signedCopy: With(grant, alice));

        result.Outcome.Should().Be(VerificationOutcome.InvalidDelegation, result.Message);
        Warnings.Should().BeEmpty("any client can send this");
        (await VerifyAsync(entry, With(grant, alice), holder)).IsValid.Should().BeTrue("only the verificationMethod was wrong");
    }

    [Theory]
    [MemberData(nameof(EveryEntry), "network|timeout|no key|wrapped network|parse error")]
    public async Task DelegatorResolverFault_IsCouldNotVerify_AndLoggedOnce(Entry entry, string fault)
    {
        var (grant, alice, _, aliceDid, _, holder) = await CoSignedAsync();
        InvokerKeyOutcomeTests.Break(_resolver, aliceDid, fault);

        var result = await VerifyAsync(entry, With(grant, alice), holder);

        result.Outcome.Should().Be(VerificationOutcome.CouldNotVerify, result.Message);
        result.Fault.Should().BeNull("the exception is logged, never returned");
        _log.Entries.Should().ContainSingle(e => e.Message.Contains("failed closed") && e.Exception != null)
            .Which.Level.Should().Be(fault is "wrapped network" or "parse error" ? LogLevel.Debug : LogLevel.Warning);

        _resolver.Failures.Clear();
        (await VerifyAsync(entry, With(grant, alice), holder)).IsValid.Should().BeTrue();
    }

    public static TheoryData<Entry, string, bool> FaultsInBothPositions()
    {
        var data = new TheoryData<Entry, string, bool>();
        foreach (var entry in Enum.GetValues<Entry>())
            foreach (var fault in new[] { "network", "timeout", "wrapped network" })
                foreach (var faultFirst in new[] { true, false })
                    data.Add(entry, fault, faultFirst);
        return data;
    }

    [Theory]
    [MemberData(nameof(FaultsInBothPositions))]
    public async Task FaultingProofBesideAValidOne_ChangesNothing(Entry entry, string fault, bool faultFirst)
    {
        var (grant, alice, bob, _, bobDid, holder) = await CoSignedAsync();
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, fault);

        var result = await VerifyAsync(entry, faultFirst ? With(grant, bob, alice) : With(grant, alice, bob), holder);

        result.Outcome.Should().Be(VerificationOutcome.Valid, result.Message);
        Warnings.Should().BeEmpty();
    }

    [Theory]
    [MemberData(nameof(FaultsInBothPositions))]
    public async Task FaultingCoSigner_DoesNotHideTheRevocation(Entry entry, string fault, bool faultFirst)
    {
        // Alice revoked the copy that carries only her proof, so Bob's route is not revoked, only unknown.
        var (grant, alice, bob, aliceDid, bobDid, holder) = await CoSignedAsync();
        await RevokeAsync(With(grant, alice), aliceDid);
        var both = faultFirst ? With(grant, bob, alice) : With(grant, alice, bob);
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, fault);

        (await VerifyAsync(entry, both, holder)).Outcome.Should().Be(VerificationOutcome.Revoked);
        Warnings.Should().BeEmpty("the revocation decided the call, not the fault");

        _resolver.Failures.Clear();
        (await VerifyAsync(entry, both, holder)).Outcome.Should().Be(VerificationOutcome.Valid, "Bob's proof was never revoked");
    }

    [Theory]
    [MemberData(nameof(FaultsInBothPositions))]
    public async Task FaultingCoSignerOfARevokedParent_DoesNotHideTheRevocation(Entry entry, string fault, bool faultFirst)
    {
        var (parent, alice, bob, aliceDid, bobDid, middle) = await CoSignedAsync();
        await RevokeAsync(With(parent, alice), aliceDid);
        var holder = _dids.GenerateDidKey();
        var child = await DelegateAsync(faultFirst ? With(parent, bob, alice) : With(parent, alice, bob), holder, middle);
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, fault);

        (await VerifyAsync(entry, child, holder)).Outcome.Should().Be(VerificationOutcome.Revoked);
        Warnings.Should().BeEmpty();

        _resolver.Failures.Clear();
        (await VerifyAsync(entry, child, holder)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Theory]
    [InlineData(Entry.Chain)]
    [InlineData(Entry.Invocation)]
    public async Task UnbuildableProofAfterARevokedOne_DoesNotHideTheRevocation(Entry entry)
    {
        var (grant, alice, bob, aliceDid, _, holder) = await CoSignedAsync();
        await RevokeAsync(With(grant, alice), aliceDid);
        bob.CapabilityChain = new object[] { "urn:zcap:root:https%3A%2F%2Fexample.com%2Funknown" };

        (await VerifyAsync(entry, With(grant, alice, bob), holder)).Outcome.Should().Be(VerificationOutcome.Revoked);
        (await VerifyAsync(entry, With(grant, bob), holder)).Outcome.Should().Be(VerificationOutcome.CouldNotVerify,
            "on its own that proof names a root the verifier cannot obtain");
        Warnings.Should().BeEmpty("any client can name an unknown root");
    }

    [Theory]
    [MemberData(nameof(FaultsInBothPositions))]
    public async Task FaultingProofBesideABrokenOne_IsCouldNotVerify(Entry entry, string fault, bool faultFirst)
    {
        // Bob's proof may be good, so a retry can still succeed: the broken proof must not say otherwise.
        var (grant, alice, bob, _, bobDid, holder) = await CoSignedAsync();
        alice.ProofValue = MultibaseCodec.Encode(new byte[64]);
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, fault);

        (await VerifyAsync(entry, faultFirst ? With(grant, bob, alice) : With(grant, alice, bob), holder))
            .Outcome.Should().Be(VerificationOutcome.CouldNotVerify);

        _resolver.Failures.Clear();
        (await VerifyAsync(entry, With(grant, alice, bob), holder)).IsValid.Should().BeTrue();
        (await VerifyAsync(entry, With(grant, alice), holder)).Outcome.Should().Be(VerificationOutcome.InvalidSignature);
    }

    [Theory]
    [MemberData(nameof(FaultsInBothPositions))]
    public async Task FaultInTheAncestryBesideABrokenProof_IsCouldNotVerify(Entry entry, string fault, bool faultFirst)
    {
        // The child's own proof verifies; the lookup that fails is the one for its parent's delegator.
        var (parent, alice, _, aliceDid, _, middle) = await CoSignedAsync();
        var holder = _dids.GenerateDidKey();
        var child = await DelegateAsync(With(parent, alice), holder, middle);
        var good = child.Proof!.Primary;
        var broken = With(child, good).Proof!.Primary;
        broken.ProofValue = MultibaseCodec.Encode(new byte[64]);
        InvokerKeyOutcomeTests.Break(_resolver, aliceDid, fault);

        (await VerifyAsync(entry, faultFirst ? With(child, good, broken) : With(child, broken, good), holder))
            .Outcome.Should().Be(VerificationOutcome.CouldNotVerify);
        _log.Entries.Should().ContainSingle(e => e.Message.Contains("failed closed"));

        _resolver.Failures.Clear();
        (await VerifyAsync(Entry.Chain, With(child, good), holder)).Outcome.Should().Be(VerificationOutcome.Valid);
        (await VerifyAsync(Entry.Chain, With(child, broken), holder)).Outcome.Should().Be(VerificationOutcome.InvalidSignature);
    }

    [Theory]
    [MemberData(nameof(EveryEntry), "network|timeout")]
    public async Task ManyFaultingJunkProofs_LogOneWarning(Entry entry, string fault)
    {
        var (grant, alice, _, _, _, holder) = await CoSignedAsync();
        var junk = Enumerable.Range(0, 12).Select(i =>
        {
            var did = $"did:web:junk-{i}.example";
            InvokerKeyOutcomeTests.Break(_resolver, did, fault);
            var proof = With(grant, alice).Proof!.Primary;
            proof.VerificationMethod = $"{did}#key-1";
            return proof;
        }).ToArray();

        (await VerifyAsync(entry, With(grant, junk), holder)).Outcome.Should().Be(VerificationOutcome.CouldNotVerify);
        Warnings.Should().ContainSingle();

        _log.Entries.Clear();
        (await VerifyAsync(entry, With(grant, [.. junk, alice]), holder)).IsValid.Should().BeTrue();
        Warnings.Should().BeEmpty("the valid proof decided the call");
    }

    [Fact]
    public async Task Revoke_DelegatorResolverFault_IsRefused_LoggedOnce_AndCanBeRetried()
    {
        var (grant, alice, _, aliceDid, _, holder) = await CoSignedAsync();
        var copy = With(grant, alice);
        var request = await _signing.SignRevocationAsync(copy.Id, holder, copy.InvocationTarget);
        InvokerKeyOutcomeTests.Break(_resolver, aliceDid, "network");

        (await _verifier.RevokeCapabilityAsync(copy, request)).Should().BeFalse();
        Warnings.Should().ContainSingle().Which.Should().Contain("AuthorizeRevocationAsync");
        _nonces.Writes.Should().Be(0);

        _resolver.Failures.Clear();
        (await _verifier.RevokeCapabilityAsync(copy, request)).Should().BeTrue();
    }

    [Fact]
    public async Task Revoke_CoSignerLookupTimesOut_RecordsNothing_AndCanBeRetried()
    {
        var (grant, alice, bob, aliceDid, bobDid, _) = await CoSignedAsync();
        var both = With(grant, alice, bob);
        var request = await _signing.SignRevocationAsync(both.Id, aliceDid, both.InvocationTarget);
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, "timeout");

        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeFalse(
            "recording Alice's scope alone would leave a copy with only Bob's proof usable");
        (await _verifier.IsCapabilityRevokedAsync(both.Id, RevocationScope.Delegated(aliceDid))).Should().BeFalse();
        _nonces.Writes.Should().Be(0);
        Warnings.Should().ContainSingle();

        _resolver.Failures.Clear();
        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeTrue();
        (await _verifier.IsCapabilityRevokedAsync(both.Id, RevocationScope.Delegated(bobDid))).Should().BeTrue();
    }

    [Fact]
    public async Task Revoke_CoSignerLookupsFail_WarnsOnceThatTheRecordOmitsThem()
    {
        // A lookup that fails, unlike one that times out, leaves the co-signer out of the record, so the operator
        // must hear of it: a copy carrying only that co-signer's proof stays usable.
        var (grant, alice, bob, aliceDid, bobDid, _) = await CoSignedAsync();
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, "network");
        InvokerKeyOutcomeTests.Break(_resolver, "did:web:junk.example", "network");
        var junk = With(grant, bob).Proof!.Primary;
        junk.VerificationMethod = "did:web:junk.example#key-1";

        await RevokeAsync(With(grant, alice, bob, junk), aliceDid);

        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer");
    }
}

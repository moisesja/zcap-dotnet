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
        Entry entry, Capability capability, string holder, Capability? signedCopy = null,
        VerificationService? verifier = null)
    {
        verifier ??= _verifier;
        switch (entry)
        {
            case Entry.Chain: return await verifier.VerifyCapabilityChainDetailedAsync(capability);
            case Entry.StandaloneProof: return await verifier.VerifyCapabilityProofDetailedAsync(capability);
            default:
                var document = await _signing.SignCapabilityInvocationAsync(
                    InvocationCapability.FromCapability(signedCopy ?? capability), "read", capability.InvocationTarget, holder);
                if (signedCopy is not null)
                    document["proof"]!["capability"] = JsonNode.Parse(CapabilityJson.Serialize(capability));
                return await verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", capability.InvocationTarget);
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
    /// <param name="moreControllers">Further controllers of the root, who did not sign.</param>
    private async Task<(Capability Grant, Proof Alice, Proof Bob, string AliceDid, string BobDid, string Holder)> CoSignedAsync(
        params string[] moreControllers)
    {
        var (alice, bob, holder) = (_dids.GenerateDidKey(), _dids.GenerateDidKey(), _dids.GenerateDidKey());
        var root = _roots.Register(await _caps.CreateRootCapabilityAsync(
            moreControllers.Prepend(bob).Prepend(alice).ToArray(), $"https://example.com/delegator-keys/{Guid.NewGuid()}"));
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
            .Which.Level.Should().Be(fault is "parse error" ? LogLevel.Debug : LogLevel.Warning);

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
    public async Task Revoke_CoSignerLookupTimesOut_RecordsTheOthers_AndCanBeRetried()
    {
        var (grant, alice, bob, aliceDid, bobDid, _) = await CoSignedAsync();
        var both = With(grant, alice, bob);
        var request = await _signing.SignRevocationAsync(both.Id, aliceDid, both.InvocationTarget);
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, "timeout");

        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeFalse(
            "a copy with only Bob's proof is still usable");
        (await _verifier.IsCapabilityRevokedAsync(both.Id, RevocationScope.Delegated(aliceDid))).Should().BeTrue(
            "what could be checked is recorded at once (#195)");
        _nonces.Writes.Should().Be(0);
        Warnings.Should().ContainSingle();

        _resolver.Failures.Clear();
        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeTrue();
        (await _verifier.IsCapabilityRevokedAsync(both.Id, RevocationScope.Delegated(bobDid))).Should().BeTrue();
    }

    [Theory]
    [InlineData("network", "network")]
    [InlineData("wrapped network", "wrapped network")]
    [InlineData("network", "parse error")]
    [InlineData("parse error", "parse error")]
    [InlineData("timeout", "network")]
    public async Task Revoke_CoSignerLookupsFail_WarnsOnceThatTheRecordOmitsThem(string fault, string junkFault)
    {
        // A lookup that fails leaves the co-signer out of the record, so the revoker is told no and the operator
        // hears of it (#195): a copy carrying only that co-signer's proof stays usable.
        var (grant, alice, bob, aliceDid, bobDid, _) = await CoSignedAsync();
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, fault);

        var copy = With(grant, alice, Junk(grant, alice, 0, junkFault), bob);
        (await _verifier.RevokeCapabilityAsync(
            copy, await _signing.SignRevocationAsync(copy.Id, aliceDid, copy.InvocationTarget))).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(bobDid)
            .And.NotContain("junk", "nobody could ever verify that proof");
    }

    /// <summary>Makes only the numbered key lookups of <paramref name="did"/> fail; the others succeed.</summary>
    private void FailLookups(string did, string fault, params int[] numbers)
    {
        InvokerKeyOutcomeTests.Break(_resolver, did, fault);
        var fail = _resolver.Failures[did];
        var lookup = 0;
        _resolver.Failures[did] = () => numbers.Contains(++lookup) ? fail() : _dids.ResolvePublicKeyAsync(did);
    }

    private async Task<bool> IsRecordedAsync(Capability capability, string delegator) =>
        await _verifier.IsCapabilityRevokedAsync(capability.Id, RevocationScope.Delegated(delegator));

    // Every proof named "bob" is the same valid proof; the digits say which lookups of his key fail.
    [Theory]
    [InlineData("alice,bob,bob", "1", true)]
    [InlineData("alice,bob,bob", "2", true)] // the first one is recorded, so there is no second lookup
    [InlineData("bob,alice,bob", "12", true)] // fails for both chains; asked once more for the record
    [InlineData("alice,bob", "1", true)] // likewise
    [InlineData("alice,bob", "12", false)]
    [InlineData("alice,bob,bob", "1234", false)]
    public async Task Revoke_WarnsOnlyWhenACoSignerIsStillMissingFromTheRecord(string proofs, string failures, bool bobRecorded)
    {
        var (grant, alice, bob, aliceDid, bobDid, _) = await CoSignedAsync();
        var copy = With(grant, proofs.Split(',').Select(name => name == "alice" ? alice : bob).ToArray());
        FailLookups(bobDid, "network", failures.Select(digit => digit - '0').ToArray());

        (await _verifier.RevokeCapabilityAsync(copy, await _signing.SignRevocationAsync(copy.Id, aliceDid, copy.InvocationTarget)))
            .Should().Be(bobRecorded, "success means that nobody is missing (#195)");

        (await IsRecordedAsync(copy, aliceDid)).Should().BeTrue();
        (await IsRecordedAsync(copy, bobDid)).Should().Be(bobRecorded);
        if (bobRecorded)
            Warnings.Should().BeEmpty("nobody is missing from the record");
        else
            Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Revoke_ACoSignerWhoIsRecordedLater_DoesNotSettleAnother(bool missingFirst)
    {
        // The root lists the missing signer: anyone else would be refused for good, whatever its lookup says (#195).
        var (grant, alice, bob, aliceDid, bobDid, _) = await CoSignedAsync("did:web:junk-0.example");
        var missing = Junk(grant, bob, 0, "parse error");
        var copy = missingFirst ? With(grant, alice, missing, bob, bob) : With(grant, alice, bob, bob, missing);
        FailLookups(bobDid, "network", 1);

        (await _verifier.RevokeCapabilityAsync(
            copy, await _signing.SignRevocationAsync(copy.Id, aliceDid, copy.InvocationTarget))).Should().BeFalse();

        (await IsRecordedAsync(copy, bobDid)).Should().BeTrue();
        (await IsRecordedAsync(copy, "did:web:junk-0.example")).Should().BeFalse();
        _log.Entries.Where(e => e.Level >= LogLevel.Warning).Should().ContainSingle()
            .Which.Exception.Should().BeOfType<FormatException>("that is the lookup of the co-signer who is missing, not Bob's");
    }

    /// <summary>A copy of <paramref name="proof"/> under a did:web method; its lookup fails when a fault is given.</summary>
    private Proof Junk(Capability grant, Proof proof, int number, string? fault)
    {
        var did = $"did:web:junk-{number}.example";
        if (fault is not null)
            InvokerKeyOutcomeTests.Break(_resolver, did, fault);
        var junk = With(grant, proof).Proof!.Primary;
        junk.VerificationMethod = $"{did}#key-1";
        return junk;
    }

    private Proof[] JunkSet(Capability grant, Proof proof, int count, string? fault) =>
        Enumerable.Range(0, count).Select(i => Junk(grant, proof, i, fault)).ToArray();

    [Theory]
    [InlineData(Entry.Chain)]
    [InlineData(Entry.StandaloneProof)]
    [InlineData(Entry.Invocation)]
    public async Task JunkBeyondTheCandidateLimit_HidesNeitherARevocationNorAFault(Entry entry)
    {
        var (grant, alice, bob, aliceDid, bobDid, holder) = await CoSignedAsync();
        await RevokeAsync(With(grant, alice), aliceDid);
        var junk = JunkSet(grant, alice, VerificationService.MaxChainCandidates, fault: null);
        InvokerKeyOutcomeTests.Break(_resolver, bobDid, "network");

        (await VerifyAsync(entry, With(grant, [alice, .. junk]), holder)).Outcome.Should().Be(VerificationOutcome.Revoked);
        Warnings.Should().BeEmpty();

        (await VerifyAsync(entry, With(grant, [bob, .. junk]), holder)).Outcome.Should().Be(VerificationOutcome.CouldNotVerify);
        Warnings.Should().ContainSingle();
    }

    [Theory]
    [MemberData(nameof(EveryEntry), "network|timeout|wrapped network")]
    public async Task ParseErrorBesideAnOutage_DoesNotKeepItOutOfTheWarningLog(Entry entry, string fault)
    {
        var (grant, alice, _, aliceDid, _, middle) = await CoSignedAsync();
        var junk = Junk(grant, alice, 0, "parse error");
        var holder = _dids.GenerateDidKey();
        var children = new[]
        {
            await DelegateAsync(With(grant, junk, alice), holder, middle),
            await DelegateAsync(With(grant, alice, junk), holder, middle)
        };
        InvokerKeyOutcomeTests.Break(_resolver, aliceDid, fault);

        foreach (var (capability, controller) in new[]
                 {
                     (With(grant, junk, alice), middle), (With(grant, alice, junk), middle),
                     (children[0], holder), (children[1], holder)
                 })
        {
            _log.Entries.Clear();
            (await VerifyAsync(entry, capability, controller)).Outcome.Should().Be(VerificationOutcome.CouldNotVerify);
            Warnings.Should().ContainSingle();
        }
    }

    [Theory]
    [InlineData(Entry.Chain)]
    [InlineData(Entry.StandaloneProof)]
    [InlineData(Entry.Invocation)]
    public async Task UnparsableEmbeddedParent_StaysBelowWarning(Entry entry)
    {
        // The JsonException for this parent carries an InvalidOperationException, which must not make it a fault.
        var (parent, _, _, _, _, middle) = await CoSignedAsync();
        var holder = _dids.GenerateDidKey();
        var child = await DelegateAsync(parent, holder, middle);
        var wire = JsonNode.Parse(CapabilityJson.Serialize(child))!;
        wire["proof"]!["capabilityChain"]![1]!["expires"] = 5;
        var broken = CapabilityJson.Parse(wire.ToJsonString());

        (await VerifyAsync(entry, broken, holder, signedCopy: child)).IsValid.Should().BeFalse();

        _log.Entries.Should().NotBeEmpty();
        Warnings.Should().BeEmpty("any client can send this");
    }

    [Theory]
    [MemberData(nameof(EveryEntry), "resolver up|resolver down")]
    public async Task UnsupportedDelegationProofType_CostsNoKeyLookup(Entry entry, string state)
    {
        var (grant, alice, _, aliceDid, _, holder) = await CoSignedAsync();
        var broken = With(grant, alice);
        broken.Proof!.Primary.Type = "JsonWebSignature2020";
        if (state == "resolver down")
            InvokerKeyOutcomeTests.Break(_resolver, aliceDid, "network");

        (await VerifyAsync(entry, broken, holder, signedCopy: With(grant, alice)))
            .Outcome.Should().Be(VerificationOutcome.InvalidSignature);

        _resolver.KeyLookups.Should().BeEmpty();
        Warnings.Should().BeEmpty();
    }

    [Theory]
    [InlineData("network")]
    [InlineData("timeout")]
    public async Task LookupThatFailsOnce_DoesNotRefuseASecondChainThroughTheSameLink(string fault)
    {
        // Two controllers of one parent signed the child, so both chains share the parent's link to the root.
        var (alice, first, second, holder) =
            (_dids.GenerateDidKey(), _dids.GenerateDidKey(), _dids.GenerateDidKey(), _dids.GenerateDidKey());
        var root = _roots.Register(await _caps.CreateRootCapabilityAsync(
            alice, $"https://example.com/delegator-keys/{Guid.NewGuid()}"));
        var parent = await _caps.DelegateCapabilityAsync(root, ControllerSet.FromValues(new[] { first, second }),
            new[] { "read" }, DateTime.UtcNow.AddDays(1), signerDid: alice);
        var child = await DelegateAsync(parent, holder, first);
        var coSigned = With(child, child.Proof!.Primary, await _signing.SignCapabilityAsync(
            child, second, Proof.CapabilityDelegationPurpose, child.Proof.Primary.CapabilityChain!));

        foreach (var entry in new[] { Entry.Chain, Entry.Invocation })
        {
            FailLookups(alice, fault, 1);
            (await VerifyAsync(entry, coSigned, holder)).Outcome.Should().Be(VerificationOutcome.Valid);
        }

        FailLookups(alice, fault, 1);
        await RevokeAsync(coSigned, first);
        Warnings.Should().BeEmpty();
    }

    [Theory]
    [InlineData(Entry.Chain)]
    [InlineData(Entry.Invocation)]
    public async Task FaultAfterTheSignatureCheck_IsNotRepeatedForEveryChainThroughTheLink(Entry entry)
    {
        // The repeats of one proof name 16 chains through one link; its signature must be checked once.
        var (parent, alice, _, _, _, middle) = await CoSignedAsync();
        var holder = _dids.GenerateDidKey();
        var repeated = With(parent, Enumerable.Repeat(alice, VerificationService.MaxChainCandidates).ToArray());
        var child = await DelegateAsync(repeated, holder, middle);
        var relationships = new ThrowingRelationshipResolver();
        var verifier = new VerificationService(_resolver, _revocations, _nonces, nonceWindow: null, logger: _log,
            relationshipResolver: relationships, rootResolver: _roots);

        (await VerifyAsync(entry, child, holder, verifier: verifier)).Outcome.Should().Be(VerificationOutcome.CouldNotVerify);

        relationships.Calls.Should().Be(1);
        Warnings.Should().ContainSingle();
    }

    private sealed class ThrowingRelationshipResolver : NetDid.Core.Resolution.IVerificationRelationshipResolver
    {
        public int Calls { get; private set; }

        public Task<NetDid.Core.Resolution.VerificationRelationshipAuthorizationResult> IsAuthorizedForRelationshipAsync(
            string controllerDid, string verificationMethod, NetDid.Core.Model.VerificationRelationship relationship,
            CancellationToken ct = default)
        {
            Calls++;
            throw new HttpRequestException("host unreachable");
        }
    }

    [Fact]
    public async Task StandaloneProof_StopsAfterAsManyTimeoutsAsTheChainSearch()
    {
        const int limit = VerificationService.MaxChainCandidates;
        var (grant, alice, _, _, _, middle) = await CoSignedAsync();
        var junk = JunkSet(grant, alice, limit + 5, "timeout");

        (await VerifyAsync(Entry.StandaloneProof, With(grant, junk), middle))
            .Outcome.Should().Be(VerificationOutcome.CouldNotVerify);
        _resolver.KeyLookups.Should().HaveCount(limit);
        Warnings.Should().ContainSingle();

        (await VerifyAsync(Entry.StandaloneProof, With(grant, [.. junk[..(limit - 1)], alice]), middle))
            .Outcome.Should().Be(VerificationOutcome.Valid, "the valid proof is within the limit");

        // The proofs of an embedded ancestor draw on the same limit as the leaf's own.
        var holder = _dids.GenerateDidKey();
        var child = await DelegateAsync(With(grant, [alice, .. junk]), holder, middle);
        var parentOfJunkOnly = await DelegateAsync(With(grant, junk), holder, middle);
        (await VerifyAsync(Entry.StandaloneProof, child, holder)).Outcome.Should().Be(VerificationOutcome.Valid);

        _resolver.KeyLookups.Clear();
        var signer = parentOfJunkOnly.Proof!.Primary;
        (await VerifyAsync(Entry.StandaloneProof, With(parentOfJunkOnly, signer, signer, signer), holder))
            .Outcome.Should().Be(VerificationOutcome.CouldNotVerify);
        _resolver.KeyLookups.Count(method => method.StartsWith("did:web:")).Should().Be(limit);
    }
}

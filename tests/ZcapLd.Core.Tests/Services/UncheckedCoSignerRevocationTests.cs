using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using NetDid.Core.Model;
using NetDid.Core.Resolution;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// A signed revocation of a capability with several delegation proofs, when one of them cannot be checked, is
/// junk, or is already revoked (#195). <c>true</c> means that no copy the holder can make from the presented
/// proofs verifies any more. A proof that nobody could ever verify does not hold it back.
/// </summary>
public class UncheckedCoSignerRevocationTests
{
    private const int Limit = VerificationService.MaxChainCandidates;

    /// <summary>
    /// Proofs added to one leaf to show that a cost does not grow with their number. A little under the most
    /// that <see cref="CanonicalizationBudget"/> accepts, and <see cref="AssertWithinTheWorkLimit"/> keeps it so.
    /// </summary>
    private const int ManyProofs = 180;

    private readonly InMemoryDidProvider _dids = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;
    private readonly CapturingLogger<VerificationService> _log = new();
    private readonly InvokerKeyOutcomeTests.CountingNonceStore _nonces = new();
    private readonly RevocationService _revocations = new(new InMemoryRevocationStore());
    private readonly FaultingKeyResolver<InMemoryDidProvider> _keys;
    private readonly Controllers _controllers;
    private readonly Roots _roots = new();
    private readonly VerificationService _verifier;
    private int _targets;

    public UncheckedCoSignerRevocationTests()
    {
        _signing = new SigningService(_dids, _dids);
        _caps = new CapabilityService(_signing);
        _keys = new(_dids);
        _controllers = new(_dids);
        _verifier = new VerificationService(
            _keys, _revocations, _nonces, nonceWindow: null, logger: _log, relationshipResolver: _controllers,
            rootResolver: _roots, policy: new VerificationPolicy { AllowTargetAttenuation = true });
    }

    /// <summary>Controller documents, of which some cannot be fetched.</summary>
    private sealed class Controllers(IVerificationRelationshipResolver inner) : IVerificationRelationshipResolver
    {
        public Dictionary<string, Func<VerificationRelationshipAuthorizationResult>> Down { get; } = [];
        public List<string> Asked { get; } = [];
        public List<(string Controller, string Method)> Questions { get; } = [];
        public string? ThrowsForMethod { get; set; }

        public async Task<VerificationRelationshipAuthorizationResult> IsAuthorizedForRelationshipAsync(
            string controllerDid, string verificationMethodDidUrl, VerificationRelationship relationship, CancellationToken ct = default)
        {
            Asked.Add(controllerDid);
            Questions.Add((controllerDid, verificationMethodDidUrl));
            if (verificationMethodDidUrl == ThrowsForMethod)
                throw new FormatException("not a DID URL");
            return Down.TryGetValue(controllerDid, out var answer)
                ? answer()
                : await inner.IsAuthorizedForRelationshipAsync(controllerDid, verificationMethodDidUrl, relationship, ct);
        }
    }

    /// <summary>Root capabilities, of which some cannot be looked up.</summary>
    private sealed class Roots : IRootCapabilityResolver
    {
        private readonly InMemoryRootCapabilityResolver _inner = new();
        public Dictionary<string, Exception> Down { get; } = [];
        public List<string> Asked { get; } = [];
        public Capability Register(Capability root) => _inner.Register(root);

        public Task<Capability?> ResolveRootAsync(string rootCapabilityId)
        {
            Asked.Add(rootCapabilityId);
            return Down.TryGetValue(rootCapabilityId, out var fault) ? throw fault : _inner.ResolveRootAsync(rootCapabilityId);
        }
    }

    private static Capability With(Capability capability, params Proof[] proofs)
    {
        var copy = ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability);
        copy.Proof = ProofSet.FromValues(proofs);
        return CapabilityJson.Parse(CapabilityJson.Serialize(copy)); // the wire shape, sharing no Proof
    }

    private async Task<Capability> RootAsync(params string[] controllers) => _roots.Register(
        await _caps.CreateRootCapabilityAsync(controllers, $"https://unchecked.example/{++_targets}"));

    private sealed record Leaf(Capability Capability, string Alice, string Bob, string Holder, Proof AliceProof, Proof BobProof)
    {
        public Capability Both(bool bobFirst = false)
            => bobFirst ? With(Capability, BobProof, AliceProof) : With(Capability, AliceProof, BobProof);
        public Capability AliceOnly => With(Capability, AliceProof);
        public Capability BobOnly => With(Capability, BobProof);
    }

    /// <summary>A leaf that both controllers of one parent signed: the root, or a delegated capability.</summary>
    private async Task<Leaf> CoSignedAsync(bool deep = false, params string[] moreControllers)
    {
        var (alice, bob, holder) = (_dids.GenerateDidKey(), _dids.GenerateDidKey(), _dids.GenerateDidKey());
        string[] controllers = [alice, bob, .. moreControllers];
        Capability parent;
        object[] chain;
        if (deep)
        {
            var owner = _dids.GenerateDidKey();
            var root = await RootAsync(owner);
            parent = await _caps.DelegateCapabilityAsync(
                root, ControllerSet.FromValues(controllers), new[] { "read" }, DateTime.UtcNow.AddDays(2), owner);
            chain = [root.Id, parent];
        }
        else
        {
            parent = await RootAsync(controllers);
            chain = [parent.Id];
        }

        var leaf = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1), alice);
        return new Leaf(leaf, alice, bob, holder, leaf.Proof!.Primary, await SignAsync(leaf, bob, chain));
    }

    /// <summary>
    /// A leaf with one proof for each of two copies of its parent, which the owners of two roots delegated:
    /// Alice signed under the first and Bob under the second. The owners may revoke either way.
    /// </summary>
    private async Task<(Leaf Leaf, string Owner, Capability FirstRoot, Capability SecondRoot, Capability SecondParent)> TwoParentsAsync(
        string? alice = null, string? bob = null, string? firstOwner = null, string? secondOwner = null)
    {
        alice ??= _dids.GenerateDidKey();
        bob ??= _dids.GenerateDidKey();
        firstOwner ??= _dids.GenerateDidKey();
        var owner = _dids.GenerateDidKey();
        var target = $"https://unchecked.example/{++_targets}";
        var firstRoot = _roots.Register(await _caps.CreateRootCapabilityAsync(new[] { owner, firstOwner }, target));
        var secondRoot = _roots.Register(await _caps.CreateRootCapabilityAsync(new[] { owner, secondOwner ?? firstOwner }, target + "/"));

        var parent = await _caps.DelegateCapabilityAsync(firstRoot, alice, new[] { "read" }, DateTime.UtcNow.AddDays(2), firstOwner);
        parent.InvocationTarget = target + "/";
        parent.Proof = await SignAsync(parent, firstOwner, [firstRoot.Id]);
        var secondParent = CapabilityJson.Parse(CapabilityJson.Serialize(parent));
        secondParent.ParentCapability = secondRoot.Id;
        secondParent.Controller = bob;
        secondParent.Proof = await SignAsync(secondParent, secondOwner ?? firstOwner, [secondRoot.Id]);

        var holder = _dids.GenerateDidKey();
        var leaf = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1), alice);
        return (new Leaf(leaf, alice, bob, holder, leaf.Proof!.Primary, await SignAsync(leaf, bob, [secondRoot.Id, secondParent])),
            owner, firstRoot, secondRoot, secondParent);
    }

    private Task<Proof> SignAsync(Capability capability, string signer, object[] chain)
        => _signing.SignCapabilityAsync(capability, signer, Proof.CapabilityDelegationPurpose, chain);

    private Task<Invocation> RequestAsync(Capability capability, string revoker, string? reason = null)
        => _signing.SignRevocationAsync(capability.Id, revoker, capability.InvocationTarget, reason);

    private async Task<bool> RevokeAsync(Capability capability, string revoker)
        => await _verifier.RevokeCapabilityAsync(capability, await RequestAsync(capability, revoker));

    private async Task<VerificationOutcome> OutcomeAsync(Capability capability)
        => (await _verifier.VerifyCapabilityChainDetailedAsync(capability)).Outcome;

    private Task<RevocationRecord?> RecordAsync(Capability capability, string delegator)
        => _revocations.GetRevocationAsync(capability.Id, RevocationScope.Delegated(delegator));

    private IEnumerable<string> Warnings => _log.Entries.Where(e => e.Level >= LogLevel.Warning).Select(e => e.Message);

    private string[] Omissions => Warnings.Where(message => message.Contains("omits a co-signer")).ToArray();

    private void Break(string did, string fault)
    {
        switch (fault)
        {
            case "controller not resolvable":
                _controllers.Down[did] = () => VerificationRelationshipAuthorizationResult.NotResolvable("internalError", "down");
                break;
            case "controller throws": _controllers.Down[did] = () => throw new HttpRequestException("down"); break;
            case "controller times out": _controllers.Down[did] = () => throw new TaskCanceledException("timeout"); break;
            case "controller parse error": _controllers.Down[did] = () => throw new FormatException("unreadable DID document"); break;
            default: InvokerKeyOutcomeTests.Break(_keys, did, fault); break;
        }
    }

    private void EndOutage()
    {
        _keys.Failures.Clear();
        _controllers.Down.Clear();
        _roots.Down.Clear();
        _log.Entries.Clear();
    }

    public static TheoryData<string, bool, bool> Faults()
    {
        var data = new TheoryData<string, bool, bool>();
        foreach (var fault in new[]
                 {
                     "network", "wrapped network", "timeout", "parse error", "no key", "controller not resolvable",
                     "controller throws", "controller times out", "controller parse error"
                 })
            foreach (var deep in new[] { false, true })
                foreach (var bobFirst in new[] { false, true })
                    data.Add(fault, deep, bobFirst);
        return data;
    }

    [Theory(DisplayName = "A co-signer that cannot be checked is not reported as revoked, and the same request completes later")]
    [MemberData(nameof(Faults))]
    public async Task FaultingCoSigner_IsNotReportedAsRevoked_AndCanBeRetried(string fault, bool deep, bool bobFirst)
    {
        var leaf = await CoSignedAsync(deep);
        var both = leaf.Both(bobFirst);
        var request = await RequestAsync(both, leaf.Alice);
        Break(leaf.Bob, fault);

        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeFalse("a copy with only Bob's proof still verifies");

        (await RecordAsync(both, leaf.Alice)).Should().NotBeNull("what could be checked is recorded");
        (await RecordAsync(both, leaf.Bob)).Should().BeNull();
        _nonces.Writes.Should().Be(0, "the request has to stay usable");
        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(leaf.Bob).And.NotContain(leaf.Alice);
        _log.Entries.Single(e => e.Level >= LogLevel.Warning).Exception.Should().NotBeNull("the operator needs the cause");

        EndOutage();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeTrue();
        foreach (var copy in new[] { both, leaf.AliceOnly, leaf.BobOnly })
            (await OutcomeAsync(copy)).Should().Be(VerificationOutcome.Revoked);
        Warnings.Should().BeEmpty();
    }

    [Theory(DisplayName = "A fault above a co-signer is not reported as revoked either")]
    [InlineData("network", false)]
    [InlineData("network", true)]
    [InlineData("timeout", false)]
    [InlineData("controller throws", true)]
    public async Task FaultInTheParentsOwnDelegation_IsNotReportedAsRevoked(string fault, bool bobFirst)
    {
        var (upper, lower) = (_dids.GenerateDidKey(), _dids.GenerateDidKey());
        var (leaf, owner, _, _, _) = await TwoParentsAsync(firstOwner: upper, secondOwner: lower);
        var both = leaf.Both(bobFirst);
        var request = await RequestAsync(both, owner);
        Break(lower, fault);

        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeFalse();

        (await RecordAsync(both, leaf.Alice)).Should().NotBeNull();
        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(leaf.Bob);

        EndOutage();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeTrue();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    public static TheoryData<string, bool> RootFaults()
    {
        var data = new TheoryData<string, bool>();
        foreach (var fault in new[] { "raw", "wrapped", "timeout", "parse error", "wrapped parse error" })
            foreach (var bobFirst in new[] { false, true })
                data.Add(fault, bobFirst);
        return data;
    }

    [Theory(DisplayName = "A root that cannot be looked up keeps neither the other chain from being recorded nor the answer honest")]
    [MemberData(nameof(RootFaults))]
    public async Task RootResolverFault_RecordsTheOtherChain_AndIsNotReportedAsRevoked(string fault, bool bobFirst)
    {
        var (leaf, owner, _, secondRoot, _) = await TwoParentsAsync();
        var both = leaf.Both(bobFirst);
        var request = await RequestAsync(both, owner);
        _roots.Down[secondRoot.Id] = fault switch
        {
            "raw" => new HttpRequestException("down"),
            "wrapped" => new CapabilityValidationException("lookup failed", new HttpRequestException("down")),
            "timeout" => new TaskCanceledException("timeout"),
            "parse error" => new FormatException("unreadable"),
            _ => new CapabilityValidationException("lookup failed", new FormatException("unreadable")),
        };

        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeFalse();

        (await RecordAsync(both, leaf.Alice)).Should().NotBeNull();
        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(leaf.Bob);

        EndOutage();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
        (await _verifier.RevokeCapabilityAsync(both, request)).Should().BeTrue();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    [Theory(DisplayName = "What cannot be looked up above a forged proof does not withhold success")]
    [InlineData("root", false, true)]
    [InlineData("root", true, false)]
    [InlineData("network", false, false)]
    [InlineData("network", true, true)]
    [InlineData("timeout", true, true)]
    [InlineData("controller throws", false, true)]
    public async Task FaultAboveAForgedProof_DoesNotWithholdSuccess(string fault, bool bobFirst, bool listed)
    {
        var (upper, lower, mallory) = (_dids.GenerateDidKey(), _dids.GenerateDidKey(), _dids.GenerateDidKey());
        var (leaf, owner, _, secondRoot, _) = await TwoParentsAsync(firstOwner: upper, secondOwner: lower);
        var signer = listed ? leaf.Bob : mallory;
        var method = await _dids.GetVerificationMethodAsync(signer);
        var both = CapabilityJson.Edit(leaf.Both(bobFirst), json =>
        {
            var bobs = json["proof"]![bobFirst ? 0 : 1]!;
            bobs["verificationMethod"] = method;
            bobs["created"] = "2020-01-01T00:00:00Z";
        });
        if (fault == "root")
            _roots.Down[secondRoot.Id] = new HttpRequestException("down");
        else
            Break(lower, fault);
        InvokerKeyOutcomeTests.Break(_keys, signer, "network");

        (await RevokeAsync(both, owner)).Should().BeFalse("nobody can tell yet that the proof is forged");
        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(signer);

        _keys.Failures.Remove(signer);
        _log.Entries.Clear();
        (await RevokeAsync(both, owner)).Should().BeTrue();
        Warnings.Should().BeEmpty();
        (await RecordAsync(both, leaf.Alice)).Should().NotBeNull();
        (await RecordAsync(both, signer)).Should().BeNull();
    }

    [Theory(DisplayName = "A forged proof is settled by the first look at its signature")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ForgedProof_IsLookedUpOnce(bool bobFirst)
    {
        var (leaf, owner, _, _, _) = await TwoParentsAsync();
        var both = CapabilityJson.Edit(leaf.Both(bobFirst),
            json => json["proof"]![bobFirst ? 0 : 1]!["created"] = "2020-01-01T00:00:00Z");

        (await RevokeAsync(both, owner)).Should().BeTrue();

        _keys.KeyLookups.Count(method => method.StartsWith(leaf.Bob, StringComparison.Ordinal)).Should().Be(1);
    }

    [Fact(DisplayName = "A co-signer whose key cannot be looked up is asked for once on each chain")]
    public async Task DeadCoSigner_IsLookedUpOnce()
    {
        var (leaf, owner, _, _, _) = await TwoParentsAsync();
        Break(leaf.Bob, "network");

        (await RevokeAsync(leaf.Both(), owner)).Should().BeFalse();

        _keys.KeyLookups.Count(method => method.StartsWith(leaf.Bob, StringComparison.Ordinal)).Should().Be(1);
    }

    [Fact(DisplayName = "The log says why a revocation is not complete, at Debug where any client could cause it")]
    public async Task TheLogSaysWhy()
    {
        string[] Debugged() => _log.Entries.Where(entry => entry.Level == LogLevel.Debug).Select(entry => $"{entry.Message} {entry.Exception?.Message}").ToArray();
        var (leaf, owner, _, _, _) = await TwoParentsAsync();

        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeFalse("Bob's chain is not Alice's to revoke");
        Debugged().Should().Contain(message => message.Contains(leaf.Bob) && message.Contains("the signer may not revoke it"));

        _log.Entries.Clear();
        (await RevokeAsync(CapabilityJson.Edit(leaf.AliceOnly, json => json["proof"]![0]!["domain"] = null), owner)).Should().BeFalse();
        Debugged().Should().Contain(message => message.Contains("denied") && message.Contains("null"));

        _log.Entries.Clear();
        var unreadable = CapabilityJson.Edit(leaf.AliceOnly, json => json["proof"]![0]!["capabilityChain"]![1]!.AsObject().Remove("@context"));
        (await RevokeAsync(unreadable, owner)).Should().BeFalse();
        Debugged().Should().NotBeEmpty();
        Warnings.Should().BeEmpty();
    }

    [Theory(DisplayName = "A root that the resolver does not know is an answer, not a fault")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnknownRoot_DoesNotWithholdSuccess(bool resolverThrows)
    {
        var (leaf, owner, _, secondRoot, _) = await TwoParentsAsync();
        _roots.Down[secondRoot.Id] = new CapabilityValidationException("no such root");
        if (!resolverThrows)
        {
            _roots.Down.Clear();
            var unknown = CapabilityJson.Parse(CapabilityJson.Serialize(leaf.BobOnly));
            unknown.Proof!.Primary.CapabilityChain![0] = "https://unchecked.example/unknown-root";
            leaf = leaf with { BobProof = unknown.Proof.Primary };
        }

        (await RevokeAsync(leaf.Both(), owner)).Should().BeTrue();
        Warnings.Should().BeEmpty();
    }

    [Theory(DisplayName = "A resolver that says a co-signer cannot exist is believed")]
    [InlineData("notFound")]
    [InlineData("invalidDid")]
    [InlineData("invalidDidUrl")]
    [InlineData("methodNotSupported")]
    [InlineData("representationNotSupported")]
    [InlineData("no such key")]
    public async Task CoSignerThatNeverResolves_DoesNotWithholdSuccess(string answer)
    {
        var leaf = await CoSignedAsync();
        if (answer == "no such key")
            _keys.Fail(leaf.Bob, new CapabilityValidationException(answer));
        else
            _controllers.Down[leaf.Bob] = () => VerificationRelationshipAuthorizationResult.NotResolvable(answer, "never");

        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeTrue();

        (await RecordAsync(leaf.Capability, leaf.Bob)).Should().BeNull();
        Warnings.Should().BeEmpty();
    }

    [Theory(DisplayName = "A lookup that fails once is settled by another proof of the same signer")]
    [InlineData("ABB", 1, "network")]
    [InlineData("BBA", 1, "network")]
    [InlineData("BAB", 1, "network")]
    [InlineData("ABB", 2, "network")]
    [InlineData("BBA", 2, "network")]
    [InlineData("ABB", 1, "timeout")]
    [InlineData("BBA", 1, "timeout")]
    [InlineData("BAB", 1, "timeout")]
    public async Task LookupThatFailsOnce_IsSettledByAnotherProofOfTheSigner(string order, int failingLookup, string fault)
    {
        var leaf = await CoSignedAsync();
        var second = await SignAsync(leaf.Capability, leaf.Bob, [leaf.Capability.ParentCapability!]);
        var bobs = new Queue<Proof>([leaf.BobProof, second]);
        var copy = With(leaf.Capability, order.Select(signer => signer == 'A' ? leaf.AliceProof : bobs.Dequeue()).ToArray());
        var lookups = 0;
        Break(leaf.Bob, fault);
        var fail = _keys.Failures[leaf.Bob];
        _keys.Failures[leaf.Bob] = () => ++lookups == failingLookup
            ? fail()
            : _dids.ResolvePublicKeyAsync(leaf.BobProof.VerificationMethod);

        (await RevokeAsync(copy, leaf.Alice)).Should().BeTrue();

        lookups.Should().BeGreaterThan(0);
        (await RecordAsync(copy, leaf.Alice)).Should().NotBeNull();
        (await RecordAsync(copy, leaf.Bob)).Should().NotBeNull();
        Warnings.Should().BeEmpty();
        foreach (var proof in copy.Proof!.Values)
            (await OutcomeAsync(With(copy, proof))).Should().Be(VerificationOutcome.Revoked);
    }

    [Theory(DisplayName = "One signer on two chains: the record of either covers both")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FaultOnOneChain_IsSettledByTheSignersOtherChain(bool faultFirst)
    {
        var (bob, lower) = (_dids.GenerateDidKey(), _dids.GenerateDidKey());
        var (leaf, owner, _, _, _) = await TwoParentsAsync(alice: bob, bob: bob, secondOwner: lower);
        Break(lower, "network");

        // Both proofs are Bob's. The second chain cannot be checked, but its record would have the same key.
        (await RevokeAsync(leaf.Both(faultFirst), owner)).Should().BeTrue();

        Warnings.Should().BeEmpty();
        EndOutage();
        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked);
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    [Theory(DisplayName = "A refusal on one chain does not settle a fault on another chain of the same signer")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusalOnOneChain_DoesNotSettleAFaultOnAnother(bool faultFirst)
    {
        var lower = _dids.GenerateDidKey();
        var (leaf, owner, firstRoot, _, _) = await TwoParentsAsync(secondOwner: lower);
        // Bob also signed under the first parent, which does not list him.
        var refused = await SignAsync(leaf.Capability, leaf.Bob, leaf.AliceProof.CapabilityChain!);
        var copy = With(leaf.Capability, faultFirst
            ? [leaf.BobProof, leaf.AliceProof, refused]
            : [refused, leaf.AliceProof, leaf.BobProof]);
        (await OutcomeAsync(With(copy, refused))).Should().Be(VerificationOutcome.UnauthorizedController);
        Break(lower, "network");

        (await RevokeAsync(copy, owner)).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(leaf.Bob);
        EndOutage();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Valid);
    }

    [Fact(DisplayName = "A proof is not judged against a parent that it does not name")]
    public async Task CoSigner_IsOnlyCheckedAgainstTheParentItsProofNames()
    {
        // The first parent copy lists Alice and Bob, the second only Bob. Bob's proof names the second, whose
        // own delegation cannot be checked. Against the first copy it would verify, which proves nothing.
        var (upper, lower) = (_dids.GenerateDidKey(), _dids.GenerateDidKey());
        var root = await RootAsync(upper, lower);
        var (alice, bob) = (_dids.GenerateDidKey(), _dids.GenerateDidKey());
        var first = await _caps.DelegateCapabilityAsync(
            root, ControllerSet.FromValues([alice, bob]), new[] { "read" }, DateTime.UtcNow.AddDays(2), upper);
        var second = CapabilityJson.Parse(CapabilityJson.Serialize(first));
        second.Controller = bob;
        second.Proof = await SignAsync(second, lower, [root.Id]);
        var leaf = await _caps.DelegateCapabilityAsync(
            first, _dids.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1), alice);
        var bobProof = await SignAsync(leaf, bob, [root.Id, second]);
        Break(lower, "network");

        // Alice controls the first copy only, so nothing here may give her Bob's scope.
        (await RevokeAsync(With(leaf, leaf.Proof!.Primary, bobProof), alice)).Should().BeFalse();

        (await RecordAsync(leaf, bob)).Should().BeNull();
        EndOutage();
        (await OutcomeAsync(With(leaf, bobProof))).Should().Be(VerificationOutcome.Valid);
        (await RevokeAsync(With(leaf, bobProof), alice)).Should().BeFalse("she has no authority over that chain");
        (await RevokeAsync(With(leaf, bobProof), bob)).Should().BeTrue();
    }

    /// <summary>Alice's proof under the name of a signer that the parent does not list.</summary>
    private static Proof Junk(Leaf leaf, string did)
    {
        var junk = leaf.AliceOnly.Proof!.Primary;
        junk.VerificationMethod = $"{did}#key-1";
        return junk;
    }

    [Theory(DisplayName = "A junk co-signer with a dead host does not withhold success, and its host is never asked")]
    [InlineData(1, false, false)]
    [InlineData(1, true, false)]
    [InlineData(1, false, true)]
    [InlineData(Limit - 1, true, false)]
    [InlineData(Limit - 1, false, true)]
    public async Task JunkCoSignerWithADeadHost_DoesNotWithholdSuccess(int count, bool junkFirst, bool deep)
    {
        var leaf = await CoSignedAsync(deep);
        var junk = Enumerable.Range(0, count).Select(i => Junk(leaf, $"did:web:junk-{i}.example")).ToArray();
        foreach (var i in Enumerable.Range(0, count))
            Break($"did:web:junk-{i}.example", "network");
        var copy = With(leaf.Capability, junkFirst ? [.. junk, leaf.AliceProof] : [leaf.AliceProof, .. junk]);

        (await RevokeAsync(copy, leaf.Alice)).Should().BeTrue("the parent does not list these signers, so their proofs can never verify");

        _keys.KeyLookups.Should().NotContain(lookup => lookup.StartsWith("did:web:"));
        Warnings.Should().BeEmpty();
        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    [Fact(DisplayName = "A forged proof of a real controller withholds success only while that controller cannot be asked")]
    public async Task ForgedProofOfARealController_WithholdsSuccessOnlyWhileItsHostIsDown()
    {
        var leaf = await CoSignedAsync();
        var forged = With(leaf.Capability, leaf.BobProof).Proof!.Primary;
        forged.ProofValue = leaf.AliceProof.ProofValue;
        var copy = With(leaf.Capability, leaf.AliceProof, forged);
        var request = await RequestAsync(copy, leaf.Alice);
        Break(leaf.Bob, "network");

        (await _verifier.RevokeCapabilityAsync(copy, request)).Should().BeFalse();
        EndOutage();

        (await _verifier.RevokeCapabilityAsync(copy, request)).Should().BeTrue();
        (await RecordAsync(copy, leaf.Bob)).Should().BeNull("Bob never signed, so nothing is recorded for him");
        Warnings.Should().BeEmpty();
    }

    [Theory(DisplayName = "Without the co-signer the revocation completes by dropping its proof or with an operator's record")]
    [InlineData("proof dropped", true)]
    [InlineData("scoped record", true)]
    [InlineData("scoped record until the capability expires", true)]
    [InlineData("unscoped record", true)]
    [InlineData("lapsing scoped record beside an unscoped one", true)]
    [InlineData("lapsing scoped record", false)]
    [InlineData("lapsing unscoped record", false)]
    [InlineData("record for another id", false)]
    public async Task ProofDropped_OrOperatorRecord_CompletesTheRevocation(string exit, bool completes)
    {
        var leaf = await CoSignedAsync();
        var copy = leaf.Both();
        Break(leaf.Bob, "network");
        (await RevokeAsync(copy, leaf.Alice)).Should().BeFalse();
        _log.Entries.Clear();

        var (bob, lapse) = (RevocationScope.Delegated(leaf.Bob), copy.ExpiresAt!.Value.AddSeconds(-1));
        switch (exit)
        {
            case "proof dropped": copy = leaf.AliceOnly; break;
            case "scoped record": await OperatorAsync(bob); break;
            case "scoped record until the capability expires": await OperatorAsync(bob, copy.ExpiresAt); break;
            case "unscoped record": await OperatorAsync(RevocationScope.Unscoped); break;
            case "lapsing scoped record beside an unscoped one":
                await OperatorAsync(bob, lapse);
                await OperatorAsync(RevocationScope.Unscoped);
                break;
            case "lapsing scoped record": await OperatorAsync(bob, lapse); break;
            case "lapsing unscoped record": await OperatorAsync(RevocationScope.Unscoped, lapse); break;
            case "record for another id": await OperatorAsync(bob, id: "urn:uuid:another"); break;
        }

        (await RevokeAsync(copy, leaf.Alice)).Should().Be(completes);

        Warnings.Should().HaveCount(completes ? 0 : 1);

        Task OperatorAsync(RevocationScope scope, DateTime? expiresAt = null, string? id = null) => _revocations.RevokeAsync(new()
        {
            CapabilityId = id ?? copy.Id, Scope = scope, RevokedBy = "did:example:operator", ExpiresAt = expiresAt
        });
    }

    [Fact(DisplayName = "Revoking again succeeds for anyone with authority and leaves the first record as it is")]
    public async Task RepeatedRevocation_Succeeds_WithoutChangingTheRecord()
    {
        var leaf = await CoSignedAsync();
        var first = await RequestAsync(leaf.Capability, leaf.Alice, "first");
        (await _verifier.RevokeCapabilityAsync(leaf.Both(), first)).Should().BeTrue();
        var records = await RecordsAsync();
        records.Should().OnlyContain(record => record!.RevokedBy == leaf.Alice && record.Reason == "first");

        foreach (var revoker in new[] { leaf.Alice, leaf.Bob, leaf.Holder })
            (await _verifier.RevokeCapabilityAsync(leaf.Both(), await RequestAsync(leaf.Capability, revoker, "again"))).Should().BeTrue();
        (await RecordsAsync()).Should().Equal(records);

        (await RevokeAsync(leaf.Both(), _dids.GenerateDidKey())).Should().BeFalse("an outsider learns nothing and records nothing");
        (await _verifier.RevokeCapabilityAsync(leaf.Both(), first)).Should().BeFalse("a completed request is a replay");
        (await RecordsAsync()).Should().Equal(records);

        async Task<RevocationRecord?[]> RecordsAsync()
            => [await RecordAsync(leaf.Capability, leaf.Alice), await RecordAsync(leaf.Capability, leaf.Bob)];
    }

    [Fact(DisplayName = "A signed revocation adds its own record to an operator's, and outlives one that lapses")]
    public async Task OperatorRecords_AreKept_UnlessTheyLapseTooEarly()
    {
        var leaf = await CoSignedAsync();
        var id = leaf.Capability.Id;
        var unscoped = await _revocations.RevokeAsync(new()
            { CapabilityId = id, Scope = RevocationScope.Unscoped, RevokedBy = "did:example:operator" });
        await _revocations.RevokeAsync(new()
        {
            CapabilityId = id, Scope = RevocationScope.Delegated(leaf.Alice), RevokedBy = "did:example:operator",
            ExpiresAt = leaf.Capability.ExpiresAt!.Value.AddSeconds(-1)
        });

        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeTrue();

        (await _revocations.GetRevocationAsync(id, RevocationScope.Unscoped)).Should().BeEquivalentTo(unscoped);
        foreach (var delegator in new[] { leaf.Alice, leaf.Bob })
        {
            var record = await RecordAsync(leaf.Capability, delegator);
            record!.Scope.Should().Be(RevocationScope.Delegated(delegator), "the operator may withdraw the unscoped record");
            (record.RevokedBy, record.ExpiresAt).Should().Be((leaf.Alice, null));
        }
    }

    [Fact(DisplayName = "How long a root's record has to last is not the request's to say")]
    public async Task RootWithALapsingRecord_IsRevokedForGood_WhateverTheRequestSays()
    {
        var owner = _dids.GenerateDidKey();
        var root = await RootAsync(owner);
        var lapse = DateTime.UtcNow.AddDays(2);
        await _revocations.RevokeAsync(new()
            { CapabilityId = root.Id, Scope = RevocationScope.Root, RevokedBy = "did:example:operator", ExpiresAt = lapse });
        var presented = CapabilityJson.Parse(CapabilityJson.Serialize(root));
        presented.Expires = ZcapTimestamps.Format(lapse.AddDays(-1));

        (await RevokeAsync(presented, owner)).Should().BeTrue();

        (await _revocations.GetRevocationAsync(root.Id, RevocationScope.Root))!.ExpiresAt.Should().BeNull();
    }

    [Fact(DisplayName = "Chains that a passing record suspends are neither recorded nor reported as revoked")]
    public async Task ChainsBelowASuspendedAncestor_RecordNothing()
    {
        var (leaf, owner, _, _, secondParent) = await TwoParentsAsync();
        await _revocations.RevokeAsync(new()
        {
            CapabilityId = secondParent.Id, Scope = RevocationScope.Unscoped, RevokedBy = "did:example:operator",
            ExpiresAt = leaf.Capability.ExpiresAt!.Value.AddMinutes(-5)
        });
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked, "both copies of the parent have one id");

        (await RevokeAsync(leaf.Both(), owner)).Should().BeFalse("both chains verify again once the record lapses");

        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().BeNull();
        (await RecordAsync(leaf.Capability, leaf.Bob)).Should().BeNull();
        _log.Entries.Should().Contain(entry => entry.Level == LogLevel.Debug && entry.Message.Contains("only suspends it"));
    }

    [Theory(DisplayName = "A chain below a revoked ancestor counts as revoked only if that record lasts")]
    [InlineData(null, null, true)]
    [InlineData(0, null, true)]
    [InlineData(-1, null, false)]
    [InlineData(null, "root suspended", true)]
    [InlineData(-1, "root suspended", false)]
    [InlineData(-1, "root suspended, and revoked in every scope", true)]
    public async Task ChainBelowARevokedAncestor(int? secondsAfterTheLeaf, string? also, bool dead)
    {
        var lower = _dids.GenerateDidKey();
        var (leaf, owner, _, secondRoot, secondParent) = await TwoParentsAsync(secondOwner: lower);
        if (also == "root suspended, and revoked in every scope")
            await _revocations.RevokeAsync(new()
            {
                CapabilityId = secondRoot.Id, Scope = RevocationScope.Unscoped, RevokedBy = "did:example:operator"
            });
        if (also is not null)
            await _revocations.RevokeAsync(new()
            {
                CapabilityId = secondRoot.Id, Scope = RevocationScope.Root, RevokedBy = "did:example:operator",
                ExpiresAt = leaf.Capability.ExpiresAt!.Value.AddMinutes(-5)
            });
        await _revocations.RevokeAsync(new()
        {
            CapabilityId = secondParent.Id, Scope = RevocationScope.Delegated(lower), RevokedBy = "did:example:operator",
            ExpiresAt = secondsAfterTheLeaf is { } seconds ? leaf.Capability.ExpiresAt!.Value.AddSeconds(seconds) : null
        });
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(leaf.Both(), owner)).Should().Be(dead, "Bob's chain verifies again once the record lapses");

        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().NotBeNull();
        (await OutcomeAsync(leaf.Both())).Should().Be(VerificationOutcome.Revoked);
    }

    [Fact(DisplayName = "Many co-signers that cannot be checked cost a bounded number of lookups and one Warning")]
    public async Task FaultingCoSigners_StopAtTheLimit_AndWarnOnce()
    {
        var others = Enumerable.Range(0, 3 * Limit).Select(_ => _dids.GenerateDidKey()).ToArray();
        var leaf = await CoSignedAsync(false, others);
        var proofs = new List<Proof> { leaf.AliceProof };
        foreach (var signer in others)
        {
            proofs.Add(await SignAsync(leaf.Capability, signer, [leaf.Capability.ParentCapability!]));
            Break(signer, "network");
        }

        var request = await RequestAsync(leaf.Capability, leaf.Alice);
        _keys.KeyLookups.Clear();
        (await _verifier.RevokeCapabilityAsync(With(leaf.Capability, proofs.ToArray()), request)).Should().BeFalse();

        _keys.KeyLookups.Count(lookup => others.Contains(lookup.Split('#')[0])).Should().Be(2 * Limit - 1,
            "the search tries 16 chains, Alice's among them, and the pass over the co-signers stops after 16 failures");
        Warnings.Should().ContainSingle().Which.Should().Contain(others[0]);
        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().NotBeNull();
    }

    [Fact(DisplayName = "A co-signer past the search limit that cannot be checked is named too")]
    public async Task FaultingCoSigner_PastTheLimit_IsNamed()
    {
        var leaf = await CoSignedAsync();
        var junk = Enumerable.Range(0, Limit).Select(i => Junk(leaf, $"did:web:junk-{i}.example"));
        var copy = With(leaf.Capability, [leaf.AliceProof, .. junk, leaf.BobProof]);
        Break(leaf.Bob, "network");

        (await RevokeAsync(copy, leaf.Alice)).Should().BeFalse();
        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(leaf.Bob);

        EndOutage();
        (await RevokeAsync(copy, leaf.Alice)).Should().BeFalse("junk past the limit cannot be told from a chain nobody looked at");
        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeTrue();
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    [Theory(DisplayName = "A controller that cannot be asked about a signer is asked once by the searches and once more afterwards")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnreachableController_IsAskedTwiceAtMost(bool searchTwice)
    {
        var leaf = await CoSignedAsync();
        var junk = Enumerable.Range(0, Limit - 2).Select(i => Junk(leaf, $"did:web:junk-{i}.example")).ToArray();
        if (searchTwice) // a proof past its own `expires` makes the revocation search again
            junk[0].AdditionalProperties = new() { ["expires"] = JsonSerializer.SerializeToElement("2020-01-01T00:00:00Z") };
        var copy = With(leaf.Capability, [.. junk, leaf.AliceProof, leaf.BobProof]);
        var request = await RequestAsync(copy, leaf.Alice);
        Break(leaf.Bob, "controller throws");
        _controllers.Asked.Clear();

        (await _verifier.RevokeCapabilityAsync(copy, request)).Should().BeFalse("Bob's document might list any of these signers");

        var asked = _controllers.Questions.Where(question => question.Controller == leaf.Bob).GroupBy(question => question.Method)
            .ToDictionary(group => group.Key, group => group.Count());
        asked.Should().HaveCount(Limit - 1, "all but Alice, whose own document answers");
        asked.Remove(leaf.BobProof.VerificationMethod, out var aboutBob).Should().BeTrue();
        aboutBob.Should().Be(2);
        asked.Values.Should().OnlyContain(count => count == 1, "a junk proof is settled by its signature");
    }

    // A holder can delegate a parent of their own to any number of made-up controllers.
    [Theory(DisplayName = "Controllers that cannot be asked are not all asked about a junk proof")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ManyUnreachableControllers_AreNotAllAskedAboutJunk(bool junkFirst)
    {
        const int Down = 200;
        var alice = _dids.GenerateDidKey();
        var down = Enumerable.Range(0, Down).Select(i => $"did:web:down-{i}.example").ToArray();
        foreach (var did in down) Break(did, "controller not resolvable");
        var root = await RootAsync([.. down, alice]);
        var capability = await _caps.DelegateCapabilityAsync(root, _dids.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1), alice);
        var genuine = capability.Proof!.Primary;
        var junk = Enumerable.Range(0, Limit - 1).Select(i =>
        {
            var proof = With(capability, genuine).Proof!.Primary;
            proof.VerificationMethod = $"did:web:junk-{i}.example#key-1";
            _keys.Fail($"did:web:junk-{i}.example", new CapabilityValidationException("no such key"));
            return proof;
        }).ToArray();
        var copy = With(capability, junkFirst ? [.. junk, genuine] : [genuine, .. junk]);
        var request = await RequestAsync(copy, alice);
        (await OutcomeAsync(copy)).Should().Be(VerificationOutcome.Valid);
        _controllers.Questions.Clear();
        _log.Entries.Clear();

        (await _verifier.RevokeCapabilityAsync(copy, request)).Should().BeTrue("Alice's own document lists her, and nobody signed the junk");

        _controllers.Questions.Count(question => question.Controller.StartsWith("did:web:down")).Should().Be(Down + (Limit - 1) * Limit,
            "all are asked about Alice, who signed the capability and the request, and a few about each junk proof");
        Warnings.Should().BeEmpty();
    }

    [Fact(DisplayName = "Repeating a junk proof asks no further controllers")]
    public async Task RepeatedJunk_AsksNoFurtherControllers()
    {
        var alice = _dids.GenerateDidKey();
        var down = Enumerable.Range(0, 10 * Limit).Select(i => $"did:web:down-{i}.example").ToArray();
        foreach (var did in down) Break(did, "controller not resolvable");
        var root = await RootAsync([.. down, alice]);
        var capability = await _caps.DelegateCapabilityAsync(root, _dids.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1), alice);
        var genuine = capability.Proof!.Primary;
        var junk = Enumerable.Range(0, 5).Select(i =>
        {
            var proof = With(capability, genuine).Proof!.Primary;
            (proof.VerificationMethod, proof.Created) = ("did:web:junk.example#key-1", $"2020-01-01T00:00:0{i}Z");
            return proof;
        }).ToArray();
        _keys.Fail("did:web:junk.example", new CapabilityValidationException("no such key"));

        (await RevokeAsync(With(capability, [genuine, .. junk]), alice)).Should().BeTrue();

        _controllers.Questions.Count(question => question.Method == "did:web:junk.example#key-1").Should().Be(Limit);
    }

    // A holder can write anything as a proof's verificationMethod, and a resolver may throw on it.
    [Theory(DisplayName = "A resolver that throws on a junk proof's method does not keep the live chain from being recorded")]
    [InlineData(true, true, false, false)]
    [InlineData(true, true, true, false)]
    [InlineData(true, false, false, false)]
    [InlineData(false, true, false, false)]
    [InlineData(false, true, true, false)]
    [InlineData(true, true, false, true)]
    [InlineData(true, false, false, true)]
    [InlineData(false, true, true, true)]
    public async Task ResolverThatThrowsOnOneMethod_DoesNotHideTheLiveChain(bool junkFirst, bool deep, bool ownerRevokes, bool keyFaults)
    {
        if (keyFaults) Break("https://junk.example/key", "network");
        else _keys.Fail("https://junk.example/key", new CapabilityValidationException("not a DID"));
        var leaf = await CoSignedAsync(deep);
        var revoker = ownerRevokes ? (await _roots.ResolveRootAsync((string)leaf.AliceProof.CapabilityChain![0]))!.Controller!.Values[0] : leaf.Alice;
        _controllers.ThrowsForMethod = "https://junk.example/key";
        var junk = Junk(leaf, "did:web:junk.example");
        junk.VerificationMethod = _controllers.ThrowsForMethod;
        var copy = With(leaf.Capability, junkFirst ? [junk, leaf.AliceProof, leaf.BobProof] : [leaf.AliceProof, junk, leaf.BobProof]);
        (await OutcomeAsync(copy)).Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(copy, revoker)).Should().Be(!keyFaults, "only a key that nobody can look up leaves the question open");

        foreach (var each in new[] { copy, leaf.AliceOnly, leaf.BobOnly })
            (await OutcomeAsync(each)).Should().Be(VerificationOutcome.Revoked);
        if (keyFaults)
            Warnings.Should().ContainSingle().Which.Should().Contain("https://junk.example/key").And.NotContain(leaf.Alice).And.NotContain(leaf.Bob);
        else
            Warnings.Should().BeEmpty();
        (await RevokeAsync(leaf.Both(), revoker)).Should().BeTrue();
    }

    [Theory(DisplayName = "The Warning names a co-signer that the parent lists before any junk")]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task ListedCoSigner_IsNamedBeforeJunk(bool deep, bool junkFaults)
    {
        var leaf = await CoSignedAsync(deep);
        var junk = Enumerable.Range(0, 3 * Limit).Select(i => Junk(leaf, $"did:web:junk-{i}.example"));
        Break(leaf.Bob, junkFaults ? "controller throws" : "network"); // Bob's document might list the junk
        var copy = With(leaf.Capability, [leaf.AliceProof, .. junk, leaf.BobProof]);

        (await RevokeAsync(copy, leaf.Alice)).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain(leaf.Bob).And.Contain("did:web:junk-0.example").And.Contain(" and more.");
    }

    // The two walks meet 31 signers that cannot be checked before anyone asks about Bob.
    [Fact(DisplayName = "The same when both walks are full of junk that cannot be checked")]
    public async Task ListedCoSigner_IsNamedBeforeJunkOfBothWalks()
    {
        var leaf = await CoSignedAsync();
        Break(leaf.Bob, "controller throws");
        var junk = Enumerable.Range(0, 2 * Limit - 1).Select(i =>
        {
            Break($"did:web:junk-{i}.example", "network");
            return Junk(leaf, $"did:web:junk-{i}.example");
        }).ToArray();
        foreach (var expired in junk[..Limit])
            expired.AdditionalProperties = new() { ["expires"] = JsonSerializer.SerializeToElement("2020-01-01T00:00:00Z") };

        (await RevokeAsync(With(leaf.Capability, [.. junk, leaf.AliceProof, leaf.BobProof]), leaf.Alice)).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain(leaf.Bob).And.Contain(" and more.");
    }

    /// <summary>The same leaf, signed over an <c>expires</c> that this library refuses to issue (#185).</summary>
    private async Task<Leaf> WithExpiresAsync(Leaf leaf, string? expires)
    {
        var both = leaf.Both();
        both.Expires = expires;
        var (alice, bob) = (both.Proof!.DelegationProofs().First(), both.Proof.DelegationProofs().Last());
        both.Proof = null;
        await ProofMemberSigner.SignAsync(_dids, both, alice, leaf.Alice);
        await ProofMemberSigner.SignAsync(_dids, both, bob, leaf.Bob);
        return leaf with { Capability = With(both, alice), AliceProof = alice, BobProof = bob };
    }

    // Such a capability is refused everywhere, but a 6.x verifier that shares the store may read the date and accept it.
    [Theory(DisplayName = "A co-signer past the search limit is recorded, also if the capability has no expires that can be read")]
    [InlineData(null)]
    [InlineData("23:59:59")]
    public async Task ListedCoSignerPastTheLimit_IsRecordedWithoutAReadableExpires(string? expires)
    {
        var leaf = await WithExpiresAsync(await CoSignedAsync(), expires);
        await _revocations.RevokeAsync(new RevocationRequest
        {
            CapabilityId = leaf.Capability.Id, Scope = RevocationScope.Delegated(leaf.Bob), RevokedBy = "did:example:operator",
            ExpiresAt = DateTime.UtcNow.AddYears(1)
        });
        var junk = Enumerable.Range(0, 3 * Limit).Select(i => Junk(leaf, $"did:web:junk-{i}.example"));
        var full = With(leaf.Capability, [leaf.AliceProof, .. junk, leaf.BobProof]);

        (await RevokeAsync(full, leaf.Alice)).Should().BeFalse("nobody looked at all of the junk");

        (await RecordAsync(full, leaf.Bob))!.ExpiresAt.Should().BeNull("a dated record does not last as long as this capability");
        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeTrue();
    }

    [Theory(DisplayName = "A co-signer below a root that cannot be looked up withholds success, also without an expires that can be read")]
    [InlineData(null)]
    [InlineData("23:59:59")]
    public async Task UndecidedCoSigner_WithholdsSuccessWithoutAReadableExpires(string? expires)
    {
        var (dated, owner, _, secondRoot, _) = await TwoParentsAsync();
        var leaf = await WithExpiresAsync(dated, expires);
        var request = await RequestAsync(leaf.Capability, owner);
        _roots.Down[secondRoot.Id] = new HttpRequestException("down");

        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeFalse();

        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().NotBeNull();
        Warnings.Should().ContainSingle().Which.Should().Contain("omits a co-signer").And.Contain(leaf.Bob);

        EndOutage();
        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeTrue();
        (await RecordAsync(leaf.Capability, leaf.Bob)).Should().NotBeNull();
    }

    [Theory(DisplayName = "Only a record without a date lasts as long as a capability without an expires that can be read")]
    [InlineData(null)]
    [InlineData("23:59:59")]
    public async Task DatedRecord_DoesNotSettleACapabilityWithoutAReadableExpires(string? expires)
    {
        var leaf = await WithExpiresAsync(await CoSignedAsync(), expires);
        Break(leaf.Bob, "network");
        Task OperatorAsync(string delegator, DateTime? until) => _revocations.RevokeAsync(new RevocationRequest
        {
            CapabilityId = leaf.Capability.Id, Scope = RevocationScope.Delegated(delegator), RevokedBy = "did:example:operator", ExpiresAt = until
        });
        await OperatorAsync(leaf.Alice, DateTime.MaxValue);
        await OperatorAsync(leaf.Bob, DateTime.MaxValue);

        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeFalse();

        (await RecordAsync(leaf.Capability, leaf.Alice))!.ExpiresAt.Should().BeNull("the signed revocation replaced the dated record");
        await OperatorAsync(leaf.Bob, null);
        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeTrue();
    }

    [Theory(DisplayName = "An operator's record covers a co-signer only if it lasts as long as the capability")]
    [InlineData(0, true)]
    [InlineData(-1, false)]
    public async Task OperatorsRecord_HasToLast(int secondsAfterTheCapability, bool covered)
    {
        var leaf = await CoSignedAsync();
        Break(leaf.Bob, "network");
        await _revocations.RevokeAsync(new RevocationRequest
        {
            CapabilityId = leaf.Capability.Id, Scope = RevocationScope.Delegated(leaf.Bob), RevokedBy = "did:example:operator",
            ExpiresAt = leaf.Capability.ExpiresAt!.Value.AddSeconds(secondsAfterTheCapability)
        });

        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().Be(covered);
    }

    // The service answers for one delegator at a time. An unscoped record would settle them all with one read.
    [Theory(DisplayName = "Past the limit every delegator with a record of its own costs one read, and a missing one is named")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ManyRecordedDelegators_CostOneReadEach(bool oneIsMissing)
    {
        var leaf = await CoSignedAsync();
        var store = new CountingStore();
        var service = new RevocationService(store);
        var verifier = new VerificationService(_keys, service, _nonces, nonceWindow: null, logger: _log,
            relationshipResolver: _controllers, rootResolver: _roots);
        var others = Enumerable.Range(0, ManyProofs).Select(i => $"did:web:recorded-{i}.example").ToList();
        foreach (var did in others)
            await service.RevokeAsync(new RevocationRequest
            {
                CapabilityId = leaf.Capability.Id, Scope = RevocationScope.Delegated(did), RevokedBy = "did:example:operator"
            });
        if (oneIsMissing) others.Insert(ManyProofs / 2, "did:web:missing.example");
        var copy = With(leaf.Capability, [leaf.AliceProof, .. others.Select(did => Junk(leaf, did))]);
        AssertWithinTheWorkLimit(copy);
        var request = await RequestAsync(copy, leaf.Alice);
        store.Reads = 0;

        (await verifier.RevokeCapabilityAsync(copy, request)).Should().Be(!oneIsMissing);

        store.Reads.Should().BeInRange(ManyProofs, ManyProofs + 3 * Limit);
        if (oneIsMissing)
            Warnings.Should().ContainSingle().Which.Should().Contain("did:web:missing.example").And.NotContain("did:web:recorded");
        else
            Warnings.Should().BeEmpty();
    }

    // A record for the shortened name would have another key, so nobody should take it for the whole one.
    [Fact(DisplayName = "A Warning says that it shortened a name, and the record that the proof names completes the revocation")]
    public async Task ShortenedName_IsMarked()
    {
        var bob = $"did:web:{new string('b', 5000)}.example";
        var leaf = await CoSignedAsync(false, bob);
        Break(bob, "network");
        var proof = Junk(leaf, bob);
        var copy = With(leaf.Capability, leaf.AliceProof, leaf.BobProof, proof);

        (await RevokeAsync(copy, leaf.Alice)).Should().BeFalse();

        Warnings.Should().ContainSingle().Which.Should().Contain(bob[..4096] + "… (shortened)");
        var warned = RevocationScope.Delegated(bob[..4096]);
        warned.KeyFor(copy.Id).Should().NotBe(RevocationScope.ForDelegationProof(proof).KeyFor(copy.Id));
        await _revocations.RevokeAsync(new RevocationRequest
        {
            CapabilityId = copy.Id, Scope = RevocationScope.ForDelegationProof(proof), RevokedBy = "did:example:operator"
        });
        (await RevokeAsync(copy, leaf.Alice)).Should().BeTrue();
    }

    [Theory(DisplayName = "Past the limit the reads stop once more delegators are missing than the Warning names")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RecordReads_StopAtTheMissingOnes(bool manyNames)
    {
        var leaf = await CoSignedAsync();
        var store = new CountingStore();
        var verifier = new VerificationService(_keys, new RevocationService(store), _nonces, nonceWindow: null, logger: _log,
            relationshipResolver: _controllers, rootResolver: _roots);
        // Either every proof has another name, or all of them name one signer who is recorded already.
        Break(leaf.Bob, "network");
        await new RevocationService(store).RevokeAsync(new RevocationRequest
        {
            CapabilityId = leaf.Capability.Id, Scope = RevocationScope.Delegated(leaf.Bob), RevokedBy = "did:example:operator",
        });
        var junk = Enumerable.Range(0, ManyProofs).Select(i => manyNames ? Junk(leaf, $"did:web:junk-{i}.example") : leaf.BobProof);
        var copy = With(leaf.Capability, [leaf.AliceProof, .. junk]);
        AssertWithinTheWorkLimit(copy);
        var request = await RequestAsync(copy, leaf.Alice);
        store.Reads = 0;

        (await verifier.RevokeCapabilityAsync(copy, request)).Should().Be(!manyNames);

        store.Reads.Should().BeLessThan(5 * Limit);
        if (manyNames) store.Reads.Should().BeGreaterThan(Limit, "control: the reads began");
    }

    // This verifier refuses the proof for good, but a verifier with a slower clock, or a 6.x one that shares the
    // store, does not. The rule is therefore the same as for a live co-signer.
    [Theory(DisplayName = "An expired co-signer that cannot be checked is not reported as revoked either")]
    [InlineData("timeout", false)]
    [InlineData("timeout", true)]
    [InlineData("network", false)]
    [InlineData("controller throws", false)]
    [InlineData("controller throws", true)]
    public async Task ExpiredCoSignerThatCannotBeChecked_WithholdsSuccess(string fault, bool bobFirst)
    {
        var leaf = await CoSignedAsync();
        await ExpireAsync(leaf.Capability, leaf.Bob, leaf.BobProof);
        var full = leaf.Both(bobFirst);
        var request = await RequestAsync(full, leaf.Alice);
        (await OutcomeAsync(full)).Should().Be(VerificationOutcome.Valid);
        Break(leaf.Bob, fault);
        _log.Entries.Clear();

        (await _verifier.RevokeCapabilityAsync(full, request)).Should().BeFalse();

        (await OutcomeAsync(full)).Should().Be(VerificationOutcome.Revoked, "Alice was recorded, and Bob's proof has expired");
        (await RecordAsync(full, leaf.Bob)).Should().BeNull();
        Omissions.Should().ContainSingle().Which.Should().Contain(leaf.Bob).And.NotContain(leaf.Alice);
        Warnings.Should().ContainSingle();

        // The host is gone for good: the copy without the proof, or an operator's record, completes the revocation.
        (await RevokeAsync(leaf.AliceOnly, leaf.Alice)).Should().BeTrue();
        await _revocations.RevokeAsync(new RevocationRequest
        {
            CapabilityId = full.Id, Scope = RevocationScope.Delegated(leaf.Bob), RevokedBy = "did:example:operator",
        });
        (await _verifier.RevokeCapabilityAsync(full, request)).Should().BeTrue();
    }

    [Fact(DisplayName = "An expired co-signer is recorded once its host answers again")]
    public async Task ExpiredCoSigner_IsRecordedAfterTheOutage()
    {
        var leaf = await CoSignedAsync();
        await ExpireAsync(leaf.Capability, leaf.Bob, leaf.BobProof);
        var request = await RequestAsync(leaf.Capability, leaf.Alice);
        Break(leaf.Bob, "timeout");
        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeFalse();
        EndOutage();

        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeTrue();

        (await RecordAsync(leaf.Capability, leaf.Bob)).Should().NotBeNull();
        Warnings.Should().BeEmpty();
    }

    // Verification passes over expired proofs, so the full copy is valid however many it carries.
    [Theory(DisplayName = "Expired proofs past the limit never keep the live chain from being recorded, and the trimmed copy completes")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ManyExpiredProofs_DoNotHideTheLiveChain(bool expiredFirst)
    {
        var signers = Enumerable.Range(0, 3 * Limit).Select(_ => _dids.GenerateDidKey()).ToArray();
        var leaf = await CoSignedAsync(deep: false, signers);
        var expired = new List<Proof>();
        foreach (var signer in signers)
        {
            expired.Add(await SignAsync(leaf.Capability, signer, [leaf.Capability.ParentCapability!]));
            await ExpireAsync(leaf.Capability, signer, expired[^1]);
            Break(signer, "timeout");
        }
        var full = With(leaf.Capability, expiredFirst ? [.. expired, leaf.AliceProof] : [leaf.AliceProof, .. expired]);
        (await OutcomeAsync(full)).Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(full, leaf.Alice)).Should().BeFalse();

        (await OutcomeAsync(full)).Should().Be(VerificationOutcome.Revoked);
        (await RecordAsync(full, leaf.Alice)).Should().NotBeNull();
        (await RevokeAsync(leaf.AliceOnly, leaf.Alice)).Should().BeTrue("the copy trimmed to the live chain has nothing left to check");
    }

    // Bob's own proof has no date. The one that has passed is on his copy of the parent.
    [Fact(DisplayName = "The copy without a proof whose parent has lapsed completes the revocation when its signer is gone")]
    public async Task ExpiredProofOnACoSignersParent_CanBeTrimmed()
    {
        string owner = _dids.GenerateDidKey(), alice = _dids.GenerateDidKey(), bob = _dids.GenerateDidKey();
        var root = await RootAsync(owner);
        var parent = await _caps.DelegateCapabilityAsync(root, alice, new[] { "read" }, DateTime.UtcNow.AddDays(3), owner);
        var lapsed = CapabilityJson.Parse(CapabilityJson.Serialize(parent));
        lapsed.Controller = bob;
        lapsed.Proof = await SignAsync(lapsed, owner, [root.Id]);
        await ExpireAsync(lapsed, owner, lapsed.Proof!.Primary);
        var leaf = await _caps.DelegateCapabilityAsync(parent, _dids.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(2), alice);
        var bobs = await SignAsync(leaf, bob, [root.Id, lapsed]);
        Break(bob, "timeout");

        (await RevokeAsync(With(leaf, leaf.Proof!.Primary, bobs), owner)).Should().BeFalse();
        (await RecordAsync(leaf, alice)).Should().NotBeNull("the valid chain is recorded whatever the other one does");

        (await RevokeAsync(With(leaf, leaf.Proof!.Primary), owner)).Should().BeTrue();
    }

    [Theory(DisplayName = "A co-signer that the parent lists is recorded however much junk comes before it")]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task ListedCoSignerPastTheLimit_IsRecorded(bool deep, bool expired)
    {
        var leaf = await CoSignedAsync(deep);
        if (expired) await ExpireAsync(leaf.Capability, leaf.Bob, leaf.BobProof);
        var junk = Enumerable.Range(0, 3 * Limit).Select(i => Junk(leaf, $"did:web:junk-{i}.example"));
        var full = With(leaf.Capability, [leaf.AliceProof, .. junk, leaf.BobProof]);

        (await RevokeAsync(full, leaf.Alice)).Should().BeFalse("nobody looked at all of the junk");

        (await RecordAsync(full, leaf.Alice)).Should().NotBeNull();
        (await RecordAsync(full, leaf.Bob)).Should().NotBeNull();
        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeTrue();
    }

    // Nothing fails here, but the search and the pass over the co-signers both stop before they reach Bob.
    [Fact(DisplayName = "An expired co-signer that the limit keeps from being checked withholds success")]
    public async Task ExpiredCoSignerThatTheLimitHides_WithholdsSuccess()
    {
        var leaf = await CoSignedAsync();
        await ExpireAsync(leaf.Capability, leaf.Bob, leaf.BobProof);
        var forged = Enumerable.Range(0, 3 * Limit).Select(i =>
        {
            var proof = With(leaf.Capability, leaf.BobProof).Proof!.Primary;
            proof.Created = $"2020-01-01T00:00:{i:00}Z";
            return proof;
        });
        var full = With(leaf.Capability, [leaf.AliceProof, .. forged, leaf.BobProof]);

        (await RevokeAsync(full, leaf.Alice)).Should().BeFalse();

        (await RecordAsync(full, leaf.Alice)).Should().NotBeNull();
        (await RecordAsync(full, leaf.Bob)).Should().BeNull();
        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeTrue("without the forged ones, Bob's proof is checked");
        (await RecordAsync(full, leaf.Bob)).Should().NotBeNull();
    }

    [Theory(DisplayName = "One expired proof above co-signed links does not hide the live chain")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExpiredProofAboveCoSignedLinks_DoesNotHideTheLiveChain(bool expiredFirst)
    {
        // Every level has five co-signers, so the routes through the expired proof alone exceed the limit.
        var controllers = Enumerable.Range(0, 5).Select(_ => _dids.GenerateDidKey()).ToArray();
        var root = await RootAsync(controllers);
        var first = await _caps.DelegateCapabilityAsync(root, controllers, new[] { "read" }, DateTime.UtcNow.AddDays(4), controllers[0]);
        var expired = await SignAsync(first, controllers[1], [root.Id]);
        await ExpireAsync(first, controllers[1], expired);
        first.Proof = ProofSet.FromValues(expiredFirst ? [expired, first.Proof!.Primary] : [first.Proof!.Primary, expired]);
        var second = await CoSignAsync(first, 3, [root.Id, first]);
        var third = await CoSignAsync(second, 2, [root.Id, first.Id, second]);
        var leaf = CapabilityJson.Parse(CapabilityJson.Serialize(await _caps.DelegateCapabilityAsync(
            third, _dids.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1), controllers[0])));
        (await OutcomeAsync(leaf)).Should().Be(VerificationOutcome.Valid);

        (await RevokeAsync(leaf, controllers[2])).Should().BeTrue();

        (await OutcomeAsync(leaf)).Should().Be(VerificationOutcome.Revoked);

        async Task<Capability> CoSignAsync(Capability from, int days, object[] chain)
        {
            var next = await _caps.DelegateCapabilityAsync(from, controllers, new[] { "read" }, DateTime.UtcNow.AddDays(days), controllers[0]);
            var proofs = new List<Proof> { next.Proof!.Primary };
            foreach (var signer in controllers.Skip(1))
                proofs.Add(await SignAsync(next, signer, chain));
            next.Proof = ProofSet.FromValues(proofs.ToArray());
            return next;
        }
    }

    private Task ExpireAsync(Capability capability, string signer, Proof proof)
        => ProofMemberSigner.ResignAsync(_dids, capability, signer, "expires",
            JsonSerializer.SerializeToElement(ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(-5))), proof);

    [Fact(DisplayName = "A root that cannot be looked up is asked for once by each search")]
    public async Task RootThatCannotBeLookedUp_IsAskedForOnceBySearch()
    {
        var leaf = await CoSignedAsync();
        var root = leaf.Capability.ParentCapability!;
        var lapsed = await SignAsync(leaf.Capability, leaf.Alice, [root]);
        await ExpireAsync(leaf.Capability, leaf.Alice, lapsed);
        _roots.Down[root] = new HttpRequestException("down");

        (await RevokeAsync(With(leaf.Capability, [lapsed, .. Enumerable.Repeat(leaf.AliceProof, 12)]), leaf.Alice)).Should().BeFalse();
        _roots.Asked.Count(id => id == root).Should().Be(2, "a second search follows the lapsed proof");

        EndOutage();
        (await RevokeAsync(leaf.AliceOnly, leaf.Alice)).Should().BeTrue();
    }

    [Fact(DisplayName = "A controller is asked once about each signer it refuses")]
    public async Task ControllersThatRefuse_AreAskedOnceForEachSigner()
    {
        var leaf = await CoSignedAsync();
        var lapsed = Junk(leaf, "did:web:lapsed.example");
        lapsed.AdditionalProperties = new() { ["expires"] = JsonSerializer.SerializeToElement("2020-01-01T00:00:00Z") };
        var junk = Enumerable.Range(0, 5).Select(i => Junk(leaf, $"did:web:junk-{i}.example"));
        _controllers.Questions.Clear();

        (await RevokeAsync(With(leaf.Capability, [leaf.AliceProof, lapsed, .. junk]), leaf.Alice)).Should().BeTrue();

        _controllers.Questions.Where(question => question.Method.StartsWith("did:web:", StringComparison.Ordinal))
            .Should().OnlyHaveUniqueItems("the second search knows the refusals of the first").And.HaveCount(6 * 2);
    }

    [Fact(DisplayName = "An unscoped record is read once, not for every delegator on the capability")]
    public async Task UnscopedRecord_IsNotReadForEveryDelegator()
    {
        var leaf = await CoSignedAsync();
        var store = new CountingStore();
        var verifier = new VerificationService(_keys, new RevocationService(store), _nonces, nonceWindow: null, logger: _log,
            relationshipResolver: _controllers, rootResolver: _roots);
        await new RevocationService(store).RevokeAsync(new RevocationRequest
        {
            CapabilityId = leaf.Capability.Id, Scope = RevocationScope.Unscoped, RevokedBy = "did:example:operator",
        });
        var copy = With(leaf.Capability,
            [leaf.AliceProof, .. Enumerable.Range(0, ManyProofs).Select(i => Junk(leaf, $"did:web:junk-{i}.example"))]);
        AssertWithinTheWorkLimit(copy);
        store.Reads = 0;

        (await verifier.RevokeCapabilityAsync(copy, await RequestAsync(leaf.Capability, leaf.Alice))).Should().BeTrue("the record covers every delegator");

        store.Reads.Should().BeLessThan(10);
    }

    private static void AssertWithinTheWorkLimit(Capability copy)
        => CapabilityProfile.GetRejectionReason(copy).Should().BeNull("control: the refusal must not come from the work limit");

    private sealed class CountingStore : IRevocationStore
    {
        private readonly InMemoryRevocationStore _inner = new();
        public int Reads { get; set; }
        public Task UpsertAsync(RevocationRecord record, CancellationToken ct = default) => _inner.UpsertAsync(record, ct);
        public Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken ct = default)
        {
            Reads++;
            return _inner.GetAsync(keys, ct);
        }
        public Task DeleteAsync(string key, CancellationToken ct = default) => _inner.DeleteAsync(key, ct);
    }

    [Fact(DisplayName = "A proof whose own date passes while the revocation is running is recorded")]
    public async Task ProofThatLapsesMeanwhile_IsRecorded()
    {
        var leaf = await CoSignedAsync();
        var expiresAt = DateTime.UtcNow.AddSeconds(2);
        await ProofMemberSigner.ResignAsync(_dids, leaf.Capability, leaf.Alice, "expires",
            JsonSerializer.SerializeToElement(ZcapTimestamps.Format(expiresAt)), leaf.AliceProof);
        var request = await RequestAsync(leaf.Capability, leaf.Bob);
        _keys.Failures[leaf.Alice] = async () =>
        {
            if (expiresAt - DateTime.UtcNow is { Ticks: > 0 } left)
                await Task.Delay(left + TimeSpan.FromMilliseconds(50));
            return await _dids.ResolvePublicKeyAsync(leaf.AliceProof.VerificationMethod);
        };

        (await _verifier.RevokeCapabilityAsync(leaf.AliceOnly, request)).Should().BeTrue();

        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().NotBeNull("a verifier with a slower clock still accepts it");
        _keys.KeyLookups.Count(lookup => lookup.StartsWith(leaf.Alice, StringComparison.Ordinal)).Should().Be(2,
            "the date had not passed when the first search started");
    }

    [Theory(DisplayName = "A revoker whose authority cannot be checked records nothing, and one with authority below is not held up")]
    [InlineData("controller not resolvable")]
    [InlineData("controller throws")]
    public async Task RevokerAuthority_IsJudgedByTheControllersThatAnswer(string fault)
    {
        var leaf = await CoSignedAsync();
        var request = await RequestAsync(leaf.AliceOnly, leaf.Bob);
        Break(leaf.Bob, fault);

        (await _verifier.RevokeCapabilityAsync(leaf.AliceOnly, request)).Should().BeFalse();
        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().BeNull();
        Warnings.Should().ContainSingle().Which.Should().Contain("AuthorizeRevocationAsync failed closed");

        _log.Entries.Clear();
        (await RevokeAsync(leaf.AliceOnly, leaf.Holder)).Should().BeTrue("the holder controls the leaf, whoever controls the root");
        Warnings.Should().BeEmpty("the outage did not matter");

        EndOutage();
        (await _verifier.RevokeCapabilityAsync(leaf.AliceOnly, request)).Should().BeTrue();
    }

    [Fact(DisplayName = "A root whose controller cannot be asked is not revoked, and the operator hears why")]
    public async Task RootRevocation_ControllerUnreachable_IsLogged()
    {
        var owner = _dids.GenerateDidKey();
        var root = await RootAsync(owner);
        var request = await RequestAsync(root, owner);
        Break(owner, "controller not resolvable");

        (await _verifier.RevokeCapabilityAsync(root, request)).Should().BeFalse();
        Warnings.Should().ContainSingle().Which.Should().Contain("AuthorizeRevocationAsync failed closed");

        EndOutage();
        (await _verifier.RevokeCapabilityAsync(root, request)).Should().BeTrue();
    }

    [Theory(DisplayName = "When nothing can be checked the cause is logged once and nothing is recorded")]
    [InlineData("network", LogLevel.Warning)]
    [InlineData("controller not resolvable", LogLevel.Warning)]
    [InlineData("parse error", LogLevel.Debug)]
    public async Task NothingChecked_LogsTheCause(string fault, LogLevel level)
    {
        var leaf = await CoSignedAsync();
        var request = await RequestAsync(leaf.AliceOnly, leaf.Bob);
        Break(leaf.Alice, fault);

        (await _verifier.RevokeCapabilityAsync(leaf.AliceOnly, request)).Should().BeFalse();

        _log.Entries.Should().ContainSingle(entry =>
                entry.Message.Contains("AuthorizeRevocationAsync failed closed") && entry.Exception != null)
            .Which.Level.Should().Be(level);
        Omissions.Should().BeEmpty();
        _nonces.Writes.Should().Be(0);

        EndOutage();
        (await _verifier.RevokeCapabilityAsync(leaf.AliceOnly, request)).Should().BeTrue();
    }

    [Fact(DisplayName = "What was granted before the record store failed is still recorded")]
    public async Task StoreFaultAfterAGrant_KeepsTheGrant()
    {
        var leaf = await CoSignedAsync();
        Break(leaf.Bob, "network");
        var verifier = new VerificationService(
            _keys, new FailsOnce(_revocations), _nonces, nonceWindow: null, logger: _log, rootResolver: _roots);

        (await verifier.RevokeCapabilityAsync(leaf.Both(), await RequestAsync(leaf.Capability, leaf.Alice))).Should().BeFalse();

        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().NotBeNull();
    }

    [Theory(DisplayName = "A record store that is down is logged once, not for every chain")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StoreThatIsDown_IsLoggedOnce(bool searchTwice)
    {
        var leaf = await CoSignedAsync();
        if (searchTwice) await ExpireAsync(leaf.Capability, leaf.Bob, leaf.BobProof);
        var verifier = new VerificationService(_keys, new RevocationService(new StoreThatIsDown()), _nonces, nonceWindow: null, logger: _log,
            relationshipResolver: _controllers, rootResolver: _roots);
        var copy = With(leaf.Capability, [leaf.AliceProof, leaf.BobProof, leaf.AliceProof]);

        (await verifier.RevokeCapabilityAsync(copy, await RequestAsync(copy, leaf.Alice))).Should().BeFalse();

        _log.Entries.Where(entry => entry.Level >= LogLevel.Warning).Should().ContainSingle().Which.Exception.Should().BeOfType<IOException>();
        _nonces.Writes.Should().Be(0);
    }

    // ─────────────── With the work limit, the age of the request and the end of its nonce entry ───────────────

    /// <summary>Copies of a co-signed leaf that ask for more canonicalization than one capability may.</summary>
    private static Capability OverTheWorkLimit(Leaf leaf)
        => With(leaf.Capability, [leaf.AliceProof, leaf.BobProof, .. Enumerable.Range(0, 300).Select(i => Junk(leaf, $"did:web:junk-{i}.example"))]);

    [Fact(DisplayName = "A capability over the work limit is refused before any lookup, and the copy without the extra proofs can be revoked")]
    public async Task OverTheWorkLimit_IsRefusedBeforeAnyLookup()
    {
        var leaf = await CoSignedAsync(deep: true);
        var copy = OverTheWorkLimit(leaf);

        (await RevokeAsync(copy, leaf.Alice)).Should().BeFalse();

        AssertNothingWasAsked();
        _log.Entries.Should().ContainSingle().Which.Message.Should().Contain(CanonicalizationBudget.LimitMessage);
        _log.Entries.Single().Level.Should().Be(LogLevel.Debug, "anyone can send this");
        (await RevokeAsync(leaf.Both(), leaf.Alice)).Should().BeTrue();
    }

    [Fact(DisplayName = "The capability inside the revocation request has the same work limit")]
    public async Task RequestThatEmbedsMoreThanTheWorkLimit_IsRefusedBeforeAnyLookup()
    {
        var leaf = await CoSignedAsync(deep: true);
        var request = await RequestAsync(leaf.Capability, leaf.Alice);
        request.Capability = InvocationCapability.FromCapability(OverTheWorkLimit(leaf));

        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeFalse();

        AssertNothingWasAsked();
    }

    private void AssertNothingWasAsked()
    {
        _keys.KeyLookups.Should().BeEmpty();
        _controllers.Asked.Should().BeEmpty();
        _roots.Asked.Should().BeEmpty();
        _nonces.Writes.Should().Be(0);
    }

    // The second search reads another copy of the capability, which is charged again.
    [Theory(DisplayName = "A capability at the work limit can be revoked in a copy that needs the second search")]
    [InlineData("respelled")]
    [InlineData("expired")]
    [InlineData("unreadable")]
    public async Task AtTheWorkLimit_TheSecondSearchStillRevokes(string shape)
    {
        var (owner, holder) = (_dids.GenerateDidKey(), _dids.GenerateDidKey());
        var actions = Enumerable.Range(0, shape == "respelled" ? 980 : 490).Select(i => $"a{i}").ToArray();
        var leaf = await _caps.DelegateCapabilityAsync(await RootAsync(owner), holder, actions, DateTime.UtcNow.AddDays(1));
        var copy = CapabilityJson.Edit(leaf, json =>
        {
            if (shape == "respelled")
            {
                json["allowedAction"]!.AsArray().Add(null);
                return;
            }

            var second = json["proof"]!.DeepClone();
            second["expires"] = shape == "expired" ? "2020-01-01T00:00:00Z" : "soon";
            json["proof"] = new System.Text.Json.Nodes.JsonArray(json["proof"]!.DeepClone(), second);
        });
        AssertWithinTheWorkLimit(copy);

        (await RevokeAsync(copy, owner)).Should().BeTrue();

        (await OutcomeAsync(leaf)).Should().Be(VerificationOutcome.Revoked);
    }

    // Each signature check canonicalizes the capability again, so their number is part of the work limit.
    [Theory(DisplayName = "A revocation checks the signature of each proof at most twice, however many search it")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EachSignature_IsCheckedAtMostTwice(bool searchTwice)
    {
        var others = Enumerable.Range(0, 2 * Limit).Select(_ => _dids.GenerateDidKey()).ToArray();
        var leaf = await CoSignedAsync(deep: true, others);
        var proofs = new List<Proof> { leaf.AliceProof, leaf.BobProof };
        foreach (var signer in others)
            proofs.Add(await SignAsync(leaf.Capability, signer, leaf.AliceProof.CapabilityChain!));
        if (searchTwice)
            await ExpireAsync(leaf.Capability, leaf.Bob, leaf.BobProof);
        // Proofs that do not verify come first, so every search meets them: listed controllers signed them for another
        // capability. The genuine proofs of the same controllers come last, where only the pass after the searches is.
        var another = ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(leaf.Capability);
        another.Controller = leaf.Alice;
        for (var i = 0; i < 4; i++)
            proofs.Insert(0, await SignAsync(another, others[^(i + 1)], leaf.AliceProof.CapabilityChain!));
        var copy = With(leaf.Capability, [.. proofs]);
        AssertWithinTheWorkLimit(copy);
        var suite = CountingCryptosuite.Install(_verifier, leaf.AliceProof.Type);

        (await RevokeAsync(copy, leaf.Holder)).Should().BeTrue();

        foreach (var signer in others.Append(leaf.Alice).Append(leaf.Bob))
            (await RecordAsync(copy, signer)).Should().NotBeNull();
        var checks = suite.Checked.GroupBy(proofValue => proofValue).ToDictionary(group => group.Key, group => group.Count());
        checks.Keys.Should().Contain(copy.Proof!.Values.Select(proof => proof.ProofValue!))
            .And.HaveCount(proofs.Count + 2, "every proof of the capability, the holder's request, and the proof of the parent");
        checks.Values.Should().OnlyContain(count => count <= (searchTwice ? 2 : 1));
    }

    [Fact(DisplayName = "A capability over the work limit can be revoked in parts, with a new request for each part")]
    public async Task OverTheWorkLimit_InParts_NeedsANewRequestForEachPart()
    {
        var (alice, bob, holder) = (_dids.GenerateDidKey(), _dids.GenerateDidKey(), _dids.GenerateDidKey());
        var root = await RootAsync(alice, bob);
        var actions = Enumerable.Range(0, 900).Select(i => $"a{i}").ToArray();
        var capability = await _caps.DelegateCapabilityAsync(root, holder, actions, DateTime.UtcNow.AddDays(1), alice);
        var leaf = new Leaf(capability, alice, bob, holder, capability.Proof!.Primary, await SignAsync(capability, bob, [root.Id]));
        CapabilityProfile.GetRejectionReason(leaf.Both()).Should().Be(CanonicalizationBudget.LimitMessage, "control");
        var request = await RequestAsync(capability, alice);

        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeFalse("it is over the limit");
        _nonces.Writes.Should().Be(0, "a refused request stays usable");
        (await _verifier.RevokeCapabilityAsync(leaf.AliceOnly, request)).Should().BeTrue();
        (await RecordAsync(capability, bob)).Should().BeNull();

        (await _verifier.RevokeCapabilityAsync(leaf.BobOnly, request)).Should().BeFalse("the first part used the request");
        (await RecordAsync(capability, bob)).Should().NotBeNull("the answer is about the request, and the record is written before it");
        (await RevokeAsync(leaf.BobOnly, alice)).Should().BeTrue("a new request for the second part");

        (await OutcomeAsync(leaf.AliceOnly)).Should().Be(VerificationOutcome.Revoked);
        (await OutcomeAsync(leaf.BobOnly)).Should().Be(VerificationOutcome.Revoked);
    }

    // The records are written before the nonce is used, so only its dates keep an old request from writing.
    [Theory(DisplayName = "A request whose date passes during either search records nothing for any co-signer")]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task RequestThatEndsDuringASearch_RecordsNothing(bool inTheSecondSearch, bool byItsOwnExpires)
    {
        var leaf = await CoSignedAsync();
        if (inTheSecondSearch)
            await ExpireAsync(leaf.Capability, leaf.Bob, leaf.BobProof); // the first search does not look its key up
        var end = DateTime.UtcNow + TimeSpan.FromSeconds(4);
        var request = await _signing.SignRevocationAsync(leaf.Capability.Id, leaf.Holder, leaf.Capability.InvocationTarget,
            reason: null, metadata: null, createdOverride: byItsOwnExpires ? null : end - VerificationService.DefaultNonceWindow);
        if (byItsOwnExpires)
            await ProofMemberSigner.ResignAsync(_dids, request, leaf.Holder, "expires",
                JsonSerializer.SerializeToElement(ZcapTimestamps.Format(end)));
        var tooOld = end + TimeSpan.FromMilliseconds(100);
        var aged = false;
        _keys.Failures[leaf.Bob] = async () =>
        {
            aged |= DateTime.UtcNow < tooOld;
            while (tooOld - DateTime.UtcNow is { Ticks: > 0 } left)
                await Task.Delay(left + TimeSpan.FromMilliseconds(1));
            return await _dids.ResolvePublicKeyAsync(leaf.BobProof.VerificationMethod);
        };

        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeFalse();

        aged.Should().BeTrue("control: the request was accepted, and Alice's chain verified, before the slow lookup");
        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().BeNull();
        (await RecordAsync(leaf.Capability, leaf.Bob)).Should().BeNull();
        _nonces.Writes.Should().Be(0);
        (await RevokeAsync(leaf.Both(), leaf.Holder)).Should().BeTrue("control: a new request records both");
        (await RecordAsync(leaf.Capability, leaf.Alice)).Should().NotBeNull();
        (await RecordAsync(leaf.Capability, leaf.Bob)).Should().NotBeNull();
    }

    [Fact(DisplayName = "The request that completes a revocation stays used for as long as its date is accepted")]
    public async Task RetryThatCompletes_IsUsedUntilItsDateIsRefused()
    {
        var leaf = await CoSignedAsync();
        var created = DateTime.UtcNow.AddSeconds(50); // a client whose clock runs ahead, within the tolerance
        var request = await _signing.SignRevocationAsync(leaf.Capability.Id, leaf.Alice, leaf.Capability.InvocationTarget,
            reason: null, metadata: null, createdOverride: created);
        Break(leaf.Bob, "network");
        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeFalse();
        _nonces.Writes.Should().Be(0, "the request has to stay usable");
        EndOutage();

        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeTrue();

        _nonces.Writes.Should().Be(1);
        _nonces.LastEnd!.Value.Should().BeAfter(created + VerificationService.DefaultNonceWindow + TimeSpan.FromSeconds(59));
        (await _verifier.RevokeCapabilityAsync(leaf.Both(), request)).Should().BeFalse("it is used");
        _nonces.Writes.Should().Be(2, "control: the store refused it, not an earlier check");
    }

    private sealed class StoreThatIsDown : IRevocationStore
    {
        public Task UpsertAsync(RevocationRecord record, CancellationToken ct = default) => throw new IOException("store unavailable");
        public Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken ct = default)
            => throw new IOException("store unavailable");
        public Task DeleteAsync(string key, CancellationToken ct = default) => throw new IOException("store unavailable");
    }

    /// <summary>The first look at an existing record fails: here, whether one covers the unchecked co-signer.</summary>
    private sealed class FailsOnce(IRevocationService inner) : IRevocationService
    {
        private bool _failed;

        public Task<RevocationRecord?> GetRevocationAsync(string capabilityId, RevocationScope scope, CancellationToken cancellationToken = default)
        {
            if (_failed)
                return inner.GetRevocationAsync(capabilityId, scope, cancellationToken);
            _failed = true;
            throw new IOException("store unavailable");
        }

        public Task<RevocationRecord> RevokeAsync(RevocationRequest request, CancellationToken cancellationToken = default)
            => inner.RevokeAsync(request, cancellationToken);
        public Task<bool> IsRevokedAsync(string capabilityId, RevocationScope scope, CancellationToken cancellationToken = default)
            => inner.IsRevokedAsync(capabilityId, scope, cancellationToken);
        public Task<RevocationRecord?> FindRevocationAsync(IReadOnlyList<RevocationLookup> lookups, CancellationToken cancellationToken = default)
            => inner.FindRevocationAsync(lookups, cancellationToken);
    }
}

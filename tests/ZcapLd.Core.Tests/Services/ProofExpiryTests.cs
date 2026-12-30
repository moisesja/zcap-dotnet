using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using NetCrypto;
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
/// A proof's own <c>expires</c> (#176), separate from the capability's. It is signed, so the verifier
/// honours it on every path: a delegation proof past it is <see cref="VerificationOutcome.Expired"/>, one
/// whose value is not a timestamp is <see cref="VerificationOutcome.InvalidProofTime"/>, and an invocation
/// is <see cref="VerificationOutcome.StaleProof"/> for both. It fails that proof only, and it never stops a
/// delegation from being revoked.
/// </summary>
public class ProofExpiryTests
{
    private const string Garbage = "garbage";

    private readonly InMemoryDidProvider _did = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;
    private int _targets;

    public ProofExpiryTests()
    {
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
    }

    private VerificationService Verifier(IDidResolver? keys = null, IRevocationService? revocations = null) =>
        new(keys ?? _did, revocations ?? new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore(),
            relationshipResolver: _did, rootResolver: _did);

    private static JsonElement Json(string value) => JsonSerializer.SerializeToElement(value);

    /// <summary>A signed <c>expires</c> this far from now, or the literal when it is not a number of seconds.</summary>
    private static JsonElement Expires(string value) => Json(
        int.TryParse(value, out var seconds) ? ZcapTimestamps.Format(DateTime.UtcNow.AddSeconds(seconds)) : value);

    private static Capability Wire(Capability capability) => CapabilityJson.Parse(CapabilityJson.Serialize(capability));

    private async Task<(Capability Root, Capability Link, string Owner, string Holder)> LinkAsync(KeyType keyType = KeyType.Ed25519)
    {
        var owner = _did.GenerateDidKey(keyType);
        var holder = _did.GenerateDidKey(keyType);
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(owner, $"https://proof-expiry.example/{++_targets}"));
        var link = await _caps.DelegateCapabilityAsync(root, holder, new[] { "read" }, DateTime.UtcNow.AddDays(2));
        return (root, link, owner, holder);
    }

    /// <summary>A copy with one proof per entry, each signed for its own chain and, if given, its own expires.</summary>
    private async Task<Capability> WithProofsAsync(
        Capability capability, params (string Signer, object[] Chain, string? Expires)[] entries)
    {
        var copy = Wire(capability);
        var proofs = new List<Proof>();
        foreach (var (signer, chain, expires) in entries)
        {
            var proof = await _signing.SignCapabilityAsync(copy, signer, Proof.CapabilityDelegationPurpose, chain);
            if (expires is not null)
                await ProofMemberSigner.ResignAsync(_did, copy, signer, "expires", Expires(expires), proof);
            proofs.Add(proof);
        }

        copy.Proof = ProofSet.FromValues(proofs.ToArray());
        return copy;
    }

    /// <summary>The outcomes of the chain, the standalone proof check and an envelope invocation.</summary>
    private async Task<VerificationOutcome[]> OutcomesAsync(VerificationService verifier, Capability capability, string holder)
    {
        var invocation = _caps.CreateInvocation(capability, "read");
        invocation.Proof = await _signing.SignInvocationAsync(invocation, holder);
        return
        [
            (await verifier.VerifyCapabilityChainDetailedAsync(capability)).Outcome,
            (await verifier.VerifyCapabilityProofDetailedAsync(capability)).Outcome,
            (await verifier.VerifyInvocationDetailedAsync(invocation, capability)).Outcome,
        ];
    }

    // A link delegated by both controllers of its root, each with its own proof. The first carries `expires`.
    private async Task<(Capability Link, string ExpiringSigner, string OtherSigner, string Holder)> CoSignedAsync(
        string expires, bool expiringFirst, string? otherExpires = null)
    {
        var a = _did.GenerateDidKey();
        var b = _did.GenerateDidKey();
        var holder = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(new[] { a, b }, $"https://proof-expiry.example/{++_targets}"));
        var link = await _caps.DelegateCapabilityAsync(root, holder, new[] { "read" }, DateTime.UtcNow.AddDays(2), signerDid: a);
        var proofA = link.Proof!.Primary;
        var proofB = await _signing.SignCapabilityAsync(link, b, Proof.CapabilityDelegationPurpose, new object[] { root.Id });
        await ProofMemberSigner.ResignAsync(_did, link, a, "expires", Expires(expires), proofA);
        if (otherExpires is not null)
            await ProofMemberSigner.ResignAsync(_did, link, b, "expires", Expires(otherExpires), proofB);
        link.Proof = ProofSet.FromValues(expiringFirst ? new[] { proofA, proofB } : new[] { proofB, proofA });
        return (link, a, b, holder);
    }

    // ─────────────────── every path ───────────────────

    // -5 is inside the one-minute skew that `created` gets: expiry has none, as for the capability's own.
    [Theory(DisplayName = "A signed proof expires that has passed or is malformed is denied on both delegation paths")]
    [InlineData(KeyType.Ed25519, "3600", VerificationOutcome.Valid)]
    [InlineData(KeyType.Ed25519, "-5", VerificationOutcome.Expired)]
    [InlineData(KeyType.Ed25519, "2020-01-01T00:00:00Z", VerificationOutcome.Expired)]
    [InlineData(KeyType.Ed25519, Garbage, VerificationOutcome.InvalidProofTime)]
    [InlineData(KeyType.Ed25519, "", VerificationOutcome.InvalidProofTime)]
    [InlineData(KeyType.P256, "3600", VerificationOutcome.Valid)]
    [InlineData(KeyType.P256, "-5", VerificationOutcome.Expired)]
    [InlineData(KeyType.P256, Garbage, VerificationOutcome.InvalidProofTime)]
    public async Task Delegation_SignedExpires_IsEnforced(KeyType keyType, string expires, VerificationOutcome expected)
    {
        var (_, link, owner, _) = await LinkAsync(keyType);
        await ProofMemberSigner.ResignAsync(_did, link, owner, "expires", Expires(expires));

        foreach (var candidate in new[] { link, Wire(link) })
        {
            (await Verifier().VerifyCapabilityChainDetailedAsync(candidate)).Outcome.Should().Be(expected);
            (await Verifier().VerifyCapabilityProofDetailedAsync(candidate)).Outcome.Should().Be(expected);
        }
    }

    [Theory(DisplayName = "The same holds for the proof of an embedded ancestor")]
    [InlineData("3600", VerificationOutcome.Valid)]
    [InlineData("-5", VerificationOutcome.Expired)]
    [InlineData(Garbage, VerificationOutcome.InvalidProofTime)]
    public async Task Ancestor_SignedExpires_IsEnforced(string expires, VerificationOutcome expected)
    {
        var (_, parent, owner, holder) = await LinkAsync();
        await ProofMemberSigner.ResignAsync(_did, parent, owner, "expires", Expires(expires));
        var leafHolder = _did.GenerateDidKey();
        var child = await _caps.DelegateCapabilityAsync(parent, leafHolder, new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var invocation = _caps.CreateInvocation(child, "read");
        invocation.Proof = await _signing.SignInvocationAsync(invocation, leafHolder);

        (await Verifier().VerifyCapabilityChainDetailedAsync(Wire(child))).Outcome.Should().Be(expected);
        (await Verifier().VerifyCapabilityProofDetailedAsync(Wire(child))).Outcome.Should().Be(expected);
        (await Verifier().VerifyInvocationDetailedAsync(invocation, child)).Outcome.Should().Be(expected);
    }

    [Theory(DisplayName = "A signed invocation expires that has passed or is malformed is StaleProof on both invocation paths")]
    [InlineData(KeyType.Ed25519, "3600", VerificationOutcome.Valid)]
    [InlineData(KeyType.Ed25519, "-5", VerificationOutcome.StaleProof)]
    [InlineData(KeyType.Ed25519, Garbage, VerificationOutcome.StaleProof)]
    [InlineData(KeyType.Ed25519, "", VerificationOutcome.StaleProof)]
    [InlineData(KeyType.P256, "3600", VerificationOutcome.Valid)]
    [InlineData(KeyType.P256, "-5", VerificationOutcome.StaleProof)]
    public async Task Invocation_SignedExpires_IsEnforced(KeyType keyType, string expires, VerificationOutcome expected)
    {
        var (_, link, _, holder) = await LinkAsync(keyType);
        var envelope = _caps.CreateInvocation(link, "read");
        envelope.Proof = await _signing.SignInvocationAsync(envelope, holder);
        await ProofMemberSigner.ResignAsync(_did, envelope, holder, "expires", Expires(expires));
        var document = await _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(link), "read", link.InvocationTarget, holder);
        await ProofMemberSigner.ResignAsync(_did, document, holder, "expires", Expires(expires));

        (await Verifier().VerifyInvocationDetailedAsync(envelope, link)).Outcome.Should().Be(expected);
        (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", new[] { link.InvocationTarget }))
            .Outcome.Should().Be(expected);
    }

    [Theory(DisplayName = "An expires without an offset is read as UTC")]
    [InlineData(30, VerificationOutcome.Valid)]
    [InlineData(-30, VerificationOutcome.Expired)]
    public async Task ExpiresWithoutOffset_IsReadAsUtc(int minutes, VerificationOutcome expected)
    {
        var (_, link, owner, _) = await LinkAsync();
        await ProofMemberSigner.ResignAsync(_did, link, owner, "expires",
            Json(DateTime.UtcNow.AddMinutes(minutes).ToString("yyyy-MM-ddTHH:mm:ss")));

        (await Verifier().VerifyCapabilityChainDetailedAsync(link)).Outcome.Should().Be(expected);
    }

    [Theory(DisplayName = "An invocation backdated to before the expiry cannot revive an expired delegation")]
    [InlineData("3600", VerificationOutcome.Valid)]
    [InlineData("-60", VerificationOutcome.Expired)]
    public async Task BackdatedInvocation_CannotReviveAnExpiredDelegation(string expires, VerificationOutcome expected)
    {
        var (_, link, owner, holder) = await LinkAsync();
        await ProofMemberSigner.ResignAsync(_did, link, owner, "expires", Expires(expires));
        var backdated = DateTime.UtcNow.AddMinutes(-3);
        var envelope = _caps.CreateInvocation(link, "read");
        envelope.Proof = await _signing.SignInvocationAsync(envelope, holder, backdated);
        var document = await _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(link), "read", link.InvocationTarget, holder, null, backdated);

        (await Verifier().VerifyInvocationDetailedAsync(envelope, link)).Outcome.Should().Be(expected);
        (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", new[] { link.InvocationTarget }))
            .Outcome.Should().Be(expected);
    }

    // ─────────────────── proof sets ───────────────────

    [Theory(DisplayName = "An expired or malformed member fails alone, at the leaf and one level deeper")]
    [InlineData("-5", true)]
    [InlineData("-5", false)]
    [InlineData(Garbage, true)]
    [InlineData(Garbage, false)]
    public async Task BadMember_DoesNotVetoAValidOne(string expires, bool badFirst)
    {
        var (link, _, _, holder) = await CoSignedAsync(expires, badFirst);
        var child = await _caps.DelegateCapabilityAsync(link, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));

        foreach (var candidate in new[] { Wire(link), Wire(child) })
        {
            (await Verifier().VerifyCapabilityChainDetailedAsync(candidate)).Outcome.Should().Be(VerificationOutcome.Valid);
            (await Verifier().VerifyCapabilityProofDetailedAsync(candidate)).Outcome.Should().Be(VerificationOutcome.Valid);
        }
    }

    // Each leaf proof embeds its own copy of the parent, and one copy's proof carries the member under test.
    [Theory(DisplayName = "An expires that is not a string refuses the whole capability, and a malformed string only its own proof")]
    [InlineData("123", true)]
    [InlineData("123", false)]
    [InlineData("true", true)]
    [InlineData("{}", false)]
    [InlineData("\"garbage\"", true)]
    [InlineData("\"garbage\"", false)]
    [InlineData("\"2099-01-01T00:00:00Z\"", true)]
    public async Task ExpiresInOneCopyOfAParent_TypedAndWire_SameAnswer(string expires, bool alteredFirst)
    {
        var (root, parent, owner, middle) = await LinkAsync();
        var holder = _did.GenerateDidKey();
        var altered = Wire(parent);
        using var value = JsonDocument.Parse(expires);
        if (value.RootElement.ValueKind == JsonValueKind.String)
            await ProofMemberSigner.ResignAsync(_did, altered, owner, "expires", value.RootElement.Clone());
        else // not signed again: the profile check comes before any signature
            altered.Proof!.Primary.AdditionalProperties = new() { ["expires"] = value.RootElement.Clone() };

        var link = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var copies = alteredFirst ? new[] { altered, parent } : new[] { parent, altered };
        var proofs = new List<Proof>();
        foreach (var copy in copies)
            proofs.Add(await RawProofSigner.SignCapabilityAsync(_did, link, middle, [root.Id, copy]));
        link.Proof = ProofSet.FromValues(proofs.ToArray());

        var expected = value.RootElement.ValueKind == JsonValueKind.String
            ? VerificationOutcome.Valid : VerificationOutcome.MalformedCapability;
        foreach (var candidate in new[] { link, Wire(link) })
        {
            var invocation = new Invocation
            {
                Capability = InvocationCapability.FromCapability(candidate),
                CapabilityAction = "read",
                InvocationTarget = candidate.InvocationTarget,
            };
            invocation.Proof = await RawProofSigner.SignInvocationAsync(_did, invocation, holder);
            var document = await RawProofSigner.SignDataIntegrityInvocationAsync(_did, candidate, "read", holder);

            (await Verifier().VerifyCapabilityChainDetailedAsync(candidate)).Outcome.Should().Be(expected);
            (await Verifier().VerifyCapabilityProofDetailedAsync(candidate)).Outcome.Should().Be(expected);
            (await Verifier().VerifyInvocationDetailedAsync(invocation, candidate)).Outcome.Should().Be(expected);
            (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", [candidate.InvocationTarget]))
                .Outcome.Should().Be(expected);

            // Unsupported content is refused for revocation and delegation too; a date is not.
            var supported = expected == VerificationOutcome.Valid;
            var request = await _signing.SignRevocationAsync(candidate.Id, middle, candidate.InvocationTarget);
            (await Verifier().RevokeCapabilityAsync(candidate, request)).Should().Be(supported);
            var delegation = () => _caps.DelegateCapabilityAsync(
                candidate, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddHours(1), signerDid: holder);
            if (supported)
                await delegation.Should().NotThrowAsync();
            else
                await delegation.Should().ThrowAsync<CapabilityValidationException>();
        }
    }

    [Fact(DisplayName = "A proof set in which every member has expired is denied, at the leaf and one level deeper")]
    public async Task EveryMemberExpired_IsDenied()
    {
        var (link, _, _, _) = await CoSignedAsync("-5", expiringFirst: true, otherExpires: "-60");
        var child = await _caps.DelegateCapabilityAsync(link, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));

        foreach (var candidate in new[] { Wire(link), Wire(child) })
        {
            (await Verifier().VerifyCapabilityChainDetailedAsync(candidate)).Outcome.Should().Be(VerificationOutcome.Expired);
            (await Verifier().VerifyCapabilityProofDetailedAsync(candidate)).Outcome.Should().Be(VerificationOutcome.Expired);
        }
    }

    // The renewed proof is last, so in proof order the 16-candidate limit would stop before it.
    [Theory(DisplayName = "Expired or malformed proofs do not use up the candidate limit before a valid one")]
    [InlineData("-5")]
    [InlineData(Garbage)]
    public async Task ManyBadMembers_DoNotHideAValidOne(string expires)
    {
        var (root, link, owner, _) = await LinkAsync();
        var renewed = link.Proof!.Primary;
        var lapsed = new List<Proof>();
        for (var i = 0; i < VerificationService.MaxChainCandidates; i++)
        {
            var proof = await _signing.SignCapabilityAsync(link, owner, Proof.CapabilityDelegationPurpose, new object[] { root.Id });
            await ProofMemberSigner.ResignAsync(_did, link, owner, "expires", Expires(expires), proof);
            lapsed.Add(proof);
        }

        link.Proof = ProofSet.FromValues(lapsed.Append(renewed).ToArray());
        var child = await _caps.DelegateCapabilityAsync(link, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));
        (await Verifier().VerifyCapabilityChainDetailedAsync(Wire(link))).Outcome.Should().Be(VerificationOutcome.Valid);
        (await Verifier().VerifyCapabilityChainDetailedAsync(Wire(child))).Outcome.Should().Be(VerificationOutcome.Valid);

        link.Proof = ProofSet.FromValues(lapsed.ToArray());
        (await Verifier().VerifyCapabilityChainDetailedAsync(Wire(link))).Outcome.Should().Be(
            expires == Garbage ? VerificationOutcome.InvalidProofTime : VerificationOutcome.Expired);
    }

    [Fact(DisplayName = "An expired proof above co-signed ancestors does not use up the candidate limit either")]
    public async Task ExpiredMember_AboveCoSignedAncestors_DoesNotHideAValidOne()
    {
        var controllers = Enumerable.Range(0, 4).Select(_ => _did.GenerateDidKey()).ToArray();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(controllers, "https://proof-expiry.example/co-signed"));
        var parent = await CoSignAsync(root, 3, new object[] { root.Id });
        var middle = await CoSignAsync(parent, 2, new object[] { root.Id, parent });
        var leaf = await _caps.DelegateCapabilityAsync(
            middle, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1), signerDid: controllers[0]);
        var chain = new object[] { root.Id, parent.Id, middle };
        var lapsed = await _signing.SignCapabilityAsync(leaf, controllers[1], Proof.CapabilityDelegationPurpose, chain);
        await ProofMemberSigner.ResignAsync(_did, leaf, controllers[1], "expires", Expires("-5"), lapsed);
        leaf.Proof = ProofSet.FromValues(new[] { lapsed, leaf.Proof!.Primary });

        (await Verifier().VerifyCapabilityChainDetailedAsync(Wire(leaf))).Outcome.Should().Be(VerificationOutcome.Valid);

        // Delegated by all four controllers to the same four, so each level multiplies the routes by four.
        async Task<Capability> CoSignAsync(Capability from, int days, object[] proofChain)
        {
            var next = await _caps.DelegateCapabilityAsync(
                from, controllers, new[] { "read" }, DateTime.UtcNow.AddDays(days), signerDid: controllers[0]);
            var proofs = new List<Proof> { next.Proof!.Primary };
            foreach (var signer in controllers.Skip(1))
                proofs.Add(await _signing.SignCapabilityAsync(next, signer, Proof.CapabilityDelegationPurpose, proofChain));
            next.Proof = ProofSet.FromValues(proofs.ToArray());
            return next;
        }
    }

    // A parent renewed after its proof lapsed, with the child signed over the old copy first and then the new one.
    // Each chain through the old copy used to count, so a few co-signers or renewals reached the limit.
    public enum Renewal { ManyLapsedProofs, CoSignedLinksBelow, OneLeafProof, Accumulated }

    [Theory(DisplayName = "A lapsed copy of a parent does not use up the candidate limit before the renewed one")]
    [InlineData(Renewal.ManyLapsedProofs)]
    [InlineData(Renewal.CoSignedLinksBelow)]
    [InlineData(Renewal.OneLeafProof)]
    [InlineData(Renewal.Accumulated)]
    public async Task LapsedCopyOfAParent_DoesNotHideTheRenewedOne(Renewal shape)
    {
        var signers = Enumerable.Range(0, 4).Select(_ => _did.GenerateDidKey()).ToArray();
        var holder = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(signers, $"https://proof-expiry.example/{++_targets}"));
        async Task<Capability> LinkAsync(Capability from, int days, params string[] controllers) => await _caps.DelegateCapabilityAsync(
            from, controllers, new[] { "read" }, DateTime.UtcNow.AddDays(days), signerDid: signers[0]);
        var parent = await LinkAsync(root, 4, signers);
        var middle = await LinkAsync(parent, 3, signers);
        var lower = await LinkAsync(middle, 2, signers);
        object[] toRoot = [root.Id];
        object[] Over(Capability copy) => [root.Id, copy];
        const int limit = VerificationService.MaxChainCandidates;

        var fresh = await WithProofsAsync(parent, (signers[0], toRoot, "3600"));
        var stale = await WithProofsAsync(parent, (signers[0], toRoot, "-60"));
        Capability leaf;
        switch (shape)
        {
            case Renewal.ManyLapsedProofs:
                stale = await WithProofsAsync(parent, Enumerable.Repeat((signers[0], toRoot, (string?)"-60"), limit).ToArray());
                leaf = await WithProofsAsync(await LinkAsync(parent, 1, holder),
                    (signers[0], Over(stale), null), (signers[0], Over(fresh), null));
                break;
            case Renewal.Accumulated:
                var copies = new List<Capability>();
                for (var renewals = 1; renewals <= 7; renewals++)
                    copies.Add(await WithProofsAsync(parent, Enumerable.Range(1, renewals)
                        .Select(i => (signers[0], toRoot, (string?)(i == 7 ? "3600" : "-60"))).ToArray()));
                leaf = await WithProofsAsync(await LinkAsync(parent, 1, holder),
                    copies.Select(copy => (signers[0], Over(copy), (string?)null)).ToArray());
                break;
            case Renewal.OneLeafProof:
                middle = await WithProofsAsync(middle, Enumerable.Repeat((signers[0], Over(stale), (string?)null), limit)
                    .Append((signers[0], Over(fresh), null)).ToArray());
                leaf = await LinkAsync(middle, 1, holder);
                break;
            default:
                async Task<Capability> CoSignedOverAsync(Capability copy)
                {
                    var above = await WithProofsAsync(middle, signers.Select(signer => (signer, Over(copy), (string?)null)).ToArray());
                    return await WithProofsAsync(lower,
                        signers.Select(signer => (signer, new object[] { root.Id, parent.Id, above }, (string?)null)).ToArray());
                }

                object[] OverLower(Capability copy) => [root.Id, parent.Id, middle.Id, copy];
                leaf = await WithProofsAsync(await LinkAsync(lower, 1, holder),
                    (signers[0], OverLower(await CoSignedOverAsync(stale)), null),
                    (signers[0], OverLower(await CoSignedOverAsync(fresh)), null));
                break;
        }

        (await OutcomesAsync(Verifier(), Wire(leaf), holder)).Should().AllBeEquivalentTo(VerificationOutcome.Valid);

        // The lapsed copies stay out of the way; they do not verify.
        if (shape != Renewal.OneLeafProof)
        {
            leaf.Proof = ProofSet.FromValues(leaf.Proof!.Values.SkipLast(1).ToArray());
            (await OutcomesAsync(Verifier(), Wire(leaf), holder)).Should().AllBeEquivalentTo(VerificationOutcome.Expired);
        }
    }

    [Theory(DisplayName = "A lapsed copy of a parent does not hide why the other chain was refused")]
    [InlineData(VerificationOutcome.Revoked, true)]
    [InlineData(VerificationOutcome.Revoked, false)]
    [InlineData(VerificationOutcome.CouldNotVerify, true)]
    [InlineData(VerificationOutcome.CouldNotVerify, false)]
    [InlineData(VerificationOutcome.InvalidSignature, true)]
    [InlineData(VerificationOutcome.InvalidSignature, false)]
    public async Task LapsedCopyOfAParent_DoesNotHideTheOtherChainsFailure(VerificationOutcome other, bool lapsedFirst)
    {
        var (root, parent, owner, middle) = await LinkAsync();
        var holder = _did.GenerateDidKey();
        var stale = await WithProofsAsync(parent, (owner, [root.Id], "-60"));
        var fresh = await WithProofsAsync(parent, (owner, [root.Id], "3600"));
        var keys = new FaultingKeyResolver<InMemoryDidProvider>(_did);
        var revocations = new RevocationService(new InMemoryRevocationStore());
        if (other == VerificationOutcome.InvalidSignature)
            fresh.Proof!.Primary.Created = ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(-1));
        else if (other == VerificationOutcome.CouldNotVerify)
            keys.Fail(owner, new HttpRequestException("down"));
        else
            await revocations.RevokeAsync(new RevocationRequest
            {
                CapabilityId = parent.Id, Scope = RevocationScope.Delegated(owner), RevokedBy = owner,
            });
        var copies = lapsedFirst ? new[] { stale, fresh } : new[] { fresh, stale };
        var leaf = await WithProofsAsync(
            await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1)),
            copies.Select(copy => (middle, new object[] { root.Id, copy }, (string?)null)).ToArray());

        var outcomes = await OutcomesAsync(Verifier(keys, revocations), Wire(leaf), holder);

        outcomes[0].Should().Be(other, "of the chain");
        outcomes[2].Should().Be(other, "of the invocation");
        if (other != VerificationOutcome.InvalidSignature) // the standalone check reports the last failure
            outcomes[1].Should().Be(other, "of the proof");
    }

    // Checking an id canonicalizes it, and lapsed chains are not counted. If the ids they list were checked, a set of
    // junk proofs could buy thousands of those checks where the candidate limit used to stop them.
    [Fact(DisplayName = "The ancestor ids that a lapsed chain lists are not checked, and still never verify")]
    public async Task LapsedChain_ListedIdsAreNotChecked()
    {
        const string respelled = "HTTPS://proof-expiry.example/ancestor";
        var (_, first, _, _) = await LinkAsync();
        var second = await _caps.DelegateCapabilityAsync(first, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var third = await _caps.DelegateCapabilityAsync(
            second, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddHours(1));

        async Task<VerificationResult> VerifyAsync(string expires)
        {
            var altered = CapabilityJson.Edit(third, node =>
            {
                var chain = node["proof"]!["capabilityChain"]!.AsArray();
                chain[1] = respelled;
                var parent = chain[2]!;
                parent["parentCapability"] = respelled;
                parent["proof"]!["expires"] = Expires(expires).GetString();
                parent["proof"]!["capabilityChain"]![1]!["id"] = respelled;
            });
            return await Verifier().VerifyCapabilityChainDetailedAsync(altered);
        }

        (await VerifyAsync("-5")).Outcome.Should().Be(VerificationOutcome.Expired);
        var live = await VerifyAsync("3600");
        live.Outcome.Should().Be(VerificationOutcome.CouldNotVerify);
        live.Message.Should().Contain(respelled).And.Contain(CanonicalIri.RequirementMessage);
        (await Verifier().VerifyCapabilityChainDetailedAsync(third)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Fact(DisplayName = "The root id that a chain lists is checked before the root resolver is asked for it")]
    public async Task RespelledRootId_IsNotSentToTheResolver()
    {
        const string respelled = "HTTPS://proof-expiry.example/root";
        var (_, parent, _, _) = await LinkAsync();
        var child = await _caps.DelegateCapabilityAsync(parent, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var altered = CapabilityJson.Edit(child, node =>
        {
            var chain = node["proof"]!["capabilityChain"]!.AsArray();
            chain[0] = respelled;
            chain[1]!["parentCapability"] = respelled;
            chain[1]!["proof"]!["capabilityChain"]![0] = respelled;
        });
        var roots = new RecordingRootResolver(_did);
        var verifier = new VerificationService(_did, new RevocationService(new InMemoryRevocationStore()),
            new InMemoryNonceStore(), relationshipResolver: _did, rootResolver: roots);

        (await verifier.VerifyCapabilityChainDetailedAsync(altered)).IsValid.Should().BeFalse();
        roots.Asked.Should().BeEmpty();

        (await verifier.VerifyCapabilityChainDetailedAsync(child)).Outcome.Should().Be(VerificationOutcome.Valid);
        roots.Asked.Should().NotBeEmpty();
    }

    private sealed class RecordingRootResolver(IRootCapabilityResolver inner) : IRootCapabilityResolver
    {
        public List<string> Asked { get; } = [];

        public Task<Capability?> ResolveRootAsync(string rootCapabilityId)
        {
            Asked.Add(rootCapabilityId);
            return inner.ResolveRootAsync(rootCapabilityId);
        }
    }

    // System.Text.Json accepts these bytes when it parses, and throws when the string is read.
    [Theory(DisplayName = "A junk proof whose expires is not valid UTF-8 does not veto a valid one")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnreadableExpires_DoesNotVetoAValidOne(bool junkFirst)
    {
        const string marker = "MARKER";
        var (link, _, _, holder) = await CoSignedAsync(marker, junkFirst);
        var bytes = Encoding.UTF8.GetBytes(CapabilityJson.Serialize(link));
        var at = bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(marker));
        bytes.AsSpan(at, marker.Length).Fill(0xFF);
        var unreadable = JsonSerializer.Deserialize<Capability>(bytes, ZcapJsonOptions.Default)!;

        (await OutcomesAsync(Verifier(), unreadable, holder)).Should().AllBeEquivalentTo(VerificationOutcome.Valid);

        unreadable.Proof = ProofSet.FromSingle(unreadable.Proof!.Values.ElementAt(junkFirst ? 0 : 1));
        (await Verifier().VerifyCapabilityChainDetailedAsync(unreadable)).Outcome.Should().Be(VerificationOutcome.InvalidProofTime);
    }

    // A controller's DID document may come from a slow host, which the holder can choose.
    [Theory(DisplayName = "A date that passes while a key is resolved is noticed")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExpiresPassingDuringResolution_IsNoticed(bool leafSignerIsSlow)
    {
        var (root, parent, owner, middle) = await LinkAsync();
        var holder = _did.GenerateDidKey();
        var slow = new FaultingKeyResolver<InMemoryDidProvider>(_did);

        foreach (var expected in new[] { VerificationOutcome.Valid, VerificationOutcome.Expired })
        {
            var expiresAt = DateTime.UtcNow.AddSeconds(expected == VerificationOutcome.Valid ? 3600 : 2);
            var dated = await WithProofsAsync(parent, (owner, [root.Id], ZcapTimestamps.Format(expiresAt)));
            var leaf = await _caps.DelegateCapabilityAsync(
                dated, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1), signerDid: middle);
            var signer = leafSignerIsSlow ? middle : owner;
            slow.KeyLookups.Clear();
            slow.Failures[signer] = async () =>
            {
                if (expected == VerificationOutcome.Expired && expiresAt - DateTime.UtcNow is { Ticks: > 0 } left)
                    await Task.Delay(left + TimeSpan.FromMilliseconds(50));
                return await _did.ResolvePublicKeyAsync(signer);
            };

            // Each check of its own, because the wait for one uses up the date for the next.
            var chain = Verifier(slow).VerifyCapabilityChainDetailedAsync(leaf);
            var standalone = Verifier(slow).VerifyCapabilityProofDetailedAsync(leaf);
            (await chain).Outcome.Should().Be(expected);
            (await standalone).Outcome.Should().Be(expected);
            slow.KeyLookups.Where(method => method.StartsWith(signer, StringComparison.Ordinal)).Should().HaveCount(2,
                "the date had not passed when the checks started");
        }
    }

    // ─────────────────── when an invocation's own date is read ───────────────────

    /// <summary>The same invocation in both formats, with this <c>expires</c> on its proof.</summary>
    private async Task<(Invocation Envelope, JsonObject Document)> InvocationsAsync(Capability capability, string holder, string expires)
    {
        var envelope = _caps.CreateInvocation(capability, "read");
        envelope.Proof = await _signing.SignInvocationAsync(envelope, holder);
        await ProofMemberSigner.ResignAsync(_did, envelope, holder, "expires", Expires(expires));
        var document = await _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(capability), "read", capability.InvocationTarget, holder);
        await ProofMemberSigner.ResignAsync(_did, document, holder, "expires", Expires(expires));
        return (envelope, document);
    }

    /// <summary>Resolves honestly, records every lookup, and waits before the chosen ones.</summary>
    private sealed class SlowResolver(InMemoryDidProvider inner, Func<string, Task>? wait = null)
        : IDidResolver, IVerificationRelationshipResolver, IRootCapabilityResolver
    {
        public ConcurrentQueue<string> Lookups { get; } = new();

        private async Task LookUpAsync(string lookup)
        {
            Lookups.Enqueue(lookup);
            if (wait is not null)
                await wait(lookup);
        }

        public async Task<ResolvedKey> ResolvePublicKeyAsync(string didOrVerificationMethod)
        {
            await LookUpAsync($"key {didOrVerificationMethod.Split('#')[0]}");
            return await inner.ResolvePublicKeyAsync(didOrVerificationMethod);
        }

        public Task<string> GetVerificationMethodAsync(string did) => inner.GetVerificationMethodAsync(did);

        public async Task<VerificationRelationshipAuthorizationResult> IsAuthorizedForRelationshipAsync(
            string controllerDid, string verificationMethodDidUrl, VerificationRelationship relationship, CancellationToken ct = default)
        {
            await LookUpAsync($"controller {controllerDid}");
            return await inner.IsAuthorizedForRelationshipAsync(controllerDid, verificationMethodDidUrl, relationship, ct);
        }

        public async Task<Capability?> ResolveRootAsync(string rootCapabilityId)
        {
            await LookUpAsync($"root {rootCapabilityId}");
            return await inner.ResolveRootAsync(rootCapabilityId);
        }
    }

    public enum SlowLookup { Root, DelegatorKey, DelegatorController, InvokerKey, InvokerController }

    // The holder chooses the host of their own DID document, and the delegator of theirs.
    [Theory(DisplayName = "An invocation whose date passes during a lookup is StaleProof in both formats and keeps its nonce")]
    [InlineData(SlowLookup.Root)]
    [InlineData(SlowLookup.DelegatorKey)]
    [InlineData(SlowLookup.DelegatorController)]
    [InlineData(SlowLookup.InvokerKey)]
    [InlineData(SlowLookup.InvokerController)]
    public async Task InvocationExpiresPassingDuringLookup_KeepsTheNonce(SlowLookup slow)
    {
        var (root, link, owner, holder) = await LinkAsync();
        var lookup = slow switch
        {
            SlowLookup.Root => $"root {root.Id}",
            SlowLookup.DelegatorKey => $"key {owner}",
            SlowLookup.DelegatorController => $"controller {owner}",
            SlowLookup.InvokerKey => $"key {holder}",
            _ => $"controller {holder}",
        };

        // In date, the same lookup is slow too, but the date does not pass.
        foreach (var passes in new[] { false, true })
        {
            (VerificationOutcome Outcome, bool ReachedInDate, bool NonceUsed)[] results;
            var margin = TimeSpan.FromSeconds(2);
            do
            {
                var expiresAt = DateTime.UtcNow + (passes ? margin : TimeSpan.FromHours(1));
                var (envelope, document) = await InvocationsAsync(link, holder, ZcapTimestamps.Format(expiresAt));

                // Both start before the date, because the wait for one would use it up for the other.
                results = await Task.WhenAll(
                    VerifyAsync(verifier => verifier.VerifyInvocationDetailedAsync(envelope, link), envelope.Id, expiresAt),
                    VerifyAsync(verifier => verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", [link.InvocationTarget]),
                        document["id"]!.GetValue<string>(), expiresAt));
                margin *= 2;
            }
            // On a loaded machine the date can pass before the lookup starts, which would test the early read instead.
            while (results.Any(result => !result.ReachedInDate) && margin < TimeSpan.FromSeconds(60));

            foreach (var (outcome, reachedInDate, nonceUsed) in results)
            {
                reachedInDate.Should().BeTrue("the date had not passed when the slow lookup started");
                outcome.Should().Be(passes ? VerificationOutcome.StaleProof : VerificationOutcome.Valid);
                nonceUsed.Should().Be(!passes);
            }

            async Task<(VerificationOutcome Outcome, bool ReachedInDate, bool NonceUsed)> VerifyAsync(
                Func<VerificationService, Task<VerificationResult>> verify, string nonce, DateTime expiresAt)
            {
                var reachedInDate = false;
                var resolver = new SlowResolver(_did, async asked =>
                {
                    var left = expiresAt - DateTime.UtcNow;
                    if (asked != lookup || left <= TimeSpan.Zero)
                        return;
                    reachedInDate = true;
                    await Task.Delay(passes ? left + TimeSpan.FromMilliseconds(50) : TimeSpan.FromMilliseconds(100));
                });
                var nonces = new InMemoryNonceStore();
                var result = await verify(new VerificationService(resolver, new RevocationService(new InMemoryRevocationStore()),
                    nonces, relationshipResolver: resolver, rootResolver: resolver));
                return (result.Outcome, reachedInDate, await nonces.TryMarkAsUsedAsync(nonce));
            }
        }
    }

    [Theory(DisplayName = "An invocation that has already expired costs no lookup in either format and keeps its nonce")]
    [InlineData("3600", VerificationOutcome.Valid)]
    [InlineData("-5", VerificationOutcome.StaleProof)]
    [InlineData(Garbage, VerificationOutcome.StaleProof)]
    public async Task ExpiredInvocation_CostsNoLookup(string expires, VerificationOutcome expected)
    {
        var (_, link, _, holder) = await LinkAsync();
        var (envelope, document) = await InvocationsAsync(link, holder, expires);
        var valid = expected == VerificationOutcome.Valid;

        foreach (var isEnvelope in new[] { true, false })
        {
            var resolver = new SlowResolver(_did);
            var nonces = new InMemoryNonceStore();
            var verifier = new VerificationService(resolver, new RevocationService(new InMemoryRevocationStore()),
                nonces, relationshipResolver: resolver, rootResolver: resolver);

            var result = isEnvelope
                ? await verifier.VerifyInvocationDetailedAsync(envelope, link)
                : await verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", [link.InvocationTarget]);

            result.Outcome.Should().Be(expected);
            resolver.Lookups.Any().Should().Be(valid);
            (await nonces.TryMarkAsUsedAsync(isEnvelope ? envelope.Id : document["id"]!.GetValue<string>())).Should().Be(valid);
        }
    }

    [Fact(DisplayName = "An expired proof with another purpose is reported as malformed in both formats")]
    public async Task ExpiredProofWithAnotherPurpose_IsMalformed()
    {
        var (_, link, _, holder) = await LinkAsync();
        var (envelope, document) = await InvocationsAsync(link, holder, "-5");
        envelope.Proof!.ProofPurpose = Proof.CapabilityDelegationPurpose;
        document["proof"]!["proofPurpose"] = Proof.CapabilityDelegationPurpose;

        (await Verifier().VerifyInvocationDetailedAsync(envelope, link)).Outcome.Should().Be(VerificationOutcome.MalformedCapability);
        (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", [link.InvocationTarget]))
            .Outcome.Should().Be(VerificationOutcome.MalformedCapability);
    }

    // ─────────────────── failing key lookups (#179) ───────────────────

    [Theory(DisplayName = "An expired proof does not hide that another proof's key lookup failed")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExpiredBesideFailedLookup_IsCouldNotVerify(bool expiredFirst)
    {
        var (link, _, live, holder) = await CoSignedAsync("-5", expiredFirst);
        var keys = new FaultingKeyResolver<InMemoryDidProvider>(_did);
        keys.Fail(live, new HttpRequestException("down"));

        (await OutcomesAsync(Verifier(keys), Wire(link), holder)).Should().AllBeEquivalentTo(VerificationOutcome.CouldNotVerify);

        keys.Failures.Clear();
        (await OutcomesAsync(Verifier(keys), Wire(link), holder)).Should().AllBeEquivalentTo(VerificationOutcome.Valid);
    }

    [Theory(DisplayName = "The key of an expired proof is never looked up")]
    [InlineData("-5", true, VerificationOutcome.Expired)]
    [InlineData("-5", false, VerificationOutcome.Expired)]
    [InlineData(Garbage, true, VerificationOutcome.InvalidProofTime)]
    [InlineData(Garbage, false, VerificationOutcome.InvalidProofTime)]
    public async Task ExpiredProof_CostsNoKeyLookup(string expires, bool expiredFirst, VerificationOutcome alone)
    {
        var (link, expired, _, holder) = await CoSignedAsync(expires, expiredFirst);
        var keys = new FaultingKeyResolver<InMemoryDidProvider>(_did);
        keys.TimeOut(expired);

        (await OutcomesAsync(Verifier(keys), Wire(link), holder)).Should().AllBeEquivalentTo(VerificationOutcome.Valid);

        link.Proof = ProofSet.FromSingle(link.Proof!.Values.ElementAt(expiredFirst ? 0 : 1));
        (await OutcomesAsync(Verifier(keys), Wire(link), holder)).Should().AllBeEquivalentTo(alone);
        keys.KeyLookups.Should().NotContain(method => method.StartsWith(expired, StringComparison.Ordinal));
    }

    [Theory(DisplayName = "Revoked is reported before a failed lookup, and both before an expired proof, in every order")]
    [InlineData(0, 1, 2)]
    [InlineData(0, 2, 1)]
    [InlineData(1, 0, 2)]
    [InlineData(1, 2, 0)]
    [InlineData(2, 0, 1)]
    [InlineData(2, 1, 0)]
    public async Task Outcomes_RevokedThenFaultThenExpired(params int[] order)
    {
        var signers = Enumerable.Range(0, 3).Select(_ => _did.GenerateDidKey()).ToArray();
        var (expired, unreachable, revoked) = (signers[0], signers[1], signers[2]);
        var holder = _did.GenerateDidKey();
        var root = _did.RegisterRoot(await _caps.CreateRootCapabilityAsync(signers, $"https://proof-expiry.example/{++_targets}"));
        var link = await _caps.DelegateCapabilityAsync(
            root, holder, new[] { "read" }, DateTime.UtcNow.AddDays(1), signerDid: expired);
        link = await WithProofsAsync(link, order.Select(i => (signers[i], new object[] { root.Id }, i == 0 ? "-5" : null)).ToArray());
        var keys = new FaultingKeyResolver<InMemoryDidProvider>(_did);
        keys.Fail(unreachable, new HttpRequestException("down"));
        var revocations = new RevocationService(new InMemoryRevocationStore());
        await revocations.RevokeAsync(new RevocationRequest
        {
            CapabilityId = link.Id, Scope = RevocationScope.Delegated(revoked), RevokedBy = revoked,
        });

        Capability Without(string? signer)
        {
            var copy = Wire(link);
            copy.Proof = ProofSet.FromValues(copy.Proof!.Values
                .Where(proof => signer is null || !proof.VerificationMethod.StartsWith(signer, StringComparison.Ordinal)).ToArray());
            return copy;
        }

        var verifier = Verifier(keys, revocations);
        (await OutcomesAsync(verifier, Without(null), holder)).Should().AllBeEquivalentTo(VerificationOutcome.Revoked);
        (await OutcomesAsync(verifier, Without(unreachable), holder)).Should().AllBeEquivalentTo(VerificationOutcome.Revoked);
        (await OutcomesAsync(verifier, Without(revoked), holder)).Should().AllBeEquivalentTo(VerificationOutcome.CouldNotVerify);
    }

    // ─────────────────── revocation ───────────────────

    [Theory(DisplayName = "A co-signer's expired proof offers no route around a revoked parent")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExpiredCoSignerProof_CannotHideARevokedParent(bool expiringFirst)
    {
        var (parent, expiring, other, _) = await CoSignedAsync("-5", expiringFirst);
        var child = await _caps.DelegateCapabilityAsync(parent, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var verifier = Verifier();
        (await verifier.VerifyCapabilityChainDetailedAsync(Wire(child))).Outcome.Should().Be(VerificationOutcome.Valid);
        (await verifier.VerifyCapabilityProofDetailedAsync(Wire(child))).Outcome.Should().Be(VerificationOutcome.Valid);

        // Revoked from a copy carrying only the other co-signer's proof, so only that scope is recorded.
        var oneProof = Wire(parent);
        oneProof.Proof = ProofSet.FromSingle(oneProof.Proof!.Values.Single(proof => proof.VerificationMethod.StartsWith(other, StringComparison.Ordinal)));
        var request = await _signing.SignRevocationAsync(parent.Id, other, parent.InvocationTarget);
        (await verifier.RevokeCapabilityAsync(oneProof, request)).Should().BeTrue();
        (await verifier.IsCapabilityRevokedAsync(parent.Id, RevocationScope.Delegated(expiring))).Should().BeFalse();

        (await verifier.VerifyCapabilityChainDetailedAsync(Wire(child))).Outcome.Should().Be(VerificationOutcome.Revoked);
        (await verifier.VerifyCapabilityProofDetailedAsync(Wire(child))).Outcome.Should().Be(VerificationOutcome.Revoked);
    }

    [Theory(DisplayName = "Revoking a full copy records the co-signer whose proof has expired or is malformed")]
    [InlineData("-5", true)]
    [InlineData("-5", false)]
    [InlineData(Garbage, true)]
    [InlineData(Garbage, false)]
    public async Task Revocation_FromAFullCopy_RecordsTheExpiredCoSigner(string expires, bool expiringFirst)
    {
        var (link, expiring, other, _) = await CoSignedAsync(expires, expiringFirst);
        var verifier = Verifier();

        (await verifier.RevokeCapabilityAsync(Wire(link), await _signing.SignRevocationAsync(link.Id, other, link.InvocationTarget)))
            .Should().BeTrue();

        (await verifier.IsCapabilityRevokedAsync(link.Id, RevocationScope.Delegated(other))).Should().BeTrue();
        (await verifier.IsCapabilityRevokedAsync(link.Id, RevocationScope.Delegated(expiring))).Should().BeTrue(
            "a verifier with a slower clock, or a 6.x one sharing the store, still accepts that proof");
    }

    [Fact(DisplayName = "An expired co-signer past the search limit is recorded too")]
    public async Task Revocation_RecordsAnExpiredCoSigner_PastTheLimit()
    {
        var (link, expiring, other, _) = await CoSignedAsync("-5", expiringFirst: false);
        var (valid, lapsed) = (link.Proof!.Values[0], link.Proof.Values[1]);
        var junk = Wire(link).Proof!.Values[0];
        junk.ProofValue = "z" + new string('1', 64);
        link.Proof = ProofSet.FromValues(
            Enumerable.Repeat(junk, VerificationService.MaxChainCandidates).Prepend(valid).Append(lapsed).ToArray());
        var verifier = Verifier();

        (await verifier.RevokeCapabilityAsync(Wire(link), await _signing.SignRevocationAsync(link.Id, other, link.InvocationTarget)))
            .Should().BeTrue();

        (await verifier.IsCapabilityRevokedAsync(link.Id, RevocationScope.Delegated(expiring))).Should().BeTrue();
    }

    [Theory(DisplayName = "A delegation whose proof has expired or is malformed can still be revoked")]
    [InlineData("-5")]
    [InlineData(Garbage)]
    public async Task ExpiredOrMalformedDelegation_StaysRevocable(string expires)
    {
        var (_, link, owner, _) = await LinkAsync();
        await ProofMemberSigner.ResignAsync(_did, link, owner, "expires", Expires(expires));
        var child = await _caps.DelegateCapabilityAsync(link, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var verifier = Verifier();

        foreach (var capability in new[] { Wire(child), Wire(link) })
            (await verifier.RevokeCapabilityAsync(capability, await _signing.SignRevocationAsync(capability.Id, owner, capability.InvocationTarget)))
                .Should().BeTrue();

        (await verifier.IsCapabilityRevokedAsync(link.Id, RevocationScope.Delegated(owner))).Should().BeTrue();
    }

    // Two copies of one parent, each with its own controller, so the two proofs name different chains.
    // The call reports no success, because the capability still verifies on the other chain.
    [Theory(DisplayName = "The signer of an expired proof can revoke it beside a valid proof on another chain")]
    [InlineData("-5")]
    [InlineData(Garbage)]
    public async Task ExpiredProof_StaysRevocable_BesideAValidOneOnAnotherChain(string expires)
    {
        var (root, first, owner, lapsedSigner) = await LinkAsync();
        var liveSigner = _did.GenerateDidKey();
        var second = Wire(first);
        second.Controller = liveSigner;
        second.Proof = ProofSet.FromSingle(await _signing.SignCapabilityAsync(
            second, owner, Proof.CapabilityDelegationPurpose, new object[] { root.Id }));
        var leaf = await _caps.DelegateCapabilityAsync(first, _did.GenerateDidKey(), new[] { "read" }, DateTime.UtcNow.AddDays(1));
        var lapsed = leaf.Proof!.Primary;
        await ProofMemberSigner.ResignAsync(_did, leaf, lapsedSigner, "expires", Expires(expires), lapsed);
        var live = await _signing.SignCapabilityAsync(
            leaf, liveSigner, Proof.CapabilityDelegationPurpose, new object[] { root.Id, second });
        leaf.Proof = ProofSet.FromValues(new[] { lapsed, live });
        var verifier = Verifier();
        (await verifier.VerifyCapabilityChainDetailedAsync(Wire(leaf))).Outcome.Should().Be(VerificationOutcome.Valid);

        (await verifier.RevokeCapabilityAsync(Wire(leaf), await _signing.SignRevocationAsync(leaf.Id, lapsedSigner, leaf.InvocationTarget)))
            .Should().BeFalse();

        (await verifier.IsCapabilityRevokedAsync(leaf.Id, RevocationScope.Delegated(lapsedSigner))).Should().BeTrue();
        (await verifier.IsCapabilityRevokedAsync(leaf.Id, RevocationScope.Delegated(liveSigner))).Should().BeFalse();
    }

    [Theory(DisplayName = "A revocation request past its own expires is refused and records nothing")]
    [InlineData("3600", true)]
    [InlineData("-5", false)]
    [InlineData(Garbage, false)]
    public async Task RevocationRequest_SignedExpires_IsEnforced(string expires, bool accepted)
    {
        var (_, link, owner, _) = await LinkAsync();
        var request = await _signing.SignRevocationAsync(link.Id, owner, link.InvocationTarget);
        await ProofMemberSigner.ResignAsync(_did, request, owner, "expires", Expires(expires));
        var verifier = Verifier();

        (await verifier.RevokeCapabilityAsync(link, request)).Should().Be(accepted);

        (await verifier.IsCapabilityRevokedAsync(link.Id, RevocationScope.Delegated(owner))).Should().Be(accepted);
    }

    // ─────────────────── the member is signed ───────────────────

    [Theory(DisplayName = "A holder cannot remove or postpone a signed expires")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SignedExpires_CannotBeEditedAway(bool remove)
    {
        var (_, link, owner, holder) = await LinkAsync();
        await ProofMemberSigner.ResignAsync(_did, link, owner, "expires", Expires("-5"));
        var (_, sound, _, soundHolder) = await LinkAsync();
        var envelope = _caps.CreateInvocation(sound, "read");
        envelope.Proof = await _signing.SignInvocationAsync(envelope, soundHolder);
        await ProofMemberSigner.ResignAsync(_did, envelope, soundHolder, "expires", Expires("-5"));
        var document = await _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(sound), "read", sound.InvocationTarget, soundHolder);
        await ProofMemberSigner.ResignAsync(_did, document, soundHolder, "expires", Expires("-5"));

        foreach (var members in new[] { link.Proof!.Primary.AdditionalProperties!, envelope.Proof.AdditionalProperties! })
        {
            if (remove) members.Remove("expires");
            else members["expires"] = Expires("3600");
        }
        if (remove) document["proof"]!.AsObject().Remove("expires");
        else document["proof"]!["expires"] = "2099-01-01T00:00:00Z";

        (await Verifier().VerifyCapabilityChainDetailedAsync(link)).Outcome.Should().Be(VerificationOutcome.InvalidSignature);
        (await Verifier().VerifyInvocationDetailedAsync(envelope, sound)).Outcome.Should().Be(VerificationOutcome.InvalidSignature);
        (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", new[] { sound.InvocationTarget }))
            .Outcome.Should().Be(VerificationOutcome.InvalidSignature);
    }
}

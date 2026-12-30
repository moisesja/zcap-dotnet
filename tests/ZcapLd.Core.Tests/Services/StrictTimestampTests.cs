using System.Globalization;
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
/// A signed date that is not an <c>xsd:dateTime</c> never authorizes (#185). <c>expires: "23:59:59"</c> meant
/// today at every check, so the capability never expired, and a time-only <c>created</c> looked fresh again
/// each day, after its nonce had left the store. Every document here is validly signed over the date it
/// carries, so only the date can cause the refusal. A capability whose <c>expires</c> cannot be read stays
/// revocable.
/// </summary>
public class StrictTimestampTests
{
    private const string ZcapContext = "https://w3id.org/zcap/v1";
    private const string SuiteContext = "https://w3id.org/security/suites/ed25519-2020/v1";

    private readonly InMemoryDidProvider _did = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;
    private readonly string _owner;
    private readonly string _middle;
    private readonly string _holder;

    public StrictTimestampTests()
    {
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
        (_owner, _middle, _holder) = (_did.GenerateDidKey(), _did.GenerateDidKey(), _did.GenerateDidKey());
    }

    /// <summary>
    /// Values that <c>DateTimeOffset</c> reads as some date, then values it does not read. The past ones matter
    /// on the standalone path: a parser that merely stops reading them turns <c>Expired</c> into <c>Valid</c>
    /// there.
    /// </summary>
    public static TheoryData<string> UnreadableDates => new()
    {
        "23:59:59", "23:59:59Z", "11:59 PM", "Dec 31", "12/31/2099", "Thursday, 31 December 2099",
        "2099-12-31", "2099-12-31 00:00:00Z", "2099-12-31T00:00Z", "2099-12-31T00:00:00+0000",
        "2099-12-31t00:00:00z", " 2099-12-31T00:00:00Z",
        "12/31/2020", "2020-12-31", "00:00:00",
        "garbage", "",
    };

    // --- the capability's expires ---

    [Theory]
    [MemberData(nameof(UnreadableDates))]
    public async Task UnreadableExpires_IsMalformedOnEveryPath(string expires)
    {
        var root = await RootAsync();

        (await OutcomesAsync(await DelegateAsync(root, _owner, _holder, InOneDay()), _holder))
            .Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid, "control: only the date differs");
        (await OutcomesAsync(await DelegateAsync(root, _owner, _holder, expires), _holder))
            .Should().OnlyContain(entry => entry.Value == VerificationOutcome.MalformedCapability);
    }

    [Theory]
    [MemberData(nameof(UnreadableDates))]
    public async Task UnreadableExpires_OnAnEmbeddedAncestor_IsMalformedOnEveryPath(string expires)
    {
        var root = await RootAsync();
        var good = await DelegateAsync(root, _owner, _middle, InOneDay());
        var bad = await DelegateAsync(root, _owner, _middle, expires);
        var leafExpires = ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(30));

        (await OutcomesAsync(await DelegateAsync(good, _middle, _holder, leafExpires), _holder))
            .Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid, "control: only the ancestor's date differs");
        (await OutcomesAsync(await DelegateAsync(bad, _middle, _holder, leafExpires), _holder))
            .Should().OnlyContain(entry => entry.Value == VerificationOutcome.MalformedCapability);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MissingExpires_IsMalformedOnEveryPath(bool onAncestor)
    {
        // The standalone path has no other check that notices a missing date.
        var root = await RootAsync();
        var capability = onAncestor
            ? await DelegateAsync(await DelegateAsync(root, _owner, _middle, expires: null), _middle, _holder, InOneDay())
            : await DelegateAsync(root, _owner, _holder, expires: null);

        (await OutcomesAsync(capability, _holder))
            .Should().OnlyContain(entry => entry.Value == VerificationOutcome.MalformedCapability);
    }

    [Theory]
    [InlineData("23:59:59", true)]
    [InlineData("23:59:59", false)]
    [InlineData("garbage", true)]
    [InlineData(null, true)]
    [InlineData(null, false)]
    public async Task UnreadableExpires_OnOneCopyOfTheParent_DoesNotDecideForTheOther(string? expires, bool badFirst)
    {
        // A holder can present the leaf with one proof per copy of its parent. Each copy is signed by another
        // controller of the root, so a revocation of the readable one does not cover the other.
        var coOwner = _did.GenerateDidKey();
        var root = await RootAsync(_owner, coOwner);
        var good = await DelegateAsync(root, _owner, _middle, InOneDay());
        var bad = CapabilityJson.Parse(CapabilityJson.Serialize(good));
        bad.Expires = expires;
        bad.Proof = await SignDelegationAsync(bad, root, coOwner, Now());
        var leaf = await DelegateAsync(good, _middle, _holder, ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(30)));
        var overBad = await SignDelegationAsync(leaf, bad, _middle, Now());

        leaf.Proof = ProofSet.FromValues(badFirst ? [overBad, leaf.Proof!.Primary] : [leaf.Proof!.Primary, overBad]);
        (await OutcomesAsync(leaf, _holder)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);

        // The unreadable copy is no unrevoked route around that revocation, which is reported over its failure (#179).
        var revocations = new RevocationService(new InMemoryRevocationStore());
        var verifier = Verifier(revocations: revocations);
        (await verifier.RevokeCapabilityAsync(good, await RequestAsync(good, _owner))).Should().BeTrue();
        (await verifier.VerifyCapabilityChainDetailedAsync(leaf)).Outcome.Should().Be(VerificationOutcome.Revoked);
        (await verifier.VerifyCapabilityProofDetailedAsync(leaf)).Outcome.Should().Be(VerificationOutcome.Revoked);
    }

    [Theory]
    [InlineData("yyyy-MM-ddTHH:mm:ss")]
    [InlineData("yyyy-MM-ddTHH:mm:ssZ")]
    [InlineData("yyyy-MM-ddTHH:mm:ss.fffZ")]
    [InlineData("yyyy-MM-ddTHH:mm:ss.fffffff'89Z'")]
    [InlineData("yyyy-MM-ddTHH:mm:ss'+00:00'")]
    public async Task ReadableForms_StillVerifyOnEveryPath(string format)
    {
        var capability = await DelegateAsync(
            await RootAsync(), _owner, _holder, Stamp(DateTime.UtcNow.AddDays(1), format), Stamp(DateTime.UtcNow, format));

        (await OutcomesAsync(capability, _holder, Stamp(DateTime.UtcNow, format)))
            .Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
        (await Verifier().RevokeCapabilityAsync(
            capability, await RequestAsync(capability, _owner, Stamp(DateTime.UtcNow, format)))).Should().BeTrue();
    }

    // --- revocation ---

    [Theory]
    [InlineData("23:59:59")]
    [InlineData("12/31/2020")]
    [InlineData("2099-12-31")]
    [InlineData("garbage")]
    [InlineData(null)]
    public async Task UnreadableExpires_StaysRevocable(string? expires)
    {
        var bad = await DelegateAsync(await RootAsync(), _owner, _middle, expires);
        var below = await DelegateAsync(bad, _middle, _holder, InOneDay());

        foreach (var capability in new[] { bad, below })
        {
            var revocations = new RevocationService(new InMemoryRevocationStore());
            var verifier = Verifier(revocations: revocations);

            (await verifier.RevokeCapabilityAsync(capability, await RequestAsync(capability, _owner))).Should().BeTrue();

            var record = await revocations.GetRevocationAsync(
                capability.Id, RevocationScope.ForDelegationProof(capability.Proof!.Primary));
            record.Should().NotBeNull();
            record!.ExpiresAt.Should().BeNull(
                "the signed path sets no retention date: another copy of the id may outlive this one");
        }
    }

    [Fact]
    public async Task UnreadableExpires_RevocationRecordsEveryCoSigner()
    {
        var root = await RootAsync(_owner, _middle);
        var capability = await DelegateAsync(root, _owner, _holder, "23:59:59");
        var coSigned = await SignDelegationAsync(capability, root, _middle, Now());
        capability.Proof = ProofSet.FromValues([capability.Proof!.Primary, coSigned]);
        var verifier = Verifier();

        (await verifier.RevokeCapabilityAsync(capability, await RequestAsync(capability, _owner))).Should().BeTrue();

        foreach (var proof in capability.Proof.DelegationProofs())
            (await verifier.IsCapabilityRevokedAsync(capability.Id, RevocationScope.ForDelegationProof(proof)))
                .Should().BeTrue("a holder could otherwise drop the recorded signer's proof");
    }

    // --- a proof's created ---

    [Theory]
    [InlineData("HH:mm:ss")]
    [InlineData("HH:mm:ssZ")]
    [InlineData("MM/dd/yyyy HH:mm:ss")]
    [InlineData("yyyy-MM-dd HH:mm:ssZ")]
    [InlineData("yyyy-MM-ddTHH:mm:ss'+0000'")]
    [InlineData("' 'yyyy-MM-ddTHH:mm:ssZ")]
    [InlineData("'garbage'")]
    public async Task UnreadableCreated_IsRefused(string format)
    {
        // Except for the last, each names the current time, so DateTimeOffset alone reads it as fresh.
        var root = await RootAsync();
        var valid = await DelegateAsync(root, _owner, _holder, InOneDay());
        var created = Stamp(DateTime.UtcNow, format);
        var delegated = await DelegateAsync(root, _owner, _holder, InOneDay(), created);

        (await Verifier().VerifyCapabilityChainDetailedAsync(delegated)).Outcome.Should().Be(VerificationOutcome.InvalidProofTime);
        (await Verifier().VerifyCapabilityProofDetailedAsync(delegated)).Outcome.Should().Be(VerificationOutcome.InvalidProofTime);
        (await EnvelopeAsync(valid, _holder, created)).Should().Be(VerificationOutcome.StaleProof);
        (await DataIntegrityAsync(valid, _holder, created)).Should().Be(VerificationOutcome.StaleProof);
        (await Verifier().RevokeCapabilityAsync(valid, await RequestAsync(valid, _owner, created))).Should().BeFalse();

        // Controls: the same documents with a readable date.
        (await EnvelopeAsync(valid, _holder, Now())).Should().Be(VerificationOutcome.Valid);
        (await DataIntegrityAsync(valid, _holder, Now())).Should().Be(VerificationOutcome.Valid);
        (await Verifier().RevokeCapabilityAsync(valid, await RequestAsync(valid, _owner))).Should().BeTrue();
        (await Verifier().RevokeCapabilityAsync(delegated, await RequestAsync(delegated, _owner)))
            .Should().BeTrue("a delegation whose created cannot be read stays revocable");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnreadableCreated_OnOneCoSignerDoesNotVetoTheOther(bool unreadableFirst)
    {
        var root = await RootAsync(_owner, _middle);
        var capability = await DelegateAsync(root, _owner, _holder, InOneDay(), Stamp(DateTime.UtcNow, "HH:mm:ss"));
        var unreadable = capability.Proof!.Primary;
        var good = await SignDelegationAsync(capability, root, _middle, Now());

        capability.Proof = ProofSet.FromValues(unreadableFirst ? [unreadable, good] : [good, unreadable]);

        (await OutcomesAsync(capability, _holder)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
    }

    [Fact]
    public async Task EmptyCreated_CountsAsMissingOnADelegation()
    {
        var root = await RootAsync();
        var capability = await DelegateAsync(root, _owner, _holder, InOneDay(), created: "");
        capability.Proof!.Primary.Created.Should().BeEmpty("the signature covers the empty string");
        var strict = Verifier(new VerificationPolicy { RequireDelegationProofCreated = true });

        (await OutcomesAsync(capability, _holder)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
        (await strict.VerifyCapabilityChainDetailedAsync(capability)).Outcome.Should().Be(VerificationOutcome.InvalidProofTime);
        (await strict.VerifyCapabilityProofDetailedAsync(capability)).Outcome.Should().Be(VerificationOutcome.InvalidProofTime);

        // An invocation must carry one.
        (await EnvelopeAsync(capability, _holder, created: "")).Should().Be(VerificationOutcome.StaleProof);
        (await DataIntegrityAsync(capability, _holder, created: "")).Should().Be(VerificationOutcome.StaleProof);

        // Control: the policy accepts a delegation with a date.
        (await strict.VerifyCapabilityChainDetailedAsync(await DelegateAsync(root, _owner, _holder, InOneDay())))
            .Outcome.Should().Be(VerificationOutcome.Valid);
    }

    // --- a proof's own expires (#176) ---

    [Theory]
    [MemberData(nameof(UnreadableDates))]
    public async Task UnreadableProofExpires_IsRefused(string expires)
    {
        var root = await RootAsync();
        var valid = await DelegateAsync(root, _owner, _middle, InOneDay());
        var bad = await DelegateAsync(root, _owner, _middle, InOneDay(), proofExpires: expires);
        var below = await DelegateAsync(bad, _middle, _holder, ZcapTimestamps.Format(DateTime.UtcNow.AddMinutes(30)));

        (await OutcomesAsync(bad, _middle)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.InvalidProofTime);
        (await OutcomesAsync(below, _holder)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.InvalidProofTime);
        (await EnvelopeAsync(valid, _middle, Now(), expires)).Should().Be(VerificationOutcome.StaleProof);
        (await DataIntegrityAsync(valid, _middle, Now(), expires)).Should().Be(VerificationOutcome.StaleProof);
        (await Verifier().RevokeCapabilityAsync(valid, await RequestAsync(valid, _owner, proofExpires: expires))).Should().BeFalse();
        (await Verifier().RevokeCapabilityAsync(bad, await RequestAsync(bad, _owner)))
            .Should().BeTrue("a delegation whose proof carries an unreadable date stays revocable");

        // Controls: the same documents with a readable date in that member.
        var good = await DelegateAsync(root, _owner, _middle, InOneDay(), proofExpires: InOneDay());
        (await OutcomesAsync(good, _middle)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
        (await EnvelopeAsync(valid, _middle, Now(), InOneDay())).Should().Be(VerificationOutcome.Valid);
        (await DataIntegrityAsync(valid, _middle, Now(), InOneDay())).Should().Be(VerificationOutcome.Valid);
        (await Verifier().RevokeCapabilityAsync(valid, await RequestAsync(valid, _owner, proofExpires: InOneDay()))).Should().BeTrue();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnreadableProofExpires_OnOneCoSignerDoesNotVetoTheOther(bool unreadableFirst)
    {
        var root = await RootAsync(_owner, _middle);
        var capability = await DelegateAsync(root, _owner, _holder, InOneDay(), proofExpires: "23:59:59");
        var unreadable = capability.Proof!.Primary;
        var good = await SignDelegationAsync(capability, root, _middle, Now());

        capability.Proof = ProofSet.FromValues(unreadableFirst ? [unreadable, good] : [good, unreadable]);

        (await OutcomesAsync(capability, _holder)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
    }

    // --- issuance ---

    [Theory]
    [MemberData(nameof(UnreadableDates))]
    public async Task Issuance_RefusesAnUnreadableExpires(string expires)
    {
        var root = await RootAsync();
        var foreign = await DelegateAsync(root, _owner, _middle, expires);
        var draft = Unsigned(root, _holder, expires);

        await FluentActions.Awaiting(() => _signing.SignCapabilityAsync(draft, _owner, Proof.CapabilityDelegationPurpose, [root.Id]))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("*expires must be an xsd:dateTime*");
        await FluentActions.Awaiting(() => _caps.DelegateCapabilityAsync(foreign, _holder, ["read"]))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("The parent capability's expires*Reissue the parent with such a date.");
        await FluentActions.Awaiting(() => _caps.DelegateCapabilityAsync(foreign, _holder, ["read"], DateTime.UtcNow.AddDays(1)))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("The parent capability's expires*Reissue the parent with such a date.");
        (await _caps.ValidateCapabilityAsync(foreign)).Should().BeFalse();
    }

    [Fact]
    public async Task Issuance_AcceptsAnExpiresAnotherStackWrote()
    {
        var root = await RootAsync();
        var expires = Stamp(DateTime.UtcNow.AddDays(1), "yyyy-MM-ddTHH:mm:ss");
        var foreign = await DelegateAsync(root, _owner, _middle, expires);

        (await _caps.ValidateCapabilityAsync(foreign)).Should().BeTrue();
        var child = await _caps.DelegateCapabilityAsync(foreign, _holder, ["read"]);
        child.Expires.Should().Be(expires, "the parent's string is inherited as written");
        (await OutcomesAsync(child, _holder)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
    }

    [Fact]
    public async Task Issuance_RefusesADelegationWithoutADate()
    {
        var root = await RootAsync();
        var undatedParent = await DelegateAsync(root, _owner, _middle, expires: null);
        var datedParent = await DelegateAsync(root, _owner, _middle, InOneDay());
        var keys = new CountingKeys(_did);
        var signing = new SigningService(keys, keys);
        var caps = new CapabilityService(signing);
        DateTime? inAnHour = DateTime.UtcNow.AddHours(1);

        await FluentActions.Awaiting(() => caps.DelegateCapabilityAsync(root, _holder, ["read"]))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("*root capability has no expires to inherit. Pass expires.");

        // Not a delegation proof, so it marks nothing.
        var otherProof = await ProofAsync("assertionMethod", _owner, Now(), expires: null);
        otherProof.ProofValue = "z";

        // A date on the child does not make up for the parent's. A parentCapability or a delegation proof alone also
        // shows that the parent is no root.
        Capability Without(Action<Capability> remove)
        {
            var copy = CapabilityJson.Parse(CapabilityJson.Serialize(undatedParent));
            remove(copy);
            return copy;
        }
        foreach (var parent in new[]
                 {
                     undatedParent,
                     Without(copy => copy.Proof = null),
                     Without(copy => copy.ParentCapability = null),
                     Without(copy =>
                     {
                         copy.ParentCapability = null;
                         copy.Proof = ProofSet.FromValues([otherProof, copy.Proof!.Primary]);
                     }),
                     Without(copy => copy.ParentCapability = ""),
                 })
            foreach (var expires in new[] { null, inAnHour })
                await FluentActions.Awaiting(() => caps.DelegateCapabilityAsync(parent, _holder, ["read"], expires))
                    .Should().ThrowAsync<CapabilityValidationException>()
                    .WithMessage("The parent capability is delegated but has no expires*Reissue the parent with an expires.");
        await FluentActions.Awaiting(() => signing.SignCapabilityAsync(
                Unsigned(root, _holder, expires: null), _owner, Proof.CapabilityDelegationPurpose, [root.Id]))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("A delegated capability needs an expires*");
        (keys.Lookups, keys.Signatures).Should().Be((0, 0), "the refusal comes before any key is resolved or used");

        // Control: with the same date, a root and a dated parent each give a capability that verifies.
        var dated = await caps.DelegateCapabilityAsync(root, _holder, ["read"], inAnHour);
        keys.Signatures.Should().Be(1);
        (await OutcomesAsync(dated, _holder)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
        (await OutcomesAsync(await caps.DelegateCapabilityAsync(datedParent, _holder, ["read"], inAnHour), _holder))
            .Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
        root.ParentCapability = ""; // As the verifier reads it, a root still.
        root = CapabilityJson.Parse(CapabilityJson.Serialize(root)); // A copy: the trusted root itself has no proof.
        root.Proof = otherProof;
        (await OutcomesAsync(await caps.DelegateCapabilityAsync(root, _holder, ["read"], inAnHour), _holder))
            .Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);

        // A child without a date of its own inherits that one as it was written.
        var child = await caps.DelegateCapabilityAsync(dated, _middle, ["read"]);
        child.Expires.Should().Be(dated.Expires);
        (await OutcomesAsync(child, _middle)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("23:59:59")]
    public async Task Issuance_LeavesTheRestOfTheChainToTheVerifier(string? expires)
    {
        // The parent has one proof per copy of its own parent, and the first copy has no usable date. A child still
        // verifies through the other, so issuance must not decide from one copy.
        var root = await RootAsync();
        var good = await DelegateAsync(root, _owner, _middle, InOneDay());
        var bad = CapabilityJson.Parse(CapabilityJson.Serialize(good));
        bad.Expires = expires;
        bad.Proof = await SignDelegationAsync(bad, root, _owner, Now());
        var parent = await DelegateAsync(good, _middle, _holder, ZcapTimestamps.Format(DateTime.UtcNow.AddHours(2)));
        parent.Proof = ProofSet.FromValues([await SignDelegationAsync(parent, bad, _middle, Now()), parent.Proof!.Primary]);

        var child = await _caps.DelegateCapabilityAsync(parent, _owner, ["read"], DateTime.UtcNow.AddHours(1));

        (await OutcomesAsync(child, _owner)).Should().OnlyContain(entry => entry.Value == VerificationOutcome.Valid);
    }

    [Fact]
    public async Task Issuance_SignsACapabilityWithoutAParentAsBefore()
    {
        var capability = Unsigned(await RootAsync(), _holder, expires: null);
        capability.ParentCapability = null;

        (await _signing.SignCapabilityAsync(capability, _owner, Proof.CapabilityDelegationPurpose)).ProofValue.Should().NotBeEmpty();
    }

    // --- fixture ---

    private sealed class CountingKeys(InMemoryDidProvider inner) : IDidSigner, IDidResolver
    {
        public int Lookups { get; private set; }
        public int Signatures { get; private set; }

        public Task<ResolvedKey> ResolvePublicKeyAsync(string didOrVerificationMethod)
        {
            Lookups++;
            return inner.ResolvePublicKeyAsync(didOrVerificationMethod);
        }

        public Task<string> GetVerificationMethodAsync(string did)
        {
            Lookups++;
            return inner.GetVerificationMethodAsync(did);
        }

        public Task<SignatureResult> SignAsync(string did, byte[] data)
        {
            Signatures++;
            return inner.SignAsync(did, data);
        }
    }

    private static string Stamp(DateTime utc, string format) => utc.ToString(format, CultureInfo.InvariantCulture);
    private static string Now() => ZcapTimestamps.Format(DateTime.UtcNow);
    private static string InOneDay() => ZcapTimestamps.Format(DateTime.UtcNow.AddDays(1));

    private VerificationService Verifier(VerificationPolicy? policy = null, IRevocationService? revocations = null) => new(
        _did, revocations ?? new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore(), policy: policy);

    /// <summary>A registered root with its own target, so that no two roots share an id.</summary>
    private Task<Capability> RootAsync(params string[] controllers) => TestRoots.CreateAndRegisterRootAsync(
        _caps, _did, controllers.Length == 0 ? _owner : controllers, $"https://example.com/{Guid.NewGuid()}");

    /// <summary>The outcome of every path that must refuse a capability with a bad date.</summary>
    private async Task<Dictionary<string, VerificationOutcome>> OutcomesAsync(Capability capability, string invoker, string? created = null)
    {
        var ceiling = Verifier(new VerificationPolicy { EnforceMaxDelegationExpiration = true });
        return new()
        {
            ["chain"] = (await Verifier().VerifyCapabilityChainDetailedAsync(capability)).Outcome,
            ["chain, expiration ceiling"] = (await ceiling.VerifyCapabilityChainDetailedAsync(capability)).Outcome,
            ["standalone proof"] = (await Verifier().VerifyCapabilityProofDetailedAsync(capability)).Outcome,
            ["envelope invocation"] = await EnvelopeAsync(capability, invoker, created ?? Now()),
            ["Data Integrity invocation"] = await DataIntegrityAsync(capability, invoker, created ?? Now()),
        };
    }

    private static Capability Unsigned(Capability parent, string controller, string? expires) => new()
    {
        Context = new object[] { ZcapContext, SuiteContext },
        Id = $"urn:uuid:{Guid.NewGuid()}",
        ParentCapability = parent.Id,
        Controller = controller,
        InvocationTarget = parent.InvocationTarget,
        AllowedAction = ["read"],
        Expires = expires,
    };

    /// <summary>A delegation with these exact strings, as it arrives on the wire.</summary>
    private async Task<Capability> DelegateAsync(
        Capability parent, string signer, string controller, string? expires, string? created = null, string? proofExpires = null)
    {
        var capability = Unsigned(parent, controller, expires);
        capability.Proof = await SignDelegationAsync(capability, parent, signer, created ?? Now(), proofExpires);
        return CapabilityJson.Parse(CapabilityJson.Serialize(capability));
    }

    private async Task<Proof> SignDelegationAsync(
        Capability capability, Capability parent, string signer, string created, string? proofExpires = null)
    {
        var proof = await ProofAsync(Proof.CapabilityDelegationPurpose, signer, created, proofExpires);
        proof.CapabilityChain = parent.Proof is null
            ? [parent.Id]
            : [.. parent.Proof.Primary.CapabilityChain!, parent];
        await ProofMemberSigner.SignAsync(_did, ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability), proof, signer);
        return proof;
    }

    private async Task<VerificationOutcome> EnvelopeAsync(
        Capability capability, string invoker, string created, string? proofExpires = null)
    {
        var invocation = _caps.CreateInvocation(capability, "read");
        invocation.Proof = await SignAsync(invocation, Proof.CapabilityInvocationPurpose, invoker, created, proofExpires);
        return (await Verifier().VerifyInvocationDetailedAsync(invocation, capability)).Outcome;
    }

    private async Task<VerificationOutcome> DataIntegrityAsync(
        Capability capability, string invoker, string created, string? proofExpires = null)
    {
        var document = new JsonObject
        {
            ["@context"] = new JsonArray(ZcapContext, SuiteContext),
            ["id"] = $"urn:uuid:{Guid.NewGuid()}",
            ["type"] = "https://w3id.org/zcap#CapabilityInvocationRequest",
        };
        var proof = await ProofAsync(Proof.CapabilityInvocationPurpose, invoker, created, proofExpires);
        proof.Capability = InvocationCapability.FromCapability(capability);
        proof.CapabilityAction = "read";
        proof.InvocationTarget = capability.InvocationTarget;
        await ProofMemberSigner.SignAsync(_did, document, proof, invoker);
        document["proof"] = JsonSerializer.SerializeToNode(proof, ZcapJsonOptions.Default);
        return (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", capability.InvocationTarget)).Outcome;
    }

    /// <summary>A signed revocation request for <paramref name="capability"/>.</summary>
    private async Task<Invocation> RequestAsync(
        Capability capability, string revoker, string? created = null, string? proofExpires = null)
    {
        var request = new Invocation
        {
            Capability = capability.Id,
            CapabilityAction = Invocation.RevokeAction,
            InvocationTarget = capability.InvocationTarget,
        };
        request.Proof = await SignAsync(request, Proof.CapabilityRevocationPurpose, revoker, created ?? Now(), proofExpires);
        return request;
    }

    private async Task<Proof> SignAsync(
        Invocation invocation, string purpose, string signer, string created, string? proofExpires)
    {
        var proof = await ProofAsync(purpose, signer, created, proofExpires);
        proof.Capability = invocation.Capability;
        proof.CapabilityAction = invocation.CapabilityAction;
        proof.InvocationTarget = invocation.InvocationTarget;
        await ProofMemberSigner.SignAsync(_did, ProofSigningPayloadBuilder.CloneInvocationWithoutProof(invocation), proof, signer);
        return proof;
    }

    private async Task<Proof> ProofAsync(string purpose, string signer, string created, string? expires) => new()
    {
        Type = "Ed25519Signature2020",
        Created = created,
        ProofPurpose = purpose,
        VerificationMethod = await _did.GetVerificationMethodAsync(signer),
        AdditionalProperties = expires is null ? null : new() { ["expires"] = JsonSerializer.SerializeToElement(expires) },
    };
}

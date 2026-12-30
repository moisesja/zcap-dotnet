using System.Text.Json.Nodes;
using FluentAssertions;
using FluentAssertions.Execution;
using NetDid.Core.Model;
using NetDid.Core.Resolution;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// The nonce store must remember a request for as long as the verifier accepts its date
/// (GHSA-hphw-92vh-mr52). Every case runs on all three paths that use a nonce: the envelope invocation, the
/// Data Integrity invocation and the signed revocation.
/// </summary>
public class NonceLifetimeTests
{
    private const string Target = "https://example.com/resource";
    private static readonly TimeSpan Margin = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Slack = TimeSpan.FromMilliseconds(100);

    /// <summary>Real time in which a test must sign and verify once, with room for a busy machine.</summary>
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(4);

    public enum Path { Envelope, DataIntegrity, Revocation }

    private static readonly Path[] AllPaths = Enum.GetValues<Path>();

    // ─────────────────────────── The requested end ───────────────────────────

    public static TheoryData<Path, int> PathsAndDates
    {
        get
        {
            var data = new TheoryData<Path, int>();
            foreach (var path in AllPaths)
            {
                data.Add(path, 50);          // near the furthest accepted future date (60 s)
                data.Add(path, 0);
                data.Add(path, -(300 - 10)); // near the oldest accepted date (300 s)
            }

            return data;
        }
    }

    [Theory(DisplayName = "With the default settings the store still knows a request at the last instant its date is accepted")]
    [MemberData(nameof(PathsAndDates))]
    public async Task DefaultSettings_EntryOutlastsTheDate(Path path, int createdOffsetSeconds)
    {
        var bed = await Bed.CreateAsync();
        var created = Truncate(DateTime.UtcNow.AddSeconds(createdOffsetSeconds));
        var request = await bed.SignAsync(path, created);

        var before = DateTime.UtcNow;
        (await request(bed.NewVerifier())).Should().Be(VerificationOutcome.Valid);
        var after = DateTime.UtcNow;

        var (id, end) = bed.Nonces.Asked.Should().ContainSingle().Subject;
        end!.Value.Kind.Should().Be(DateTimeKind.Utc);
        end.Value.Should().BeOnOrAfter(Later(before, created) + VerificationService.DefaultNonceWindow + Margin)
            .And.BeOnOrBefore(Later(after, created) + VerificationService.DefaultNonceWindow + Margin);

        // What that end means to the bundled store, whose clock may run ahead by up to the margin.
        var lastAccepted = created + VerificationService.DefaultNonceWindow;
        foreach (var ahead in new[] { TimeSpan.Zero, Margin - TimeSpan.FromTicks(1) })
        {
            var clock = new AdjustableTimeProvider();
            var store = new InMemoryNonceStore(clock);
            (await store.TryMarkAsUsedAsync(id, end)).Should().BeFalse();
            clock.Fixed = lastAccepted + ahead;
            (await store.TryMarkAsUsedAsync(id, end)).Should().BeTrue("the date is still accepted, store ahead by {0}", ahead);
        }
    }

    [Theory(DisplayName = "The margin is the clock tolerance, and never less than the default one")]
    [InlineData(0, 60)]
    [InlineData(20, 60)]
    [InlineData(600, 600)]
    public async Task OtherTolerances_LeaveAMargin(int toleranceSeconds, int marginSeconds)
    {
        foreach (var path in AllPaths)
        {
            var bed = await Bed.CreateAsync();
            var created = Truncate(DateTime.UtcNow.AddSeconds(-1));
            var request = await bed.SignAsync(path, created);
            var before = DateTime.UtcNow;
            (await request(bed.NewVerifier(TimeSpan.FromMinutes(2), TimeSpan.FromSeconds(toleranceSeconds))))
                .Should().Be(VerificationOutcome.Valid);
            bed.Nonces.Asked.Should().ContainSingle().Which.End!.Value.Should()
                .BeOnOrAfter(before + TimeSpan.FromMinutes(2) + TimeSpan.FromSeconds(marginSeconds))
                .And.BeOnOrBefore(DateTime.UtcNow + TimeSpan.FromMinutes(2) + TimeSpan.FromSeconds(marginSeconds));
        }
    }

    // ─────────────────────────── Replays ───────────────────────────

    [Fact(DisplayName = "A request signed by a fast clock stays used while its date is accepted")]
    public async Task FastClientClock_CannotBeReplayed()
    {
        var window = TimeSpan.FromSeconds(1);
        await ForEachAsync(AllPaths, async path =>
        {
            var bed = await Bed.CreateAsync();
            var created = DateTime.UtcNow.AddSeconds(20);
            var request = await bed.SignAsync(path, created);
            var verifier = bed.NewVerifier(window);
            var first = await request(verifier);
            // A revoked capability refuses the second request before its nonce is read.
            if (path == Path.Revocation)
                await bed.UndoRevocationAsync();
            await UntilAsync(DateTime.UtcNow + window + Slack);
            var second = await request(verifier);
            return () =>
            {
                first.Should().Be(VerificationOutcome.Valid, "{0}: control", path);
                second.Should().Be(VerificationOutcome.Replayed, "{0}: one window after its use the date is still accepted", path);
            };
        });
    }

    [Fact(DisplayName = "A replay whose lookup outlasts the window is stale and does not reach the nonce store")]
    public async Task SlowLookup_CannotBeReplayed()
    {
        var window = Budget;
        var cases = new[]
        {
            (Path.Envelope, Lookup.SignerKey), (Path.Envelope, Lookup.Controller),
            (Path.DataIntegrity, Lookup.DelegatorKey), (Path.DataIntegrity, Lookup.SignerKey), (Path.DataIntegrity, Lookup.Controller),
            (Path.Revocation, Lookup.SignerKey), (Path.Revocation, Lookup.Controller),
        };
        await ForEachAsync(cases, async scenario =>
        {
            var (path, lookup) = scenario;
            var bed = await Bed.CreateAsync();
            var created = DateTime.UtcNow;
            var request = await bed.SignAsync(path, created);
            var verifier = bed.NewVerifier(window);
            var first = await request(verifier);
            if (path == Path.Revocation)
                await bed.UndoRevocationAsync();

            // The request arrives inside the window. The lookup answers when an entry that ends one window
            // after the first use is gone.
            var answerAt = DateTime.UtcNow + window + Slack;
            bed.Resolver.HoldNext(path, lookup, bed, answerAt);
            var second = await request(verifier);
            var held = bed.Resolver.Held;
            var revoked = await bed.IsRevokedAsync();
            return () =>
            {
                first.Should().Be(VerificationOutcome.Valid, "{0}: control", scenario);
                held.Should().BeTrue("{0}: the date must have been accepted before the lookup", scenario);
                second.Should().Be(VerificationOutcome.StaleProof, "{0}", scenario);
                bed.Nonces.Asked.Should().HaveCount(1, "{0}: only the first use asks the store", scenario);
                revoked.Should().BeFalse("{0}: a stale request must not write", scenario);
            };
        });
    }

    // An envelope's chain is checked before its date, so only the lookups for the request itself are saved there.
    [Fact(DisplayName = "The signer of a request that is too old when it arrives is not looked up")]
    public async Task OldRequest_CostsNoLookupOfItsSigner()
    {
        foreach (var path in AllPaths)
        {
            var bed = await Bed.CreateAsync();
            var tooOld = await bed.SignAsync(path, DateTime.UtcNow - VerificationService.DefaultNonceWindow - Slack);

            (await tooOld(bed.NewVerifier())).Should().Be(VerificationOutcome.StaleProof, "{0}", path);

            var signer = path == Path.Revocation ? bed.Owner : bed.Holder;
            bed.Resolver.Asked.Should().NotContain(did => did.StartsWith(signer), "{0}", path);
            if (path != Path.Envelope)
                bed.Resolver.Asked.Should().BeEmpty("{0}", path);
            bed.Nonces.Asked.Should().BeEmpty("{0}", path);
            (await (await bed.SignAsync(path, DateTime.UtcNow))(bed.NewVerifier())).Should().Be(VerificationOutcome.Valid);
            bed.Resolver.Asked.Should().Contain(did => did.StartsWith(signer), "{0}: control", path);
        }
    }

    [Fact(DisplayName = "A store that answers after the window: an invocation is stale, a recorded revocation is done")]
    public async Task SlowStore_AdmitsNoStaleInvocation_AndKeepsARecordedRevocation()
    {
        await ForEachAsync(AllPaths, async path =>
        {
            var bed = await Bed.CreateAsync();
            var created = DateTime.UtcNow - VerificationService.DefaultNonceWindow + Budget;
            var request = await bed.SignAsync(path, created);
            var answerAt = created + VerificationService.DefaultNonceWindow + Slack;
            if (path == Path.Revocation)
                bed.Revocations.AnswerAt = answerAt;
            else
                bed.Nonces.AnswerAt = answerAt;
            var outcome = await request(bed.NewVerifier());
            var revoked = await bed.IsRevokedAsync();
            return () =>
            {
                bed.Nonces.Asked.Should().HaveCount(1, "{0}: the date was accepted when the store was asked", path);
                if (path != Path.Revocation)
                {
                    outcome.Should().Be(VerificationOutcome.StaleProof, "{0}", path);
                    return;
                }

                outcome.Should().Be(VerificationOutcome.Valid, "the record was written, and the answer must say so");
                revoked.Should().BeTrue();
                bed.Nonces.Asked[0].End!.Value.Should().BeOnOrAfter(answerAt + VerificationService.DefaultNonceWindow + Margin);
            };
        });
    }

    // The accepted exception: records come before the nonce, so a slow store must not turn one into a failure.
    [Theory(DisplayName = "True is no proof of first use: a revocation replay that outlasts the nonce entry is recorded and returns true")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RevocationReplay_ThatOutlastsTheNonceEntry_IsRecordedAndReturnsTrue(bool slowNonceStore)
    {
        var bed = await Bed.CreateAsync();
        var created = DateTime.UtcNow - VerificationService.DefaultNonceWindow + Budget;
        var request = await bed.SignAsync(Path.Revocation, created);
        var verifier = bed.NewVerifier();
        (await request(verifier)).Should().Be(VerificationOutcome.Valid, "control: the first use");
        await bed.UndoRevocationAsync();
        (await request(verifier)).Should().Be(VerificationOutcome.Replayed, "control: a replay without a delay");
        await bed.UndoRevocationAsync();

        // The date is still accepted when the replay arrives. During the slow call it runs out, and then the
        // entry of the first use ends on the store's clock.
        var answerAt = created + VerificationService.DefaultNonceWindow + Slack;
        if (slowNonceStore)
            bed.Nonces.AnswerAt = answerAt;
        else
            bed.Revocations.AnswerAt = answerAt;
        bed.Nonces.ClockAtAnswer = bed.Nonces.Asked[0].End;
        var outcome = await request(verifier);

        outcome.Should().Be(VerificationOutcome.Valid, "the capability is recorded, and the answer says no more than that");
        (await bed.IsRevokedAsync()).Should().BeTrue("the replay wrote the record again");
        DateTime.UtcNow.Should().BeOnOrAfter(answerAt, "control: the date was no longer accepted when the store answered");
        bed.Nonces.Asked.Select(asked => asked.Id).Should().HaveCount(3).And.OnlyContain(id => id == bed.Nonces.Asked[0].Id);
    }

    // ─────────────────────────── Fixture ───────────────────────────

    public enum Lookup { DelegatorKey, SignerKey, Controller }

    private static DateTime Later(DateTime first, DateTime second) => first > second ? first : second;

    /// <summary>The wire form keeps microseconds.</summary>
    private static DateTime Truncate(DateTime value) => new(value.Ticks - value.Ticks % 10, DateTimeKind.Utc);

    private static async Task UntilAsync(DateTime instant)
    {
        while (instant - DateTime.UtcNow is { Ticks: > 0 } left)
            await Task.Delay(left + TimeSpan.FromMilliseconds(1));
    }

    /// <summary>Runs the cases side by side, because they mostly wait, and then reports every failure.</summary>
    private static async Task ForEachAsync<T>(IReadOnlyCollection<T> cases, Func<T, Task<Action>> run)
    {
        var checks = await Task.WhenAll(cases.Select(run));
        using var scope = new AssertionScope();
        foreach (var check in checks)
            check();
    }

    /// <summary>One root, one delegated capability, and stores and lookups that can be made slow.</summary>
    private sealed class Bed
    {
        private readonly InMemoryDidProvider _keys = new();
        private readonly SigningService _signing;
        private readonly CapabilityService _capabilities;
        private Capability _capability = null!;

        private Bed()
        {
            _signing = new SigningService(_keys, _keys);
            _capabilities = new CapabilityService(_signing);
            Resolver = new HeldResolver(_keys);
        }

        public string Owner { get; private set; } = null!;

        public string Holder { get; private set; } = null!;

        public RecordingNonceStore Nonces { get; } = new();

        public SlowRevocationStore Revocations { get; } = new();

        public HeldResolver Resolver { get; }

        public static async Task<Bed> CreateAsync()
        {
            var bed = new Bed();
            bed.Owner = bed._keys.GenerateDidKey();
            bed.Holder = bed._keys.GenerateDidKey();
            var root = await TestRoots.CreateAndRegisterRootAsync(bed._capabilities, bed._keys, bed.Owner, Target);
            bed._capability = await bed._capabilities.DelegateCapabilityAsync(root, bed.Holder, ["read"], DateTime.UtcNow.AddHours(1));
            return bed;
        }

        public VerificationService NewVerifier(TimeSpan? window = null, TimeSpan? tolerance = null)
            => new(Resolver, new RevocationService(Revocations), Nonces, window, relationshipResolver: Resolver,
                rootResolver: _keys, freshnessClockSkew: tolerance);

        /// <summary>
        /// Signs a request and returns how to present it. A revocation has no outcome, so it is Valid when
        /// accepted. Otherwise it is Replayed when it asked the nonce store, else StaleProof.
        /// </summary>
        public async Task<Func<VerificationService, Task<VerificationOutcome>>> SignAsync(Path path, DateTime created)
        {
            switch (path)
            {
                case Path.Envelope:
                    var invocation = _capabilities.CreateInvocation(_capability, "read");
                    invocation.Proof = await _signing.SignInvocationAsync(invocation, Holder, created);
                    return async verifier => (await verifier.VerifyInvocationDetailedAsync(invocation, _capability)).Outcome;
                case Path.DataIntegrity:
                    var document = await _signing.SignCapabilityInvocationAsync(
                        InvocationCapability.FromCapability(_capability), "read", Target, Holder, applicationDocument: null, created);
                    return async verifier => (await verifier.VerifyCapabilityInvocationDetailedAsync(
                        document.DeepClone().AsObject(), "read", Target)).Outcome;
                default:
                    var revocation = await _signing.SignRevocationAsync(
                        _capability.Id, Owner, Target, reason: null, metadata: null, createdOverride: created);
                    return async verifier =>
                    {
                        var asked = Nonces.Asked.Count;
                        if (await verifier.RevokeCapabilityAsync(_capability, revocation))
                            return VerificationOutcome.Valid;
                        return Nonces.Asked.Count > asked ? VerificationOutcome.Replayed : VerificationOutcome.StaleProof;
                    };
            }
        }

        private string RevocationKey => RevocationScope.Delegated(Owner).KeyFor(_capability.Id);

        public async Task<bool> IsRevokedAsync() => (await Revocations.GetAsync([RevocationKey])).Count > 0;

        /// <summary>What an operator does to lift a revocation. A replay would restore it.</summary>
        public async Task UndoRevocationAsync()
        {
            (await IsRevokedAsync()).Should().BeTrue();
            await Revocations.DeleteAsync(RevocationKey);
        }
    }

    private sealed class RecordingNonceStore : INonceStore
    {
        private readonly AdjustableTimeProvider _clock = new();
        private readonly InMemoryNonceStore _inner;
        private readonly List<(string Id, DateTime? End)> _asked = [];

        public RecordingNonceStore() => _inner = new(_clock);

        /// <summary>When set, the store does its work and answers at this time.</summary>
        public DateTime? AnswerAt { get; set; }

        /// <summary>When set, the time on the store's clock when it does its work, for a wait too long for a test.</summary>
        public DateTime? ClockAtAnswer { get; set; }

        public IReadOnlyList<(string Id, DateTime? End)> Asked => _asked;

        public async Task<bool> TryMarkAsUsedAsync(string nonce, DateTime? expiresAt = null, CancellationToken cancellationToken = default)
        {
            _asked.Add((nonce, expiresAt));
            if (AnswerAt is { } instant)
                await UntilAsync(instant);
            _clock.Fixed = ClockAtAnswer;
            return await _inner.TryMarkAsUsedAsync(nonce, expiresAt, cancellationToken);
        }
    }

    private sealed class SlowRevocationStore : IRevocationStore
    {
        private readonly InMemoryRevocationStore _inner = new();

        public DateTime? AnswerAt { get; set; }

        public async Task UpsertAsync(RevocationRecord record, CancellationToken cancellationToken = default)
        {
            if (AnswerAt is { } instant)
                await UntilAsync(instant);
            await _inner.UpsertAsync(record, cancellationToken);
        }

        public Task<IReadOnlyList<RevocationRecord>> GetAsync(IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
            => _inner.GetAsync(keys, cancellationToken);

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => _inner.DeleteAsync(key, cancellationToken);
    }

    /// <summary>Forwards every lookup, and answers one chosen lookup late.</summary>
    private sealed class HeldResolver(InMemoryDidProvider inner) : IDidResolver, IVerificationRelationshipResolver
    {
        private string? _did;
        private bool _key;
        private DateTime _answerAt;

        /// <summary>True once the chosen lookup was asked for before its answer was due.</summary>
        public bool Held { get; private set; }

        /// <summary>The DID or DID URL of each key and controller lookup so far.</summary>
        public List<string> Asked { get; } = [];

        public void HoldNext(Path path, Lookup lookup, Bed bed, DateTime answerAt)
        {
            _did = lookup == Lookup.DelegatorKey || path == Path.Revocation ? bed.Owner : bed.Holder;
            _key = lookup != Lookup.Controller;
            _answerAt = answerAt;
        }

        private async Task HoldAsync(string did, bool key)
        {
            Asked.Add(did);
            if (_did is null || key != _key || !did.StartsWith(_did, StringComparison.Ordinal))
                return;
            _did = null;
            Held = DateTime.UtcNow < _answerAt;
            await UntilAsync(_answerAt);
        }

        public async Task<ResolvedKey> ResolvePublicKeyAsync(string didOrVerificationMethod)
        {
            await HoldAsync(didOrVerificationMethod, key: true);
            return await inner.ResolvePublicKeyAsync(didOrVerificationMethod);
        }

        public Task<string> GetVerificationMethodAsync(string did) => inner.GetVerificationMethodAsync(did);

        public async Task<VerificationRelationshipAuthorizationResult> IsAuthorizedForRelationshipAsync(
            string controllerDid, string verificationMethodDidUrl, VerificationRelationship relationship, CancellationToken ct = default)
        {
            await HoldAsync(controllerDid, key: false);
            return await inner.IsAuthorizedForRelationshipAsync(controllerDid, verificationMethodDidUrl, relationship, ct);
        }
    }
}

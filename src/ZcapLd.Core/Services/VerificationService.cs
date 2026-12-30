using System.Collections.Immutable;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Core.Resolution;
using NetDid.Method.Key;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Services;

/// <summary>
/// Service for verifying ZCAP-LD capabilities and invocations.
/// Implements W3C ZCAP-LD specification verification requirements.
/// Only requires an <see cref="IDidResolver"/> — no private key access needed.
/// </summary>
public class VerificationService : IVerificationService
{
    private readonly IDidResolver _didResolver;
    private readonly IRevocationService _revocationService;
    private readonly INonceStore _nonceStore;

    // Stage C (#108): canonicalization + signature verification delegated to DataProofs' legacy
    // cryptosuites. Suite metadata (proof type, the #68 key-type binding, context URL) comes from the
    // fixed ZcapSuiteCatalog; the canonicalization method is fixed per service instance.
    private readonly LegacyProofCrypto _legacyProofCrypto;

    private readonly TimeSpan _nonceWindow;
    private readonly TimeSpan _freshnessClockSkew;
    private readonly ILogger _logger;
    private readonly IVerificationRelationshipResolver _relationshipResolver;
    private readonly IRootCapabilityResolver? _rootResolver;
    private readonly VerificationPolicy _policy;
    private readonly CaveatTypeRegistry? _caveats;
    private readonly IReadOnlyDictionary<string, ICaveatHandler> _caveatHandlers;
    private const int MaxChainLength = 10; // Per spec: SHOULD limit to 10

    /// <summary>
    /// The most chains the delegation proofs of one capability may name before the search stops. A chain
    /// with one proof per link names exactly one.
    /// </summary>
    internal const int MaxChainCandidates = 16;

    // Long enough for a did:key with a post-quantum key, which has a few thousand characters.
    private const int MaxLoggedNameLength = 4096;
    private const string RootIdPrefix = "urn:zcap:root:";
    private const string ZcapV1Context = ZcapSuiteCatalog.ZcapContextUrl;
    private const string StaleInvocationProofMessage =
        "Invocation proof.created is missing, future-dated beyond clock skew, or older than the replay window, " +
        "or the proof's own expires has passed or is unparseable.";

    /// <summary>
    /// Default age up to which a signed invocation or revocation request is accepted, counted from its
    /// <c>proof.created</c> (Issue #71). Its nonce is kept for longer than that: see
    /// <see cref="INonceStore.TryMarkAsUsedAsync"/>. Configurable per instance via the <c>nonceWindow</c>
    /// constructor parameter. Verifiers that share a nonce store must use the same value.
    /// </summary>
    public static readonly TimeSpan DefaultNonceWindow = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Default tolerance for a signed proof's <c>created</c> time being in the future (clock skew between
    /// signer and verifier) before it is rejected as not-yet-valid (Issue #71). Configurable per instance
    /// via the <c>freshnessClockSkew</c> constructor parameter. The verifier also keeps a nonce for this
    /// much longer than it needs to, or for the configured tolerance when that is larger. The clocks of
    /// verifiers and of a shared nonce store must differ by less than that.
    /// </summary>
    public static readonly TimeSpan DefaultFreshnessClockSkew = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Convenience constructor (RDFC-1.0 canonicalization). Each instance gets its own process-local
    /// <see cref="InMemoryNonceStore"/>, so replay state is NOT shared across
    /// <see cref="VerificationService"/> instances; in a per-request / multi-instance setup supply a
    /// shared <see cref="INonceStore"/> via the full constructor (Issue #62; PR #88 review).
    /// </summary>
    public VerificationService(IDidResolver didResolver)
        : this(didResolver, new RevocationService(new InMemoryRevocationStore()))
    {
    }

    /// <summary>
    /// Convenience constructor with a custom revocation service (RDFC-1.0 canonicalization). Each instance
    /// gets its own process-local <see cref="InMemoryNonceStore"/>; supply a shared
    /// <see cref="INonceStore"/> via the full constructor for multi-instance setups (Issue #62).
    /// </summary>
    public VerificationService(
        IDidResolver didResolver,
        IRevocationService revocationService)
        : this(didResolver, revocationService, new InMemoryNonceStore())
    {
    }

    /// <summary>
    /// Full constructor. The optional <paramref name="logger"/> receives a diagnostic whenever
    /// verification fails closed on an unexpected exception, so operators can tell a
    /// misconfiguration/transient fault apart from an invalid capability (Issue #64); defaults to
    /// <see cref="NullLogger"/>. The optional <paramref name="relationshipResolver"/> performs
    /// controller authorization by resolving the controller's DID document and checking the relevant
    /// verification relationship (<c>capabilityInvocation</c> / <c>capabilityDelegation</c>) —
    /// Issue #65 — resolved in this precedence: the explicit argument; else the supplied
    /// <paramref name="didResolver"/> when it also implements <see cref="IVerificationRelationshipResolver"/>
    /// (<see cref="DidKeyResolver"/> does, and <see cref="CompositeDidResolver"/> routes the check to
    /// the adapter registered for the controller's DID method — Issue #148); else a
    /// <c>did:key</c>-only default that denies every non-<c>did:key</c> controller. Pass the explicit
    /// argument only to override what the resolver self-provides. The optional <paramref name="freshnessClockSkew"/>
    /// tolerates a signed <c>proof.created</c> being up to that far in the future (Issue #71; default
    /// <see cref="DefaultFreshnessClockSkew"/>). The optional <paramref name="policy"/> enables opt-in
    /// verifier-side SHOULD checks (Issue #73; default <see cref="VerificationPolicy.Default"/>).
    /// All proofs are verified under RDFC-1.0 canonicalization (the only canonicalization ZCAP-LD
    /// supports; required for interop with <c>@digitalbazaar/zcap</c>).
    /// <para>
    /// The optional <paramref name="caveats"/> registry enables the caveat extension profile (#157):
    /// capabilities may then carry the registered caveat types, every delegated link must restate and
    /// narrow its parent's caveats, and invocations are allowed only after the matching
    /// <paramref name="caveatHandlers"/> agree. Without a registry any caveat is rejected. Each handler
    /// must name a registered type, at most one handler per type. The registry is frozen.
    /// </para>
    /// </summary>
    public VerificationService(
        IDidResolver didResolver,
        IRevocationService revocationService,
        INonceStore nonceStore,
        TimeSpan? nonceWindow = null,
        ILogger<VerificationService>? logger = null,
        IVerificationRelationshipResolver? relationshipResolver = null,
        IRootCapabilityResolver? rootResolver = null,
        TimeSpan? freshnessClockSkew = null,
        VerificationPolicy? policy = null,
        CaveatTypeRegistry? caveats = null,
        IEnumerable<ICaveatHandler>? caveatHandlers = null)
    {
        _didResolver = didResolver ?? throw new ArgumentNullException(nameof(didResolver));
        _revocationService = revocationService ?? throw new ArgumentNullException(nameof(revocationService));
        _nonceStore = nonceStore ?? throw new ArgumentNullException(nameof(nonceStore));
        _nonceWindow = nonceWindow ?? DefaultNonceWindow;
        _freshnessClockSkew = freshnessClockSkew ?? DefaultFreshnessClockSkew;
        _logger = logger ?? NullLogger<VerificationService>.Instance;
        _relationshipResolver = relationshipResolver
            ?? didResolver as IVerificationRelationshipResolver
            ?? CreateDefaultRelationshipResolver();
        // Optional: spec-exact chains reference the root by id only, so the verifier needs a way to
        // obtain it (Issue #50). Resolution order mirrors the relationship resolver above: the explicit
        // argument, else the supplied didResolver if it ALSO implements IRootCapabilityResolver (a
        // resolver that can dereference its own roots self-provides), else null. Null is the secure
        // default — delegated verification then requires an explicit root via the overloads, otherwise
        // it fails closed.
        _rootResolver = rootResolver ?? didResolver as IRootCapabilityResolver;
        _policy = policy ?? VerificationPolicy.Default;
        caveats?.Freeze();
        _caveats = caveats;
        _legacyProofCrypto = new LegacyProofCrypto(caveats);
        _caveatHandlers = CaveatJsonEncoder.Outside(() => IndexCaveatHandlers(caveats, caveatHandlers));
    }

    private static IReadOnlyDictionary<string, ICaveatHandler> IndexCaveatHandlers(
        CaveatTypeRegistry? caveats, IEnumerable<ICaveatHandler>? handlers)
    {
        var index = new Dictionary<string, ICaveatHandler>(StringComparer.Ordinal);
        foreach (var handler in handlers ?? Enumerable.Empty<ICaveatHandler>())
        {
            ArgumentNullException.ThrowIfNull(handler, nameof(handlers));
            if (caveats?.Resolve(handler.CaveatType) is null)
                throw new ArgumentException(
                    $"Caveat handler {handler.GetType().FullName} enforces '{handler.CaveatType}', which is not a registered caveat type.",
                    nameof(handlers));
            if (!index.TryAdd(handler.CaveatType, handler))
                throw new ArgumentException($"More than one caveat handler enforces '{handler.CaveatType}'.", nameof(handlers));
        }

        return index;
    }

    /// <summary>
    /// Default controller-authorization resolver: resolves <c>did:key</c> controller documents
    /// and checks the requested verification relationship. <c>did:key</c> derives the DID from the
    /// key and lists it under every relationship, so this is the correct default for the common
    /// case. Non-<c>did:key</c> controllers require a method-appropriate
    /// <see cref="IVerificationRelationshipResolver"/>: either supplied via the constructor / DI, or
    /// self-provided by the <c>didResolver</c> — a <see cref="CompositeDidResolver"/> routes the check
    /// to the adapter registered for the controller's method (Issue #148).
    /// </summary>
    internal static IVerificationRelationshipResolver CreateDefaultRelationshipResolver() =>
        new DefaultVerificationRelationshipResolver(new DidKeyMethod(new DefaultKeyGenerator()));

    /// <summary>
    /// Logs the cause of a fail-closed verification at a severity chosen by exception type.
    /// Expected, attacker-drivable validation/parse failures — a malformed or unbuildable
    /// capability, a malformed <c>proofValue</c>, malformed wire JSON — log at <see cref="LogLevel.Debug"/>, so a
    /// hostile client posting bad wire data cannot flood the operator's Warning channel and mask a
    /// real misconfiguration. <see cref="LogLevel.Warning"/> is reserved for genuinely unexpected
    /// faults an operator must act on: a missing canonicalizer / crypto-suite registration
    /// (<see cref="CryptographicException"/>), a transient DID-resolution / infrastructure error, or
    /// any non-library exception. Fail-closed is unaffected either way (Issue #64; the structured
    /// invalid-vs-couldn't-check channel remains #70).
    /// <para>
    /// Classification is by exception <i>type</i>, so it is best-effort for third-party
    /// <see cref="IDidResolver"/> implementations: a custom (e.g. network) resolver that throws its own
    /// exception type on an attacker-referenced <c>verificationMethod</c> lands at Warning rather than
    /// Debug. That is the conservative default — an unresolvable method is genuinely ambiguous (attacker
    /// noise vs. a transient resolver outage the operator must see). A key that can never resolve is a
    /// denial, not a fault, and does not reach this method (<see cref="ResolveProofKeyAsync"/>).
    /// </para>
    /// </summary>
    private void LogFailedClosed(Exception ex, string template, params object?[] args)
        => _logger.Log(IsExpectedFailure(ex) ? LogLevel.Debug : LogLevel.Warning, ex, template, args);

    /// <summary>
    /// True for a validation or parse failure, which any client can provoke. A
    /// <see cref="CapabilityValidationException"/> that wraps another exception is judged by that one: a resolver
    /// may report an outage this way (<see cref="IDidResolver.ResolvePublicKeyAsync"/>), and the operator must
    /// hear of it (#179). Nothing else is unwrapped, since a <see cref="JsonException"/> for bad wire data often
    /// carries an <see cref="InvalidOperationException"/>.
    /// </summary>
    private static bool IsExpectedFailure(Exception ex)
    {
        while (ex is CapabilityValidationException { InnerException: { } inner })
            ex = inner;
        return ex is CapabilityValidationException or DelegationException
            or InvocationException or FormatException or JsonException;
    }

    /// <summary>
    /// Which of two faults to report when several proofs of a set fault: the first, unless only the later one
    /// is worth a Warning. Otherwise a junk proof placed in front could keep an outage out of the log (#179).
    /// </summary>
    private static VerificationResult WorseFault(VerificationResult? first, VerificationResult next)
    {
        static bool Warns(VerificationResult result) => result.Fault is { } fault && !IsExpectedFailure(fault);
        return first is null || (!Warns(first) && Warns(next)) ? next : first;
    }

    /// <summary>
    /// Public-boundary choke point for the <c>...DetailedAsync</c> verify methods that closes the
    /// part-B logging gap (Issue #70 / #64): it awaits a verification core and, when the result is a
    /// <i>structurally-valid</i> denial — revoked, expired, bad signature, unauthorized controller,
    /// attenuation, replay, chain-too-long, malformed — logs that reason once before returning.
    /// Previously these branches returned <c>false</c> silently; only the exception path was logged.
    /// Such denials are attacker-drivable, so they log at <see cref="LogLevel.Debug"/> (a hostile client
    /// cannot flood the operator's Warning channel), matching the severity philosophy of
    /// <see cref="LogFailedClosed"/>. A <see cref="VerificationOutcome.CouldNotVerify"/> outcome was
    /// already logged with type-aware severity at the fault site by <see cref="LogFailedClosed"/>, so it
    /// is not logged again here (a caveat whose <see cref="Caveat.Validate"/> throws unexpectedly is not logged at
    /// all, only reported in the message); a successful result is not logged. The exception is a fault in one
    /// delegation proof (<see cref="VerificationResult.Fault"/>), logged here because only the final result
    /// shows whether it mattered: the key lookups of junk proofs cost at most one Warning per call, and none
    /// when another proof decides it (#179). Any exception thrown by the core
    /// (e.g. a null-argument guard) propagates unchanged so the existing throw contract is preserved.
    /// </summary>
    private async Task<VerificationResult> LogDenial(
        Task<VerificationResult> resultTask, string operation, string? id)
    {
        var result = await resultTask;
        if (result.Fault is { } fault)
        {
            LogFailedClosed(fault, "{Operation} failed closed for {SubjectId}", operation, id ?? "(null)");
            return result with { Fault = null, KeyLookupFaulted = false };
        }

        if (!result.IsValid && result.Outcome != VerificationOutcome.CouldNotVerify)
        {
            _logger.LogDebug("{Operation} denied for {SubjectId}: {Outcome} — {Reason}",
                operation, id ?? "(null)", result.Outcome, result.Message);
        }

        return result;
    }

    /// <summary>
    /// True when a <see cref="AuthorizationDecision.ControllerNotResolvable"/> resolution error is an
    /// expected, attacker-drivable outcome (the presented capability's controller DID is malformed,
    /// unknown, or of an unsupported method) rather than an unexpected fault an operator must act on.
    /// Applies the same severity philosophy as <see cref="LogFailedClosed"/> to the relationship
    /// resolver's tri-state result (Issue #64 / #65): these W3C DID-resolution codes log at Debug; an
    /// unrecognized/null code (a possible transient or infrastructure fault on a legitimate controller)
    /// stays at Warning.
    /// </summary>
    private static bool IsExpectedResolutionError(string? resolutionError) => resolutionError is
        "notFound" or "invalidDid" or "invalidDidUrl" or "methodNotSupported" or "representationNotSupported";

    /// <summary>
    /// Verifies a capability's cryptographic proof. For a delegated capability the immediate parent
    /// must be obtainable: a deeper delegation embeds it in the proof chain, but a first-level
    /// delegation references the root by id only, so this overload succeeds for first-level caps only
    /// when an <see cref="IRootCapabilityResolver"/> is configured. Use
    /// <see cref="VerifyCapabilityProofAsync(Capability, Capability)"/> to supply the root explicitly.
    /// </summary>
    public async Task<bool> VerifyCapabilityProofAsync(Capability capability)
        => (await VerifyCapabilityProofDetailedAsync(capability)).IsValid;

    /// <inheritdoc />
    public async Task<bool> VerifyCapabilityProofAsync(Capability capability, Capability rootCapability)
        => (await VerifyCapabilityProofDetailedAsync(capability, rootCapability)).IsValid;

    /// <inheritdoc />
    public Task<VerificationResult> VerifyCapabilityProofDetailedAsync(Capability capability)
        => LogDenial(VerifyCapabilityProofCoreAsync(capability, explicitRoot: null),
            "VerifyCapabilityProof", capability?.Id);

    /// <inheritdoc />
    public Task<VerificationResult> VerifyCapabilityProofDetailedAsync(Capability capability, Capability rootCapability)
    {
        if (rootCapability == null)
            throw new ArgumentNullException(nameof(rootCapability));
        return LogDenial(VerifyCapabilityProofCoreAsync(capability, rootCapability),
            "VerifyCapabilityProof", capability?.Id);
    }

    private async Task<VerificationResult> VerifyCapabilityProofCoreAsync(Capability capability, Capability? explicitRoot)
    {
        if (capability == null)
            throw new ArgumentNullException(nameof(capability));

        if ((CapabilityProfile.Validate(capability, caveats: _caveats) ?? CapabilityProfile.Validate(explicitRoot, caveats: _caveats)) is { } profileFailure)
            return profileFailure;

        if (!CanonicalIri.IsCanonical(capability.Id))
            return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                $"Capability id {CanonicalIri.RequirementMessage}.");

        // Root capabilities have no proof
        if (string.IsNullOrEmpty(capability.ParentCapability))
        {
            if (await IsCapabilityRevokedAsync(capability.Id, RevocationScope.Root))
            {
                return VerificationResult.Fail(VerificationOutcome.Revoked,
                    $"Capability '{capability.Id}' has been revoked.");
            }

            // Root capability should NOT have a proof
            return capability.Proof == null
                ? VerificationResult.Valid
                : VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Root capability MUST NOT include a delegation proof.");
        }

        try
        {
            // Per ZCAP-LD v0.4.0 a delegated zcap's proof may be a set; the capability is valid if at least
            // one delegation proof verifies. Each proof is a candidate evaluated on its own, as the chain
            // walk evaluates each chain a proof set names: the link is verified first (signature, parent
            // authorization, attenuation, expiry), then the ancestry that proof names is authenticated and
            // swept for revocation (#63, #158), and the first candidate passing both wins. A proof that
            // fails never vetoes another (PR #162 review); when every candidate fails the result is a
            // revocation found on any verified route, else a fault, since a retry may then succeed (#179),
            // else the last failure (Issue #70). Revocation is swept per candidate because the proof that
            // verifies may be any of them, and a junk proof must neither hide nor force a revocation (#157).
            VerificationResult? revokedResult = null;
            VerificationResult? fault = null;
            var timeouts = new LookupTimeouts();
            var last = capability.Proof is null
                ? VerificationResult.Fail(VerificationOutcome.MalformedCapability, "Delegated capability is missing a proof.")
                : VerificationResult.Fail(VerificationOutcome.InvalidDelegation, "No capabilityDelegation proof could be verified.");
            foreach (var delegationProof in capability.Proof?.DelegationProofs() ?? Enumerable.Empty<Proof>())
            {
                if (timeouts.Exhausted)
                    break;

                if (delegationProof.CapabilityChain?.Any(entry => !CanonicalIri.IsCanonical(ExtractCapabilityId(entry))) == true)
                {
                    last = VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                        $"Every capabilityChain id {CanonicalIri.RequirementMessage}.");
                    continue;
                }

                // 1. The link itself. For a first-level delegation the parent is the root (referenced by
                // id only), obtained via explicitRoot or the configured resolver inside
                // VerifySingleDelegationProofAsync.
                var link = await VerifySingleDelegationProofAsync(
                    capability, delegationProof, parentCapabilityOverride: null,
                    requireParentAuthorization: true, explicitRoot);
                timeouts.Count(link);
                if (!link.IsValid)
                {
                    last = link;
                    if (link.Outcome == VerificationOutcome.CouldNotVerify)
                        fault = WorseFault(fault, link);
                    continue;
                }

                // 2. Revocation of the leaf and of every ancestor this proof names, each under the
                // delegator of a proof that has verified (SweepStandaloneRouteAsync). A co-signed ancestor
                // yields one route per co-signer; a route is rejected only when one of its own links is
                // revoked, and the first unrevoked route is accepted, as the chain walk accepts the first
                // unrevoked chain. Routes are checked in proof order, depth first.
                var (sweepFailure, routes, truncated) = await SweepStandaloneRouteAsync(
                    capability, delegationProof, explicitRoot, timeouts);
                if (sweepFailure is not null)
                {
                    last = sweepFailure;
                    if (sweepFailure.Outcome == VerificationOutcome.CouldNotVerify)
                        fault = WorseFault(fault, sweepFailure);
                    continue;
                }

                VerificationResult? routeRevoked = null;
                foreach (var route in routes)
                {
                    if (await _revocationService.FindRevocationAsync(route) is { } revoked)
                    {
                        routeRevoked = VerificationResult.Fail(VerificationOutcome.Revoked,
                            string.Equals(revoked.CapabilityId, capability.Id, StringComparison.Ordinal)
                                ? $"Capability '{capability.Id}' has been revoked."
                                : "An ancestor capability in the delegation chain has been revoked.");
                        continue;
                    }

                    routeRevoked = null;
                    break;
                }

                if (routeRevoked is not null)
                {
                    // Every enumerated route is revoked. When the enumeration was cut at the bound on routes
                    // the status is not fully known, which fails closed without claiming more; otherwise, also
                    // when lookups that timed out ended the enumeration (a fault ranks below a revocation), a
                    // revocation found on a verified route is reported over any other candidate's failure,
                    // so a junk proof in the set cannot mask it in the outcome.
                    if (truncated)
                        last = VerificationResult.Fail(VerificationOutcome.InvalidDelegation,
                            $"None of the first {MaxChainCandidates} routes named by the delegation proof's ancestry is unrevoked.");
                    else
                        last = revokedResult = routeRevoked;
                    continue;
                }

                // A single link never authorizes caveats: only invocation verification enforces them
                // (#157). Below the first level the ancestors' caveats are checked for integrity but not
                // for policy here, so with caveats enabled such a link is never reported as valid on its own.
                var mayCarryCaveats = capability.AdditionalProperties?.ContainsKey(CaveatCodec.Property) == true ||
                    (_caveats is { IsEmpty: false } &&
                     capability.Proof?.DelegationProofs().Any(proof => proof.CapabilityChain is { Length: > 1 }) == true);
                return mayCarryCaveats ? CaveatEnforcementRequired(grants: null) : link;
            }

            return revokedResult ?? fault ?? last;
        }
        catch (Exception ex)
        {
            // Fail closed, but record the cause: a config/transient fault (missing canonicalizer,
            // unsupported proof type, DID-resolution error) is otherwise indistinguishable from an
            // invalid capability (Issue #64). Surface it as CouldNotVerify so callers can tell
            // "couldn't check" from "invalid" (Issue #70).
            LogFailedClosed(ex,
                "VerifyCapabilityProofAsync failed closed for capability {CapabilityId}", capability.Id);
            return VerificationResult.Fail(VerificationOutcome.CouldNotVerify, ex.Message);
        }
    }

    /// <summary>
    /// Verifies one delegation proof. <paramref name="controllers"/> is set for a revocation, which has
    /// to know whether a proof could ever verify (#195): the controllers of the parent, which is verified by
    /// then, are asked before the signer's key is looked up. One that cannot be asked about a signature that verifies
    /// is a fault, not a refusal.
    /// <paramref name="signatureOnly"/> asks only whether its signer signed the proof, whatever its chain says.
    /// </summary>
    private async Task<VerificationResult> VerifySingleDelegationProofAsync(
        Capability capability,
        Proof proof,
        Capability? parentCapabilityOverride,
        bool requireParentAuthorization,
        Capability? explicitRoot = null,
        bool applyCreatedCheck = true,
        bool applyCaveatPolicy = true,
        bool applyProofExpiry = true,
        bool requireDelegatedExpires = true,
        ControllerAnswers? controllers = null,
        bool signatureOnly = false)
    {
        try
        {
            // Delegation-proof `created` soundness (Issue #99): reject a future-dated (beyond clock
            // skew) or unparseable `created` always, and a missing `created` under policy. Checked
            // BEFORE the signature gate — mirroring the invocation-side #71 freshness check — so it is a
            // cheap local gate independent of resolver I/O, and the failure cases stay observable
            // without a valid signature. There is NO staleness lower-bound: a durable delegation signed
            // long ago must still verify. Skipped on the revocation-authorization path
            // (applyCreatedCheck == false) so a delegation with a malformed `created` remains revocable,
            // mirroring the #73 expiration-ceiling carve-out.
            if (applyCreatedCheck && CheckDelegationProofCreated(proof) is { } createdFailure)
                return createdFailure;

            // The proof's own `expires` (#176), at the same point and for the same reasons.
            if (applyProofExpiry && CheckDelegationProofExpires(proof) is { } proofExpiryFailure)
                return proofExpiryFailure;

            // Acquire the immediate parent. The chain-walk caller supplies it directly; the
            // standalone path derives it from the proof chain — an embedded last entry for a deeper
            // delegation, or the resolved root (by id) for a first-level delegation (Issue #50).
            var parentCapability = signatureOnly
                ? null
                : parentCapabilityOverride
                  ?? await ResolveImmediateParentAsync(capability, proof.CapabilityChain, explicitRoot);
            if (parentCapability == null && requireParentAuthorization)
            {
                // Without parent context, standalone authorization cannot be proven.
                return VerificationResult.Fail(VerificationOutcome.InvalidDelegation,
                    "Cannot resolve the immediate parent to authorize the delegation.");
            }

            // Verify the proof signature FIRST — before any authorization resolver I/O. A forged
            // delegation proof is then rejected on the cryptographic gate without resolving any
            // controller's DID document and without emitting authorization-path logs (defense in
            // depth; also keeps a forged chain from driving the relationship resolver). The
            // invocation path (VerifyInvocationAsync) orders signature before authorization likewise.
            // A revocation asks the controllers first; see below.
            //
            // The suite comes before the key, as in VerifyInvocationProofAsync: a proof type nobody can
            // verify costs no key lookup.
            var suite = ZcapSuiteCatalog.GetByProofType(proof.Type);
            if (suite == null)
            {
                return VerificationResult.Fail(VerificationOutcome.InvalidSignature,
                    $"Unsupported delegation proof type: {proof.Type}");
            }

            // A signer that the parent does not list is refused for good, whatever its host says. Looking its
            // key up first would let a junk proof that names a dead host keep a revocation from succeeding (#195).
            // While controllers give no answer, the signature decides whether the question matters. A holder can list
            // any number of them on a parent, so only a proof that verifies is worth asking all of them about.
            // The parent is verified or a trusted root here, so only someone who may delegate under a trusted root
            // can choose its controllers.
            var authorizedFirst = controllers is not null && parentCapability is not null &&
                                  !string.IsNullOrEmpty(proof.VerificationMethod);
            bool? authorized = null;
            if (authorizedFirst)
            {
                authorized = await CheckControllersAsync(proof.VerificationMethod, parentCapability!,
                    VerificationRelationship.CapabilityDelegation, controllers, maxUnanswered: MaxChainCandidates);
                if (authorized == false)
                    return VerificationResult.Fail(VerificationOutcome.UnauthorizedController,
                        "Delegation signer is not authorized by the parent capability's controller.");
            }

            ResolvedKey? resolvedKey;
            try
            {
                (resolvedKey, var keyDenial) = await ResolveProofKeyAsync(proof);
                if (resolvedKey is null)
                    return VerificationResult.Fail(VerificationOutcome.InvalidDelegation, keyDenial);
            }
            catch (Exception ex)
            {
                // The resolver failed instead of answering (#179). No caller token reaches it, so an
                // OperationCanceledException is its own timeout, and a fault of this proof only.
                return LinkFault(ex) with { KeyLookupFaulted = true };
            }

            // Bind the suite (chosen from the proof's type) to the resolved key's type (Issue #68);
            // see KeyTypeMatches for the rationale and the resolver↔suite vocabulary contract.
            if (!KeyTypeMatches(suite, resolvedKey))
            {
                return VerificationResult.Fail(VerificationOutcome.InvalidSignature,
                    "Resolved key type does not match the delegation proof's suite.");
            }

            // The chain path's context-shape rule (R-CTX-2) applies on this path too (#159 review): the
            // proof's terms are defined only by the signing suite's context, so the capability must list
            // zcap/v1 first and that context. The triples are the same either way, so this precedes the
            // signature check rather than relying on DataProofs' data-loss refusal.
            var capabilityContext = AsArrayContext(capability.Context);
            if (capabilityContext is null || capabilityContext.Count == 0 || capabilityContext[0] != ZcapV1Context ||
                !capabilityContext.Contains(suite.ContextUrl))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Delegated capability '{capability.Id}' @context MUST be an array beginning with \"{ZcapV1Context}\" " +
                    $"and include the signing suite context '{suite.ContextUrl}'.");

            var capabilityWithoutProof = ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability);

            if (!_legacyProofCrypto.Verify(capabilityWithoutProof, proof, resolvedKey))
                return VerificationResult.Fail(VerificationOutcome.InvalidSignature,
                    "Delegation proof signature did not verify.");

            // Signature is valid; now enforce parent authorization. Revocation is checked by the
            // entry points, not here: VerifyBuiltChainAsync sweeps every verified link, and the
            // standalone VerifyCapabilityProofAsync sweeps each proof's chain (StandaloneRevocationLookups;
            // Issue #63), so a single delegation proof's check stays independent of chain state.
            if (requireParentAuthorization &&
                (parentCapability == null || parentCapability.Controller is null || parentCapability.Controller.IsEmpty))
            {
                return VerificationResult.Fail(VerificationOutcome.InvalidDelegation,
                    "Parent capability has no controller to authorize the delegation.");
            }

            if (authorizedFirst && authorized is null &&
                await CheckControllersAsync(proof.VerificationMethod, parentCapability!,
                    VerificationRelationship.CapabilityDelegation, controllers) is not true)
                return LinkFault(UnreachableController(proof.VerificationMethod, parentCapability!, controllers!));

            if (parentCapability != null && !authorizedFirst &&
                !await IsControllerAuthorizedAsync(
                    proof.VerificationMethod, parentCapability, VerificationRelationship.CapabilityDelegation))
            {
                return VerificationResult.Fail(VerificationOutcome.UnauthorizedController,
                    "Delegation signer is not authorized by the parent capability's controller.");
            }

            // A delegated capability MUST carry an `expires` (MUST-15), and one that cannot be read counts as
            // missing (#185). Here, so that it covers every link of every path: without it the capability would
            // never expire, and could outlive its parent, because the comparisons below skip a null date.
            // Skipped for revocation (requireDelegatedExpires == false): refusing to authorize the removal of
            // such a capability would be backwards, as for the #73 and #99 exemptions.
            if (requireDelegatedExpires && capability.ExpiresAt is null)
            {
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Delegated capability '{capability.Id}' MUST include an expiration (expires), which " +
                    $"{ZcapTimestamps.RequirementMessage}.");
            }

            // The standalone proof check must also reject a child broader than its parent
            // (attenuation) or already expired; otherwise a re-signed child that expands authority
            // beyond its parent can pass VerifyCapabilityProofAsync while VerifyCapabilityChainAsync
            // correctly rejects it (Issue #69). Skipped when no parent context is available.
            if (parentCapability != null && !ValidateAttenuation(capability, parentCapability))
            {
                return VerificationResult.Fail(VerificationOutcome.AttenuationViolation,
                    "Delegated capability exceeds the authority of its parent.");
            }

            if (capability.ExpiresAt is { } childExpiresAt && childExpiresAt < DateTime.UtcNow)
            {
                return VerificationResult.Fail(VerificationOutcome.Expired,
                    "Delegated capability has expired.");
            }

            // The proof's own date may have passed too while the resolver was answering.
            if (applyProofExpiry && CheckDelegationProofExpires(proof) is { } passedMeanwhile)
                return passedMeanwhile;

            if (parentCapability != null &&
                CheckCaveatAttenuation(capability, parentCapability, applyCaveatPolicy) is { } caveatFailure)
            {
                return caveatFailure;
            }

            return VerificationResult.Valid;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A single malformed/unsupported proof must not abort evaluation of the rest, so this is
            // caught here rather than at the entry point. Classify by exception type (mirroring
            // LogFailedClosed): an expected, attacker-drivable validation/parse failure (malformed
            // proofValue, non-spec chain shape) is an invalid delegation; an unexpected fault (missing
            // canonicalizer/suite, transient root or relationship resolver error) is "couldn't check"
            // (Issue #64 / #70). Either way this proof is rejected; cancellation is intentionally NOT
            // swallowed so callers can still observe it.
            return ex is CapabilityValidationException or DelegationException
                or InvocationException or FormatException or JsonException
                ? VerificationResult.Fail(VerificationOutcome.InvalidDelegation, ex.Message)
                : LinkFault(ex);
        }

        VerificationResult LinkFault(Exception ex)
        {
            // Debug here, for a fault that another proof makes irrelevant; the boundary logs the one that
            // decides the call at its own severity (LogDenial).
            _logger.LogDebug(ex, "A delegation proof of {CapabilityId} could not be checked", capability.Id);
            return new() { Outcome = VerificationOutcome.CouldNotVerify, Message = ex.Message, Fault = ex };
        }
    }

    /// <summary>
    /// Verifies an invocation request
    /// SECURITY FIX S-04: Added validation for invocation ID (replay protection)
    /// </summary>
    public async Task<bool> VerifyInvocationAsync(Invocation invocation, Capability capability)
        => (await VerifyInvocationDetailedAsync(invocation, capability)).IsValid;

    /// <inheritdoc />
    public async Task<bool> VerifyInvocationAsync(
        Invocation invocation,
        Capability capability,
        Capability rootCapability)
        => (await VerifyInvocationDetailedAsync(invocation, capability, rootCapability)).IsValid;

    /// <inheritdoc />
    public Task<VerificationResult> VerifyInvocationDetailedAsync(Invocation invocation, Capability capability)
        => LogDenial(VerifyInvocationCoreAsync(invocation, capability, explicitRoot: null),
            "VerifyInvocation", invocation?.Id);

    /// <inheritdoc />
    public Task<VerificationResult> VerifyInvocationDetailedAsync(
        Invocation invocation,
        Capability capability,
        Capability rootCapability)
    {
        if (rootCapability == null)
            throw new ArgumentNullException(nameof(rootCapability));
        return LogDenial(VerifyInvocationCoreAsync(invocation, capability, explicitRoot: rootCapability),
            "VerifyInvocation", invocation?.Id);
    }

    // ─── Path A: Data Integrity capabilityInvocation (@digitalbazaar/zcap-compatible) ───────────────

    /// <summary>
    /// Verifies a <c>@digitalbazaar/zcap</c>-compatible ("Path A") Data Integrity invocation: an
    /// application document carrying a <c>capabilityInvocation</c> proof whose proof object alone holds
    /// <c>capability</c>/<c>capabilityAction</c>/<c>invocationTarget</c>. The signature is verified over
    /// the application document (<c>SHA-256(RDFC(proofOptions)) || SHA-256(RDFC(document))</c>); the
    /// capability chain, attenuation, controller authorization, freshness and replay are then
    /// enforced as for the self-contained <see cref="Invocation"/> envelope path.
    /// <para>
    /// SECURITY: the relying party MUST declare what it is willing to authorize via
    /// <paramref name="expectedAction"/> and <paramref name="expectedTargets"/> (and optionally
    /// <c>expectedRootCapabilityIds</c>) — exactly as the <c>@digitalbazaar/zcap</c> reference requires.
    /// Without this binding, a valid invocation the attacker signed over a DIFFERENT capability it holds
    /// could be replayed against this endpoint (confused deputy). The verifier also requires the
    /// application document's <c>@context</c> to bind the invocation terms (see the core).
    /// </para>
    /// <para>
    /// The document's <c>id</c> is the replay nonce. It must be the only node in the signed statements that
    /// no other node refers to; a document whose id the signature does not single out that way is
    /// <see cref="VerificationOutcome.MalformedCapability"/>.
    /// </para>
    /// </summary>
    /// <remarks>
    /// An application that acts on the document's body must read what the signature does and does not cover:
    /// see the remarks on <see cref="IVerificationService.VerifyCapabilityInvocationAsync(JsonObject, string, IReadOnlyCollection{string})"/>.
    /// </remarks>
    /// <param name="securedDocument">The application document and its invocation proof.</param>
    /// <param name="expectedAction">The action the relying party authorizes; must equal the proof's
    /// <c>capabilityAction</c> exactly.</param>
    /// <param name="expectedTargets">The acceptable invocation target(s); the proof's
    /// <c>invocationTarget</c> must be one of them (exact match).</param>
    public async Task<bool> VerifyCapabilityInvocationAsync(
        JsonObject securedDocument, string expectedAction, IReadOnlyCollection<string> expectedTargets)
        => (await VerifyCapabilityInvocationDetailedAsync(securedDocument, expectedAction, expectedTargets)).IsValid;

    /// <inheritdoc cref="VerifyCapabilityInvocationAsync(JsonObject, string, IReadOnlyCollection{string})"/>
    public async Task<bool> VerifyCapabilityInvocationAsync(
        JsonObject securedDocument, string expectedAction, IReadOnlyCollection<string> expectedTargets, Capability rootCapability)
        => (await VerifyCapabilityInvocationDetailedAsync(
            securedDocument, expectedAction, expectedTargets, rootCapability: rootCapability)).IsValid;

    /// <summary>Single-expected-target convenience overload.</summary>
    public Task<VerificationResult> VerifyCapabilityInvocationDetailedAsync(
        JsonObject securedDocument, string expectedAction, string expectedTarget,
        Capability? rootCapability = null)
        => VerifyCapabilityInvocationDetailedAsync(
            securedDocument, expectedAction, new[] { expectedTarget }, expectedRootCapabilityIds: null,
            rootCapability);

    /// <inheritdoc cref="VerifyCapabilityInvocationAsync(JsonObject, string, IReadOnlyCollection{string})"/>
    /// <param name="securedDocument">The application document and its invocation proof.</param>
    /// <param name="expectedAction">The action authorized by the relying party.</param>
    /// <param name="expectedTargets">The targets authorized by the relying party.</param>
    /// <param name="rootCapability">Optional explicit root trust anchor.</param>
    /// <param name="expectedRootCapabilityIds">Optional: if supplied, the dereferenced chain root id MUST
    /// be one of these (defense in depth against a resolver serving an attacker-controlled root).</param>
    public Task<VerificationResult> VerifyCapabilityInvocationDetailedAsync(
        JsonObject securedDocument,
        string expectedAction,
        IReadOnlyCollection<string> expectedTargets,
        IReadOnlyCollection<string>? expectedRootCapabilityIds = null,
        Capability? rootCapability = null)
    {
        ArgumentNullException.ThrowIfNull(securedDocument);
        if (string.IsNullOrEmpty(expectedAction))
            throw new ArgumentException("An expected action is required.", nameof(expectedAction));
        ArgumentNullException.ThrowIfNull(expectedTargets);
        if (expectedTargets.Count == 0)
            throw new ArgumentException("At least one expected target is required.", nameof(expectedTargets));

        return LogDenial(
            VerifyCapabilityInvocationCoreAsync(
                securedDocument, expectedAction, expectedTargets, expectedRootCapabilityIds, rootCapability),
            "VerifyCapabilityInvocation", TryGetDocId(securedDocument));
    }

    private static string? TryGetDocId(JsonObject? doc)
        => doc is not null && doc.TryGetPropertyValue("id", out var node)
           && node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    /// <summary>The <c>@context</c> entries when a <see cref="JsonNode"/> is an array of strings, else null.</summary>
    private static IReadOnlyList<string>? AsArrayContextNode(JsonNode? context)
    {
        if (context is not JsonArray arr)
            return null;
        var list = new List<string>(arr.Count);
        foreach (var item in arr)
        {
            if (item is JsonValue v && v.TryGetValue<string>(out var s))
                list.Add(s);
            else
                return null;
        }
        return list;
    }

    private async Task<VerificationResult> VerifyCapabilityInvocationCoreAsync(
        JsonObject securedDocument,
        string expectedAction,
        IReadOnlyCollection<string> expectedTargets,
        IReadOnlyCollection<string>? expectedRootCapabilityIds,
        Capability? explicitRoot)
    {
        ArgumentNullException.ThrowIfNull(securedDocument);
        try
        {
            // 1. Split the secured document into the signed application document and its proof.
            if (!securedDocument.TryGetPropertyValue("proof", out var proofNode) || proofNode is null)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Secured invocation document is missing a proof.");

            Proof? proof;
            try { proof = proofNode.Deserialize(ZcapJsonOptions.TypeInfo<Proof>()); }
            catch (JsonException) { proof = null; }
            if (proof is null)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Invocation proof could not be parsed.");

            if (CapabilityProfile.GetProofRejectionReason(proof, _caveats) is { } proofProfileReason)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability, proofProfileReason);

            if (proof.ProofPurpose != Proof.CapabilityInvocationPurpose)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Proof does not have the capabilityInvocation proofPurpose.");

            // The document id is the replay nonce (step 11). A relative or non-normalized id is not
            // what RDFC signs, so a captured invocation could be replayed under a new nonce (#157).
            // Step 10 checks that the signature binds this id to this document.
            var nonce = TryGetDocId(securedDocument);
            if (string.IsNullOrEmpty(nonce))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Secured invocation document is missing an id (required as the replay nonce).");
            if (!CanonicalIri.IsCanonical(nonce))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Secured invocation document id {CanonicalIri.RequirementMessage}.");

            var applicationDocument = securedDocument.DeepClone()!.AsObject();
            applicationDocument.Remove("proof");
            if (CanonicalizationBudget.GetRejectionReason(applicationDocument, proof) is { } budgetReason)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability, budgetReason);

            // 1a. SECURITY (forgery defense): the proof's invocation terms (capability/capabilityAction/
            // invocationTarget) are defined ONLY in the zcap/v1 context, and the proof options canonicalize
            // under the DOCUMENT's @context. If the document @context omits zcap/v1 (or the suite context),
            // RDFC-1.0 drops those terms from the signed N-Quads — they become unauthenticated and an
            // attacker could rewrite them after signing without breaking the signature. Require the document
            // @context to bind them (mirrors the chain R-CTX-2 check and @digitalbazaar/zcap's
            // checkProofContext / suite matchProof).
            var docContext = AsArrayContextNode(applicationDocument["@context"]);
            var suiteContextUrl = ZcapSuiteCatalog.GetByProofType(proof.Type)?.ContextUrl;
            if (docContext is null || docContext.Count == 0 || docContext[0] != ZcapV1Context ||
                (suiteContextUrl is not null && !docContext.Contains(suiteContextUrl)))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Invocation application document @context MUST be an array beginning with \"{ZcapV1Context}\" " +
                    "and include the signing suite context, so the proof's invocation terms are signature-bound.");

            // 2. Freshness (Issue #71): bound replay independently of nonce eviction; reuse the validated
            // instant before accepting the invocation.
            var createdUtc = GetFreshProofCreatedUtc(proof);
            if (createdUtc is null)
                return VerificationResult.Fail(VerificationOutcome.StaleProof, StaleInvocationProofMessage);

            // 3. The invocation parameters live ONLY in the proof (Path A).
            var proofCapability = proof.Capability;
            if (proofCapability is null)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Invocation proof is missing capability.");
            if (string.IsNullOrEmpty(proof.CapabilityAction))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Invocation proof is missing capabilityAction.");
            if (string.IsNullOrEmpty(proof.InvocationTarget))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Invocation proof is missing invocationTarget.");
            if (!CanonicalIri.IsSignedTarget(proof.InvocationTarget))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Invocation target {CanonicalIri.TargetMessage}.");

            // 3a. SECURITY (confused-deputy defense): the relying party declared what it authorizes via
            // expectedAction/expectedTargets. The proof's action/target MUST match exactly — otherwise a
            // valid invocation the attacker signed over a DIFFERENT capability it holds could be replayed
            // against this endpoint. Mirrors @digitalbazaar/zcap, which requires expectedAction + expectedTarget.
            if (!string.Equals(proof.CapabilityAction, expectedAction, StringComparison.Ordinal))
                return VerificationResult.Fail(VerificationOutcome.ActionNotAllowed,
                    $"Invocation action '{proof.CapabilityAction}' does not match the expected action '{expectedAction}'.");
            if (!expectedTargets.Contains(proof.InvocationTarget, StringComparer.Ordinal))
                return VerificationResult.Fail(VerificationOutcome.InvalidTarget,
                    $"Invocation target '{proof.InvocationTarget}' is not among the relying party's expected targets.");

            // 4. Resolve the invoked capability from the proof's capability shape: a root id string is
            // dereferenced to the trusted root; an embedded delegated zcap is used directly (its chain is
            // verified in step 5). A delegated invocation supplying only an id string is rejected (Issue #51).
            Capability capability;
            if (proofCapability.IsRootReference)
            {
                if (string.IsNullOrEmpty(proofCapability.CapabilityId))
                    return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                        "Root invocation is missing the root capability id.");
                capability = await ResolveRootCapabilityAsync(proofCapability.CapabilityId, explicitRoot);
            }
            else if (proofCapability.EmbeddedCapability is { } embedded)
            {
                capability = embedded;
            }
            else
            {
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Delegated invocation must embed the full delegated capability object.");
            }

            // 5. Verify the capability chain (delegation proofs, attenuation, @context, expiry, revocation).
            if ((CapabilityProfile.Validate(capability, caveats: _caveats) ?? CapabilityProfile.Validate(explicitRoot, caveats: _caveats)) is { } profileFailure)
                return profileFailure;
            var (chainResult, chain) = await BuildAndVerifyChainAsync(capability, explicitRoot);
            if (chain is null)
                return chainResult;

            // 5a. SECURITY (defense in depth): if the relying party pinned the acceptable root
            // capabilities, the dereferenced chain root MUST be one of them — blocks an
            // IRootCapabilityResolver that serves an attacker-controlled root over a broad/overlapping target.
            if (expectedRootCapabilityIds is { Count: > 0 } &&
                !expectedRootCapabilityIds.Contains(chain[0].Id, StringComparer.Ordinal))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Resolved root capability '{chain[0].Id}' is not among the relying party's expected roots.");

            // 5b. Caveats (#157): every caveat type needs a handler here, checked before any nonce is used.
            var caveatGrants = CollectCaveatGrants(chain);
            if (RequireCaveatHandlers(caveatGrants) is { } unsupportedCaveat)
                return unsupportedCaveat;

            // 6. invocationTarget must be permitted by the leaf capability's target.
            if (!IsValidInvocationTarget(proof.InvocationTarget, capability.InvocationTarget))
                return VerificationResult.Fail(VerificationOutcome.InvalidTarget,
                    "Invocation target is not permitted by the capability's invocationTarget.");

            // 7. capabilityAction must be allowed (null/empty allowedAction == unrestricted root).
            if (capability.AllowedAction is { Length: > 0 } actions && !actions.Contains(proof.CapabilityAction))
                return VerificationResult.Fail(VerificationOutcome.ActionNotAllowed,
                    $"Action '{proof.CapabilityAction}' is not in the capability's allowedAction.");

            // 8. Verify the signature over the APPLICATION DOCUMENT (Path A signs the application payload,
            // not a self-contained invocation envelope).
            if (await VerifyInvocationProofAsync(applicationDocument, proof) is { IsValid: false } signatureFailure)
                return signatureFailure;

            // 9. The invoker's verificationMethod must be authorized for capabilityInvocation by the
            // invoked capability's controller.
            if (!await IsControllerAuthorizedAsync(
                    proof.VerificationMethod, capability, VerificationRelationship.CapabilityInvocation))
                return VerificationResult.Fail(VerificationOutcome.UnauthorizedController,
                    "Invoker is not authorized by the capability's controller for capabilityInvocation.");

            // 10. SECURITY (replay): the signature covers the document's statements, not which node the JSON
            // puts at the top, so the same signature also verifies with the signed node moved into @included
            // under a new id. Accept only the id the signed statements single out (GHSA-g6wg-665g-gvxc).
            // After step 9, because it canonicalizes the document again.
            if (!_legacyProofCrypto.IsDocumentRoot(applicationDocument, proof, nonce))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Secured invocation document id {SignedDocumentRoot.RequirementMessage}.");

            // 10a. Read the proof's own expires again: the lookups since step 2 may have been slow, and an
            // invocation that has expired must not use up its nonce (#176).
            if (CheckInvocationProofExpires(proof) is { } expiredMeanwhile)
                return expiredMeanwhile;

            // 11. Replay protection keyed on the application document id (the spec's invocation id /
            // nonce), a normalized IRI (before step 1a) that the signature binds to this document (step 10).
            if (await UseInvocationNonceAsync(nonce, createdUtc.Value) is { } nonceFailure)
                return nonceFailure;

            // 12. Caveat handlers run last, so a replayed or otherwise invalid invocation never reaches them.
            if (caveatGrants.Count > 0 &&
                await CaveatJsonEncoder.Outside(() => EnforceCaveatsAsync(caveatGrants, chain, proof.CapabilityAction,
                    proof.InvocationTarget, nonce, proof.VerificationMethod, createdUtc.Value)) is { } caveatFailure)
                return caveatFailure;

            return VerificationResult.Valid;
        }
        catch (Exception ex)
        {
            LogFailedClosed(ex, "VerifyCapabilityInvocationAsync failed closed");
            return VerificationResult.Fail(VerificationOutcome.CouldNotVerify, ex.Message);
        }
    }

    private async Task<VerificationResult> VerifyInvocationCoreAsync(
        Invocation invocation,
        Capability capability,
        Capability? explicitRoot)
    {
        if (invocation == null)
            throw new ArgumentNullException(nameof(invocation));
        if (capability == null)
            throw new ArgumentNullException(nameof(capability));

        try
        {
            if (CapabilityProfile.ValidateInvoked(invocation.Capability, _caveats) is { } invocationProfileFailure)
                return invocationProfileFailure;
            if (CapabilityProfile.GetProofRejectionReason(invocation.Proof, _caveats) is { } invocationProfileReason)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability, invocationProfileReason);

            if (string.IsNullOrWhiteSpace(invocation.Id))
            {
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Invocation is missing a required id.");
            }

            // The id is the replay nonce; a variant the signature does not distinguish would be a
            // fresh nonce for a captured invocation (#157).
            if (!CanonicalIri.IsCanonical(invocation.Id))
            {
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Invocation id {CanonicalIri.RequirementMessage}.");
            }

            // A target RDF drops is unsigned and could be rewritten in transit (#157).
            if (!CanonicalIri.IsSignedTarget(invocation.InvocationTarget))
            {
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    $"Invocation target {CanonicalIri.TargetMessage}.");
            }

            // 1. Verify the capability chain is valid. Build it once here and reuse the same chain
            // instead of rebuilding it (a chain that cannot be built throws, which this method's
            // outer fail-closed catch handles). Propagate the chain's
            // specific failure reason (revoked / attenuation / chain-too-long / …) unchanged.
            if ((CapabilityProfile.Validate(capability, caveats: _caveats) ?? CapabilityProfile.Validate(explicitRoot, caveats: _caveats)) is { } profileFailure)
                return profileFailure;

            // The proof's own expires, before any lookup, as for a Data Integrity invocation: one that has
            // expired costs no resolver call (#176). Step 7 reads it again. Step 2 reports a wrong purpose.
            if (invocation.Proof is { ProofPurpose: Proof.CapabilityInvocationPurpose } invocationProof &&
                CheckInvocationProofExpires(invocationProof) is { } expired)
                return expired;

            var (chainResult, chain) = await BuildAndVerifyChainAsync(capability, explicitRoot);
            if (chain is null)
                return chainResult;

            // 1a. Caveats (#157): every caveat type needs a handler here, checked before any nonce is used.
            var caveatGrants = CollectCaveatGrants(chain);
            if (RequireCaveatHandlers(caveatGrants) is { } unsupportedCaveat)
                return unsupportedCaveat;

            // 2. Verify invocation proof exists and has correct purpose
            if (invocation.Proof == null || invocation.Proof.ProofPurpose != Proof.CapabilityInvocationPurpose)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Invocation proof is missing or does not have the capabilityInvocation proofPurpose.");

            // 2a. Freshness (Issue #71): the signed proof.created must be present and within the
            // freshness window, bounding replay independently of nonce-store eviction. Runs before the
            // expensive signature/authorization work.
            var invocationCreatedUtc = GetFreshProofCreatedUtc(invocation.Proof);
            if (invocationCreatedUtc is null)
                return VerificationResult.Fail(VerificationOutcome.StaleProof, StaleInvocationProofMessage);

            // 2b. The invocation MUST reference the capability being verified, in the spec-defined
            // shape (Issue #51): a root invocation carries the root zcap id STRING; a delegated DI
            // invocation MUST embed the FULL delegated zcap object. Strict spec mode — a delegated
            // invocation that supplies only an id string is rejected: the verifier requires the
            // embedded authority rather than dereferencing the delegated zcap by id.
            var invocationCapability = invocation.Capability;
            if (invocationCapability is null || !string.Equals(invocationCapability.CapabilityId, capability.Id, StringComparison.Ordinal))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Invocation does not reference the capability being verified.");

            if (string.IsNullOrEmpty(capability.ParentCapability))
            {
                // Root invocation: capability MUST be the bare root id string.
                if (!invocationCapability.IsRootReference)
                    return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                        "Root invocation must reference the capability by its root id string.");
            }
            else
            {
                // Delegated DI invocation: capability MUST be the full embedded delegated zcap, whose
                // id binds it to the capability being verified (checked above via CapabilityId). The
                // embedded object's own delegation proof/chain is verified by the chain walk in step 1,
                // which the caller drives from this same delegated zcap.
                if (invocationCapability.EmbeddedCapability is null)
                    return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                        "Delegated invocation must embed the full delegated capability object.");

                // The invoker signed the embedded copy, the chain was verified from the supplied one,
                // and caveats are read from the chain: with caveats they must be the same capability.
                if (caveatGrants.Count > 0 && !IsSameJson(invocationCapability.EmbeddedCapability, capability))
                    return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                        "The invocation's embedded capability differs from the capability being verified.");
            }

            // 2c. Proof payload fields MUST be semantically consistent with the invocation body: the
            // proof's signed `capability` MUST reference the same id in the same shape (root id string
            // vs embedded object) as the invocation, and the action/target MUST match.
            var proofCapability = invocation.Proof.Capability;
            if (proofCapability is null ||
                !string.Equals(proofCapability.CapabilityId, invocationCapability.CapabilityId, StringComparison.Ordinal) ||
                proofCapability.IsRootReference != invocationCapability.IsRootReference ||
                !string.Equals(invocation.Proof.CapabilityAction, invocation.CapabilityAction, StringComparison.Ordinal) ||
                !string.Equals(invocation.Proof.InvocationTarget, invocation.InvocationTarget, StringComparison.Ordinal))
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Invocation proof fields are inconsistent with the invocation body.");

            // 3. Verify invocation target matches capability
            if (!IsValidInvocationTarget(invocation.InvocationTarget, capability.InvocationTarget))
                return VerificationResult.Fail(VerificationOutcome.InvalidTarget,
                    "Invocation target is not permitted by the capability's invocationTarget.");

            // 4. Verify action is allowed.
            // Null AllowedAction == unrestricted (root capability); only enforce when
            // the field is present and non-empty.
            if (capability.AllowedAction is { Length: > 0 } actions &&
                !actions.Contains(invocation.CapabilityAction))
                return VerificationResult.Fail(VerificationOutcome.ActionNotAllowed,
                    $"Action '{invocation.CapabilityAction}' is not in the capability's allowedAction.");

            // 5. Verify the invocation signature
            if (await VerifyInvocationProofAsync(
                    ProofSigningPayloadBuilder.CloneInvocationWithoutProof(invocation), invocation.Proof) is { IsValid: false } signatureFailure)
                return signatureFailure;

            // 6. Verify the controller is authorized
            if (!await IsControllerAuthorizedAsync(
                    invocation.Proof.VerificationMethod, capability, VerificationRelationship.CapabilityInvocation))
                return VerificationResult.Fail(VerificationOutcome.UnauthorizedController,
                    "Invoker is not authorized by the capability's controller for capabilityInvocation.");

            // 7. Read the proof's own expires again: the lookups above may have been slow, and an invocation
            // that has expired must not use up its nonce (#176).
            if (CheckInvocationProofExpires(invocation.Proof) is { } expiredMeanwhile)
                return expiredMeanwhile;

            // 8. Replay protection: reject if this invocation nonce has been seen before
            if (await UseInvocationNonceAsync(invocation.Id, invocationCreatedUtc.Value) is { } nonceFailure)
                return nonceFailure;

            // 9. Caveat handlers run last, so a replayed or otherwise invalid invocation never reaches them.
            if (caveatGrants.Count > 0 &&
                await CaveatJsonEncoder.Outside(() => EnforceCaveatsAsync(caveatGrants, chain, invocation.CapabilityAction,
                    invocation.InvocationTarget, invocation.Id, invocation.Proof.VerificationMethod,
                    invocationCreatedUtc.Value)) is { } caveatFailure)
                return caveatFailure;

            return VerificationResult.Valid;
        }
        catch (Exception ex)
        {
            // Fail closed, but record the cause so a misconfiguration/transient fault is
            // distinguishable from an invalid invocation (Issue #64). Surface it as CouldNotVerify so
            // callers can tell "couldn't check" from "invalid" (Issue #70).
            LogFailedClosed(ex,
                "VerifyInvocationAsync failed closed for invocation {InvocationId}", invocation.Id);
            return VerificationResult.Fail(VerificationOutcome.CouldNotVerify, ex.Message);
        }
    }

    /// <summary>
    /// Validates a signed invocation/revocation proof's <c>created</c> freshness (Issue #71): it must be
    /// present and parseable, not future-dated beyond <see cref="_freshnessClockSkew"/>, and not
    /// <see cref="IsStale"/>. This bounds replay even when replay protection is the no-op opt-out. The proof's
    /// own <c>expires</c>, when present, must be parseable and not have passed (#176). Returns the parsed UTC
    /// instant on success; <c>null</c> means the caller must fail closed.
    /// <para>
    /// An answer is only as good as the moment it was given. Lookups follow it, so a caller checks the same
    /// instant again with <see cref="IsStale"/> before it relies on the nonce store.
    /// </para>
    /// </summary>
    private DateTime? GetFreshProofCreatedUtc(Proof proof)
        => proof.CreatedAt is { } createdUtc
           && createdUtc <= DateTime.UtcNow + _freshnessClockSkew
           && !IsStale(createdUtc)
           && ReadProofExpiry(proof) == ProofExpiry.NotPassed
            ? createdUtc
            : null;

    /// <summary>
    /// True once <paramref name="createdUtc"/> is older than <see cref="_nonceWindow"/>. The part of the date
    /// check that time can change. The limit on future dates is not repeated with it: the nonce entry covers a
    /// future date anyway, and a small correction of this clock must not refuse a request it had accepted.
    /// </summary>
    private bool IsStale(DateTime createdUtc) => DateTime.UtcNow - createdUtc > _nonceWindow;

    /// <summary>
    /// When the nonce store may forget a request signed at <paramref name="createdUtc"/>. SECURITY (replay,
    /// GHSA-hphw-92vh-mr52): the date check accepts the request up to and including
    /// <c>createdUtc + _nonceWindow</c>, and <c>createdUtc</c> may lie ahead of this clock, so an entry that
    /// ends one window after the time of use can end first. This is always later than that instant, by at
    /// least the margin. The margin covers verifiers and nonce stores whose clocks differ, so a tolerance
    /// configured below the default, which only limits what a client may send, does not shrink it.
    /// </summary>
    private DateTime GetNonceEntryEnd(DateTime createdUtc)
    {
        var nowUtc = DateTime.UtcNow;
        var margin = _freshnessClockSkew > DefaultFreshnessClockSkew ? _freshnessClockSkew : DefaultFreshnessClockSkew;
        return (createdUtc > nowUtc ? createdUtc : nowUtc) + _nonceWindow + margin;
    }

    /// <summary>
    /// Uses up an invocation's nonce as the last check before the caveat handlers. Returns null when this
    /// call used it, else why the invocation is refused.
    /// <para>
    /// The date is read again on both sides of the store call. Before it, because the lookups may have been
    /// slow, and an invocation that has gone stale is reported as such and leaves no entry. After it,
    /// because "not used" counts only while the date is accepted: a store that answers late may already have
    /// forgotten the invocation.
    /// </para>
    /// </summary>
    private async Task<VerificationResult?> UseInvocationNonceAsync(string nonce, DateTime createdUtc)
    {
        if (IsStale(createdUtc))
            return VerificationResult.Fail(VerificationOutcome.StaleProof, StaleInvocationProofMessage);
        if (await _nonceStore.TryMarkAsUsedAsync(nonce, GetNonceEntryEnd(createdUtc)))
            return VerificationResult.Fail(VerificationOutcome.Replayed,
                "Invocation nonce has already been used within the replay window.");
        return IsStale(createdUtc)
            ? VerificationResult.Fail(VerificationOutcome.StaleProof, StaleInvocationProofMessage)
            : null;
    }

    /// <summary>What a proof's own <c>expires</c> says at the verifier's current time.</summary>
    private enum ProofExpiry { NotPassed, Passed, Malformed }

    /// <summary>
    /// Reads the proof's own <c>expires</c> (#176), which is signed extension data and separate from the
    /// capability's. It is compared as the capability's is: with the verifier's clock and without skew.
    /// Never with the invocation's <c>created</c>, which the invoker chooses and could backdate to revive
    /// an expired delegation.
    /// </summary>
    private static ProofExpiry ReadProofExpiry(Proof proof)
    {
        if (proof.AdditionalProperties is not { } extra || !extra.TryGetValue(Proof.ExpiresField, out var value))
            return ProofExpiry.NotPassed;
        string? text;
        try
        {
            text = value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        }
        catch (InvalidOperationException)
        {
            // Not valid UTF-8 or UTF-16. The chain search reads this too, so a junk proof must not make it throw.
            text = null;
        }

        if (ZcapTimestamps.ParseOrNull(text) is not { } expiresAt)
            return ProofExpiry.Malformed;
        return expiresAt < DateTime.UtcNow ? ProofExpiry.Passed : ProofExpiry.NotPassed;
    }

    /// <summary>
    /// <see cref="VerificationOutcome.StaleProof"/> for an invocation proof whose own <c>expires</c> has passed
    /// or is not a timestamp, else null (#176). Both invocation formats read it before the first lookup and
    /// again just before the nonce is used, and a signed revocation again before it records anything.
    /// </summary>
    private static VerificationResult? CheckInvocationProofExpires(Proof proof)
        => ReadProofExpiry(proof) == ProofExpiry.NotPassed
            ? null
            : VerificationResult.Fail(VerificationOutcome.StaleProof, StaleInvocationProofMessage);

    /// <summary>
    /// The failure of a delegation proof whose own <c>expires</c> has passed
    /// (<see cref="VerificationOutcome.Expired"/>) or is not a timestamp
    /// (<see cref="VerificationOutcome.InvalidProofTime"/>, as for <c>created</c>), else null (#176).
    /// </summary>
    private static VerificationResult? CheckDelegationProofExpires(Proof proof) => ReadProofExpiry(proof) switch
    {
        ProofExpiry.Passed => VerificationResult.Fail(VerificationOutcome.Expired,
            "Delegation proof has expired: its own expires has passed."),
        ProofExpiry.Malformed => VerificationResult.Fail(VerificationOutcome.InvalidProofTime,
            "Delegation proof expires timestamp is unparseable."),
        _ => null,
    };

    /// <summary>
    /// Validates a <b>delegation</b> proof's <c>created</c> timestamp (Issue #99). Unlike
    /// <see cref="GetFreshProofCreatedUtc"/> — which guards ephemeral invocation/revocation proofs and
    /// applies a staleness <em>lower</em>-bound (the nonce window) — a delegation proof is <b>durable</b>:
    /// a capability delegated months ago is legitimately valid until it <c>expires</c>, so there is
    /// deliberately <b>no</b> lower-bound here. The checks are:
    /// <list type="bullet">
    ///   <item>future-dated beyond <see cref="_freshnessClockSkew"/> → always rejected (no well-formed
    ///   signer stamps a future <c>created</c>);</item>
    ///   <item>present but unparseable → always rejected (a provably-malformed timestamp);</item>
    ///   <item>missing/empty → rejected only when
    ///   <see cref="VerificationPolicy.RequireDelegationProofCreated"/> is enabled, so pre-existing or
    ///   cross-stack delegations that omit <c>created</c> still verify by default.</item>
    /// </list>
    /// Returns <see langword="null"/> when the proof's <c>created</c> is acceptable; otherwise a
    /// fail-closed <see cref="VerificationResult"/> carrying <see cref="VerificationOutcome.InvalidProofTime"/>.
    /// Reads the raw <see cref="Proof.Created"/> string, because <see cref="Proof.CreatedAt"/> is null both for a
    /// missing value and for one that cannot be read. The exception is caught here, so the second case is not
    /// reclassified as <see cref="VerificationOutcome.InvalidDelegation"/> by the per-proof catch.
    /// </summary>
    private VerificationResult? CheckDelegationProofCreated(Proof proof)
    {
        if (string.IsNullOrEmpty(proof.Created))
        {
            // Missing/empty: durable delegations minted before this check (or by another stack) may
            // legitimately omit `created`, so this is fail-closed only under the opt-in policy.
            return _policy.RequireDelegationProofCreated
                ? VerificationResult.Fail(VerificationOutcome.InvalidProofTime,
                    "Delegation proof has no created timestamp; the verifier's policy requires one.")
                : null;
        }

        DateTime createdUtc;
        try
        {
            createdUtc = ZcapTimestamps.Parse(proof.Created);
        }
        catch (FormatException)
        {
            // Present but not an xsd:dateTime: always rejected. Catch FormatException ONLY so a genuine fault
            // is not masked here.
            return VerificationResult.Fail(VerificationOutcome.InvalidProofTime,
                "Delegation proof created timestamp is unparseable.");
        }

        if (createdUtc > DateTime.UtcNow + _freshnessClockSkew)
            return VerificationResult.Fail(VerificationOutcome.InvalidProofTime,
                "Delegation proof created timestamp is in the future beyond the allowed clock skew.");

        return null;
    }

    /// <summary>
    /// Verifies the signature of an invocation-style proof (proof-of-possession) over
    /// <paramref name="documentWithoutProof"/>. Shared by both invocation paths and signed revocation, so they
    /// report the same outcome for the same proof (#179). A proof no retry can fix is
    /// <see cref="VerificationOutcome.InvalidSignature"/>; a resolver fault throws, and every caller fails
    /// closed on it as <see cref="VerificationOutcome.CouldNotVerify"/>. The suite is checked first, so a proof
    /// type nobody can verify costs no key lookup. Does NOT check <c>proofPurpose</c>, authorization, or
    /// replay — callers own those.
    /// </summary>
    private async Task<VerificationResult> VerifyInvocationProofAsync(object documentWithoutProof, Proof proof)
    {
        static VerificationResult Deny(string? reason) =>
            VerificationResult.Fail(VerificationOutcome.InvalidSignature, reason);

        if (ZcapSuiteCatalog.GetByProofType(proof.Type) is not { } suite)
            return Deny($"Unsupported invocation proof type: {proof.Type}");

        var (resolvedKey, keyDenial) = await ResolveProofKeyAsync(proof);
        if (resolvedKey is null)
            return Deny(keyDenial);

        // Bind the suite (chosen from the proof's type) to the resolved key's type (Issue #68);
        // see KeyTypeMatches for the rationale and the resolver↔suite vocabulary contract.
        if (!KeyTypeMatches(suite, resolvedKey))
            return Deny("Resolved key type does not match the invocation proof's suite.");

        return _legacyProofCrypto.Verify(documentWithoutProof, proof, resolvedKey)
            ? VerificationResult.Valid
            : Deny("Invocation proof signature did not verify.");
    }

    /// <summary>
    /// Resolves the key a proof names, or says why it can never have one (#179). Only a
    /// <see cref="CapabilityValidationException"/> without an inner exception is that answer, as
    /// <see cref="IDidResolver.ResolvePublicKeyAsync"/> documents. With one, the resolver wrapped a failure it
    /// did not understand, so it propagates like any other fault. An empty <c>verificationMethod</c> is
    /// answered here: resolvers throw <see cref="ArgumentException"/> for it, which would let any client log
    /// a Warning.
    /// </summary>
    private async Task<(ResolvedKey? Key, string? Denial)> ResolveProofKeyAsync(Proof proof)
    {
        if (string.IsNullOrEmpty(proof.VerificationMethod))
            return (null, "The proof has no verificationMethod.");

        try
        {
            return (await _didResolver.ResolvePublicKeyAsync(proof.VerificationMethod)
                ?? throw new InvalidOperationException("The IDidResolver returned no key."), null);
        }
        catch (CapabilityValidationException ex) when (ex.InnerException is null)
        {
            return (null, $"The proof's verificationMethod names no usable key: {ex.Message}");
        }
    }

    /// <summary>
    /// Binds the signature suite (selected from the attacker-controlled <c>proof.Type</c>) to the key
    /// the DID actually resolves to: the suite's <c>KeyType</c> must equal the
    /// <see cref="ResolvedKey.KeyType"/> exactly (Issue #68). The proof type is part of the signed
    /// payload, so tampering already breaks the signature, and key importers reject cross-curve bytes —
    /// but this explicit, fail-closed guard self-documents the invariant and future-proofs against
    /// custom resolvers that might erode those downstream protections.
    /// <para>
    /// This couples two vocabularies by design: an <see cref="IDidResolver"/> MUST emit the exact
    /// <see cref="ResolvedKey.KeyType"/> string the matching suite uses
    /// (e.g. <c>Ed25519VerificationKey2020</c>), not a synonym (<c>Multikey</c>, <c>JsonWebKey2020</c>,
    /// <c>Ed25519VerificationKey2018</c>). The in-library pairs already align —
    /// <c>DidKeyResolver.MapKeyType</c> ↔ <c>ZcapSuiteCatalog</c> — and the contract
    /// is documented on both members. The single source of truth for the two verify paths.
    /// </para>
    /// </summary>
    private static bool KeyTypeMatches(ZcapSuiteInfo suite, ResolvedKey resolvedKey) =>
        string.Equals(suite.KeyType, resolvedKey.KeyType, StringComparison.Ordinal);

    /// <summary>
    /// Verifies a capability delegation chain.
    /// Implements the chain verification algorithm from W3C ZCAP-LD spec section 6.1.
    /// For a first-level (or deeper) delegation the root is referenced by id only, so this overload
    /// succeeds only when an <see cref="IRootCapabilityResolver"/> is configured; otherwise use
    /// <see cref="VerifyCapabilityChainAsync(Capability, Capability)"/> to supply the root explicitly.
    /// </summary>
    public async Task<bool> VerifyCapabilityChainAsync(Capability capability)
        => (await VerifyCapabilityChainDetailedAsync(capability)).IsValid;

    /// <inheritdoc />
    public async Task<bool> VerifyCapabilityChainAsync(Capability capability, Capability rootCapability)
        => (await VerifyCapabilityChainDetailedAsync(capability, rootCapability)).IsValid;

    /// <inheritdoc />
    public Task<VerificationResult> VerifyCapabilityChainDetailedAsync(Capability capability)
        => LogDenial(VerifyCapabilityChainCoreAsync(capability, explicitRoot: null),
            "VerifyCapabilityChain", capability?.Id);

    /// <inheritdoc />
    public Task<VerificationResult> VerifyCapabilityChainDetailedAsync(Capability capability, Capability rootCapability)
    {
        if (rootCapability == null)
            throw new ArgumentNullException(nameof(rootCapability));
        return LogDenial(VerifyCapabilityChainCoreAsync(capability, rootCapability),
            "VerifyCapabilityChain", capability?.Id);
    }

    private async Task<VerificationResult> VerifyCapabilityChainCoreAsync(Capability capability, Capability? explicitRoot)
    {
        if (capability == null)
            throw new ArgumentNullException(nameof(capability));

        try
        {
            // Build the complete chain from leaf to root, then verify it. Split so callers that
            // also need the built chain (revocation authorization, invocation verification)
            // can build once and reuse it instead of rebuilding (see VerifyBuiltChainAsync callers).
            if ((CapabilityProfile.Validate(capability, caveats: _caveats) ?? CapabilityProfile.Validate(explicitRoot, caveats: _caveats)) is { } profileFailure)
                return profileFailure;
            var (result, chain) = await BuildAndVerifyChainAsync(capability, explicitRoot);
            if (chain is null)
                return result;

            // A valid chain with caveats is authentic but not authorized: only invocation verification
            // enforces caveats (#157). The authenticated caveats are returned for inspection.
            var grants = CollectCaveatGrants(chain);
            return grants.Count == 0 ? result : CaveatEnforcementRequired(grants);
        }
        catch (Exception ex)
        {
            // Fail closed, but record the cause so a config/transient fault (an unbuildable chain,
            // a missing canonicalizer, a DID-resolution error) is distinguishable from an invalid
            // capability (Issue #64). Surface it as CouldNotVerify so callers can tell "couldn't
            // check" from "invalid" (Issue #70).
            LogFailedClosed(ex,
                "VerifyCapabilityChainAsync failed closed for capability {CapabilityId}", capability.Id);
            return VerificationResult.Fail(VerificationOutcome.CouldNotVerify, ex.Message);
        }
    }

    /// <summary>
    /// Verifies an already-built root→leaf capability chain: length bound, per-link revocation,
    /// per-link delegation proof / attenuation / expiry, and root shape.
    /// Fully fail-closed — any unexpected failure yields <c>false</c>. Callers that have already
    /// built the chain (e.g. <see cref="AuthorizeRevocationAsync"/>, <see cref="VerifyInvocationAsync(Invocation, Capability)"/>)
    /// pass it here to avoid a redundant rebuild.
    /// <para>
    /// <paramref name="applyExpirationCeiling"/> gates the opt-in verifier-side 3-month delegated
    /// expiration ceiling (Issue #73). Default <see langword="true"/> for the invocation and
    /// chain-verification paths; the revocation-authorization path passes <see langword="false"/> so a
    /// long-lived delegation can always be revoked (the ceiling is a SHOULD on accepting/invoking a
    /// zcap, never a reason to refuse removing one). It is a no-op unless
    /// <see cref="VerificationPolicy.EnforceMaxDelegationExpiration"/> is also enabled.
    /// </para>
    /// <para>
    /// <paramref name="applyCreatedCheck"/> gates the per-link delegation-proof <c>created</c> soundness
    /// check (Issue #99). Default <see langword="true"/>; the revocation-authorization path passes
    /// <see langword="false"/> for the same reason as the ceiling — a delegation with a malformed
    /// <c>created</c> must stay revocable.
    /// </para>
    /// <para>
    /// <paramref name="applyProofExpiry"/> gates the per-link check of the delegation proof's own
    /// <c>expires</c> (#176), and <paramref name="requireDelegatedExpires"/> the refusal of a delegated link
    /// whose <c>expires</c> is missing or unreadable (#185). The revocation-authorization path skips both for
    /// that reason too.
    /// </para>
    /// <para>
    /// <paramref name="applyCaveatPolicy"/> gates caveat policy (<see cref="Caveat.Validate"/> and
    /// <see cref="Caveat.IsAttenuationOf"/>); the revocation path passes <see langword="false"/> and
    /// keeps only caveat integrity, which signature verification needs (#157).
    /// </para>
    /// </summary>
    private async Task<VerificationResult> VerifyBuiltChainAsync(
        List<Capability> chain, IReadOnlyList<Proof?> linkProofs, ChainSearch search,
        bool applyExpirationCeiling = true, bool applyCreatedCheck = true, bool requireDelegatedExpires = true,
        bool applyCaveatPolicy = true, bool applyProofExpiry = true)
    {
        search.ReachedLeaf = false;
        try
        {
            // 1. Check chain length (MUST limit, SHOULD be max 10)
            if (chain.Count > MaxChainLength)
            {
                return VerificationResult.Fail(VerificationOutcome.ChainTooLong,
                    $"Delegation chain length {chain.Count} exceeds the maximum of {MaxChainLength}.");
            }

            // 2. Profile check for every capability in the chain. Revocation is step 5, after each link's
            // proof has verified: a record is scoped to the delegator that signed the link, and only a
            // verified proof says who that is (#158).
            foreach (var chainCapability in chain)
            {
                if (!search.Validated.Contains(chainCapability))
                {
                    if (CapabilityProfile.Validate(chainCapability, caveats: _caveats) is { } profileFailure)
                        return profileFailure;
                    search.Validated.Add(chainCapability);
                }
            }

            // Snapshot the opt-in expiration ceiling once for the whole chain (Issue #73; PR #102
            // review): every delegated link is compared against the same instant rather than re-reading
            // the clock per link, and AddMonths is never evaluated when the policy is off (or on the
            // revocation path). Null means "do not apply the ceiling".
            DateTime? expirationCeilingCutoff = (applyExpirationCeiling && _policy.EnforceMaxDelegationExpiration)
                ? DateTime.UtcNow.AddMonths(_policy.MaxDelegationExpirationMonths)
                : null;

            // 3. Verify each link in the chain
            for (int i = 1; i < chain.Count; i++)
            {
                var parent = chain[i - 1];
                var child = chain[i];
                search.ReachedLeaf = i == chain.Count - 1;

                // R-CTX-2 (MUST): a delegated zcap's @context is an array whose FIRST entry is the
                // zcap-ld context, and which includes the signing suite's context so the proof terms
                // (type/proofValue/proofPurpose) JSON-LD-expand to the same RDF terms the spec
                // reference impl produces. Checked before the signature so a malformed context
                // surfaces as MalformedCapability rather than InvalidSignature. (Under RDFC the
                // @context is part of the signed N-Quads, so this is also defense-in-depth.)
                var childContext = AsArrayContext(child.Context);
                if (childContext is null || childContext.Count == 0 || childContext[0] != ZcapV1Context)
                    return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                        $"Delegated capability '{child.Id}' @context MUST be an array beginning with \"{ZcapV1Context}\".");

                // An unknown/absent proof type yields a null suite context — skip the suite-context
                // assertion deliberately (the signature gate below rejects an unknown suite anyway);
                // the check only applies when we know which suite context the proof terms require.
                var linkProof = linkProofs[i];
                var suiteContextUrl = ZcapSuiteCatalog.GetByProofType(linkProof?.Type)?.ContextUrl;
                if (suiteContextUrl is not null && !childContext.Contains(suiteContextUrl))
                    return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                        $"Delegated capability '{child.Id}' @context MUST include the signing suite context " +
                        $"'{suiteContextUrl}'.");

                // Verify the delegation proof that named this parent, and only that one: another proof
                // in the set names its own chain and is tried as its own candidate (#157). Propagate the
                // specific reason (signature / authorization / attenuation / expiry) so a broken link
                // surfaces precisely (Issue #70).
                VerificationResult linkResult;
                if (linkProof is null)
                {
                    linkResult = VerificationResult.Fail(VerificationOutcome.InvalidDelegation,
                        $"No delegation proof of '{child.Id}' names its parent.");
                }
                else
                {
                    var linkKey = search.LinkKey(child, linkProof, parent);
                    if (!search.Links.TryGetValue(linkKey, out linkResult!))
                    {
                        linkResult = await VerifySingleDelegationProofAsync(
                            child, linkProof, parent, requireParentAuthorization: true,
                            applyCreatedCheck: applyCreatedCheck, applyCaveatPolicy: applyCaveatPolicy,
                            applyProofExpiry: applyProofExpiry, requireDelegatedExpires: requireDelegatedExpires,
                            controllers: search.Controllers);
                        // A failed key lookup says nothing about the link, so another candidate that shares it
                        // asks again (#179). Each candidate stops at its first fault, so MaxChainCandidates bounds
                        // the lookups. A later fault is memoized: asking again would repeat the signature check.
                        if (!linkResult.KeyLookupFaulted)
                            search.Links[linkKey] = linkResult;
                    }
                }
                if (!linkResult.IsValid)
                    return linkResult;

                // Verify attenuation (child is more restrictive than parent)
                if (!ValidateAttenuation(child, parent))
                    return VerificationResult.Fail(VerificationOutcome.AttenuationViolation,
                        $"Capability '{child.Id}' exceeds the authority of its parent '{parent.Id}'.");

                // Verify expiration hasn't passed. Null only for revocation: VerifySingleDelegationProofAsync has
                // refused a missing or unreadable date otherwise (#185).
                var childExpiresAt = child.ExpiresAt;
                if (childExpiresAt.HasValue && childExpiresAt.Value < DateTime.UtcNow)
                    return VerificationResult.Fail(VerificationOutcome.Expired,
                        $"Capability '{child.Id}' in the chain has expired.");

                // Verifier-side SHOULD (opt-in): bound each delegated link's expiration to
                // MaxDelegationExpirationMonths in the future, measured at verification time (Issue #73).
                // This is the spec-correct home for the 3-month ceiling — the create-time hard throw was
                // removed in #61. Off by default (it is a SHOULD and can reject legitimately long-lived
                // delegations); skipped entirely on the revocation-authorization path so a long-lived
                // delegation remains revocable (cutoff is null then). Applied to EVERY delegated link
                // (chain[1..], i.e. the invoked leaf and every intermediate), not just the invoked leaf:
                // the verifier stores each link's revocation until that link expires, so the
                // storage-burden bound the SHOULD exists for must hold for the whole chain — and under
                // attenuation (child expires ≤ parent) the ancestors are the longest-lived links.
                if (expirationCeilingCutoff is { } ceiling)
                {
                    // A delegated zcap with no `expires` is effectively unbounded — strictly worse for
                    // the storage burden this ceiling caps (and the spec independently MUSTs that
                    // delegated zcaps carry an expiration). Treat "missing" as "infinitely far out" and
                    // reject it under this policy, otherwise the trivial bypass (omit `expires`) defeats
                    // the feature for an operator who enabled it expecting a bound.
                    if (!childExpiresAt.HasValue)
                        return VerificationResult.Fail(VerificationOutcome.ExpirationTooFarInFuture,
                            $"Delegated capability '{child.Id}' has no expiration; the verifier's policy " +
                            $"requires it to expire within {_policy.MaxDelegationExpirationMonths} month(s).");

                    if (childExpiresAt.Value > ceiling)
                        return VerificationResult.Fail(VerificationOutcome.ExpirationTooFarInFuture,
                            $"Capability '{child.Id}' expires more than {_policy.MaxDelegationExpirationMonths} " +
                            "month(s) in the future, exceeding the verifier's policy ceiling.");
                }

            }

            // 4. Verify root capability (should have no proof)
            var root = chain[0];
            if (root.Proof != null)
                return VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                    "Root capability MUST NOT include a delegation proof.");

            // A later link's resolver may have been slow, and unlike the capabilities' own dates, which attenuation
            // orders, an earlier proof's `expires` may be the first to pass (#176).
            if (applyProofExpiry &&
                linkProofs.Select(proof => proof is null ? null : CheckDelegationProofExpires(proof))
                    .FirstOrDefault(failure => failure is not null) is { } passedMeanwhile)
                return passedMeanwhile;

            // 5. Revocation for every link in one store read (#158): the root in the root scope and each
            // delegated link under the delegator of the proof that just verified it, the scope the signed
            // revocation path records in. An unscoped (legacy or operator) record for any id in the chain
            // also revokes it. Deliberately not memoized across candidates by bare id: a record is per
            // (id, scope), and a junk proof naming another delegator must not shadow the genuine answer.
            // A revocation leaves the leaf's own record out, so that a chain already recorded can be revoked
            // again: after a partial revocation, the retry has to get past the chains that are done (#195).
            var lookups = ChainRevocationLookups(chain, linkProofs);
            if (search.ForRevocation)
                lookups.RemoveAt(lookups.Count - 1);
            if (lookups.Count > 0 && await _revocationService.FindRevocationAsync(lookups) is { } revoked)
            {
                // An ancestor's record that lapses before the leaf does only suspends the chain.
                if (search.ForRevocation && !await IsRevokedForGoodAsync(lookups, chain[^1].ExpiresAt))
                    search.MarkOutOfReach(RevocationScope.ForDelegationProof(linkProofs[^1]!), linkProofs);
                return VerificationResult.Fail(VerificationOutcome.Revoked,
                    $"Capability '{revoked.CapabilityId}' in the chain has been revoked.");
            }

            return VerificationResult.Valid;
        }
        catch (Exception ex)
        {
            // Fail closed, but record the cause so a misconfiguration/transient fault is
            // distinguishable from an invalid chain (Issue #64). This helper only has the built
            // chain in scope, so key the diagnostic on the leaf capability being verified. Surface it
            // as CouldNotVerify so callers can tell "couldn't check" from "invalid" (Issue #70).
            const string template = "Chain verification failed closed for leaf capability {CapabilityId}";
            var leafId = chain.Count > 0 ? chain[^1].Id : "(empty chain)";
            if (search.ForRevocation && RevocationScope.TryForDelegationProof(linkProofs.LastOrDefault(), out _))
            {
                // A revocation logs what kept its chains from being checked once, at the end (#195).
                _logger.LogDebug(ex, template, leafId);
                return new() { Outcome = VerificationOutcome.CouldNotVerify, Message = ex.Message, Fault = ex };
            }

            LogFailedClosed(ex, template, leafId);
            return VerificationResult.Fail(VerificationOutcome.CouldNotVerify, ex.Message);
        }
    }

    /// <summary>
    /// Resolves a DID to its public key for verification.
    /// Delegates to the configured <see cref="IDidResolver"/>.
    /// </summary>
    public async Task<ResolvedKey> ResolvePublicKeyAsync(string did)
    {
        if (string.IsNullOrEmpty(did))
            throw new ArgumentException("DID cannot be null or empty", nameof(did));

        return await _didResolver.ResolvePublicKeyAsync(did);
    }

    /// <summary>
    /// One root→leaf chain that a capability's proofs name, with the delegation proof of each link whose
    /// <c>capabilityChain</c> resolved that link's parent (<see langword="null"/> for the root), or the
    /// reason the chain could not be built, or the failure of a link whose proofs are all past their own
    /// <c>expires</c> (#176). The leaf's proof is the last one, also when the chain could not be built.
    /// </summary>
    private sealed record ChainCandidate(
        List<Capability> Chain, Proof?[] LinkProofs, CapabilityValidationException? BuildFailure,
        VerificationResult? Lapsed = null);

    /// <summary>
    /// Work shared by the candidates of one chain search. Candidates usually share their links (the
    /// proofs of a set embed copies of the same ancestors), so each result is computed once per call:
    /// a link's verification by the RFC 8785 content of child, proof and parent, roots by id, profile
    /// validation by reference, and what a revocation learnt about controllers.
    /// Everything memoized depends only on that input and on verifier state that is fixed for the call, so a
    /// link whose key lookup faulted is not memoized (#179).
    /// </summary>
    private sealed class ChainSearch
    {
        private readonly Dictionary<object, string> _contentKeys = new(ReferenceEqualityComparer.Instance);

        public Dictionary<string, VerificationResult> Links { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, Capability> Roots { get; } = new(StringComparer.Ordinal);
        public HashSet<Capability> Validated { get; } = new(ReferenceEqualityComparer.Instance);

        /// <summary>Set when the search looks for every chain to revoke instead of one to accept (#195).</summary>
        public ControllerAnswers? Controllers { get; init; }

        public bool ForRevocation => Controllers is not null;

        /// <summary>The roots that a revocation could not look up. Each is asked for once in a search.</summary>
        public Dictionary<string, CapabilityValidationException> UnreachableRoots { get; } = new(StringComparer.Ordinal);

        /// <summary>The search met a proof past its own <c>expires</c> (or with an unparseable one).</summary>
        public bool HasExpiredProof { get; set; }

        /// <summary>
        /// Read every capability <see cref="AsSigned"/>, which can give more chains than verification follows. A search
        /// without this tries the same chains in the same order as verification, and only notes in
        /// <see cref="HasRespelling"/> that it met something written differently.
        /// </summary>
        public bool ReadsAsSigned { get; init; }

        /// <summary>The search met an embedded parent that <see cref="AsSigned"/> changes.</summary>
        public bool HasRespelling { get; set; }

        /// <summary>The search stopped at <see cref="MaxChainCandidates"/>, with chains left.</summary>
        public bool Cut { get; set; }

        /// <summary>
        /// The chains that a fault kept from being checked, or from being judged for the revoker, by the scope the
        /// leaf's proof is revoked in, with the fault to report. Only a record in that scope settles the entry. A
        /// refusal on another chain does not: it was judged against another parent.
        /// </summary>
        public Dictionary<RevocationScope, VerificationResult> Unchecked { get; init; } = [];

        /// <summary>The scopes of the chains that verify, or may do so later, but are not the revoker's to revoke.</summary>
        public HashSet<RevocationScope> OutOfReach { get; init; } = [];

        /// <summary>
        /// The leaf's proofs whose chain gave no answer above the leaf, with the fault to report if the leaf's signer
        /// did sign the proof. Only that signature decides what they count for, and the chain was not followed to it.
        /// Either a lookup failed, or the chain is written in a form this verifier refuses to read. RDFC signs
        /// statements, not their spelling, so the same proof may verify in another copy. A chain with a signature that
        /// does not verify is one of the latter: nothing tells a forged proof from one that DataProofs refuses as it is
        /// written here.
        /// </summary>
        public Dictionary<Proof, VerificationResult> Undecided { get; } = new(ReferenceEqualityComparer.Instance);

        /// <summary>
        /// The chain last checked verified up to the leaf's own link, so its result is about that link or what follows.
        /// </summary>
        public bool ReachedLeaf { get; set; }

        public void MarkUndecided(Proof? leafProof, string message, Exception? fault = null)
        {
            if (leafProof is not null)
                Undecided[leafProof] = WorseFault(Undecided.GetValueOrDefault(leafProof), new()
                {
                    Outcome = VerificationOutcome.CouldNotVerify, Message = message,
                    Fault = fault ?? new CapabilityValidationException(ForLog(message))
                });
        }

        /// <summary>
        /// A chain past a proof's own <c>expires</c> does not count: this verifier refuses it in every copy (#176).
        /// One whose date cannot be read does, because a 6.x verifier that shares the store never reads it (#185).
        /// </summary>
        public void MarkOutOfReach(RevocationScope scope, IReadOnlyList<Proof?> linkProofs)
        {
            if (linkProofs.All(proof => proof is null || ReadProofExpiry(proof) != ProofExpiry.Passed))
                OutOfReach.Add(scope);
        }

        public void MarkUnchecked(Proof? leafProof, VerificationResult fault)
        {
            // Without a usable signer the proof cannot verify later either.
            if (RevocationScope.TryForDelegationProof(leafProof, out var scope))
                MarkUnchecked(scope, fault);
        }

        public void MarkUnchecked(RevocationScope scope, VerificationResult fault)
            => Unchecked[scope] = WorseFault(Unchecked.GetValueOrDefault(scope), fault);

        public string LinkKey(Capability child, Proof proof, Capability parent)
            => $"{ContentKey(child)}|{ContentKey(proof)}|{ContentKey(parent)}";

        /// <summary>
        /// Whether two <c>capabilityChain</c>s name the same ancestors and embed the same parent. A chain of one
        /// names only the root, which is the verifier's own, so there the id says it all.
        /// </summary>
        public bool IsSameChain(object[] first, object[] second)
            => ChainIds(first).SequenceEqual(ChainIds(second), StringComparer.Ordinal) &&
               (first.Length == 1 || ContentKey(first[^1]) == ContentKey(second[^1]));

        private string ContentKey(object value)
        {
            if (!_contentKeys.TryGetValue(value, out var key))
                _contentKeys[value] = key = Convert.ToHexString(SHA256.HashData(CanonicalForComparison(value)));
            return key;
        }
    }

    /// <summary>
    /// Builds and verifies the capability's chain. A proof set may name several chains (for example two
    /// representations of the same parent), and the capability is valid when at least one delegation
    /// proof verifies together with the chain it names. Candidates are tried depth first in proof order
    /// (one per proof when every link has a single proof), at most <see cref="MaxChainCandidates"/> of
    /// them. Returns the first chain that verifies. Otherwise a chain found revoked decides, then a fault,
    /// since a retry may succeed (#179), then the limit or the last candidate's failure, so neither a failed
    /// key lookup nor the order of the proofs hides a revocation, even if a chain beyond the limit might verify.
    /// A link whose proofs are all past their own <c>expires</c> is no candidate; it is reported if nothing else
    /// was tried (#176).
    /// A root resolver that throws while a chain is built still ends the search, unless it throws a
    /// <see cref="CapabilityValidationException"/> or the search is for a revocation, which fails that candidate only.
    /// When the last candidate could not be built its exception is
    /// rethrown, so a malformed single chain fails closed exactly as it did before proof sets were searched. <paramref name="accept"/>, when given, must
    /// also hold for a verified chain. A revocation accepts none, to see them all, and reads the rest of the
    /// answer from <paramref name="search"/>: what was left out, and why (#195).
    /// </summary>
    private async Task<(VerificationResult Result, List<Capability>? Chain)> BuildAndVerifyChainAsync(
        Capability capability, Capability? explicitRoot, bool applyExpirationCeiling = true,
        bool applyCreatedCheck = true, bool requireDelegatedExpires = true, bool applyCaveatPolicy = true,
        bool applyProofExpiry = true, ChainSearch? search = null,
        Func<List<Capability>, IReadOnlyList<Proof?>, Task<bool>>? accept = null)
    {
        VerificationResult? lastResult = null;
        VerificationResult? lapsed = null;
        CapabilityValidationException? lastFailure = null;
        VerificationResult? revoked = null;
        VerificationResult? fault = null;
        var examined = 0;
        search ??= new ChainSearch();
        await foreach (var candidate in ExtendChainAsync(
                           capability, [], [], expectedRootId: null, requiredChainIds: null, explicitRoot, search,
                           applyProofExpiry))
        {
            // Not a chain to verify, so it does not count toward the limit (#176).
            if (candidate.Lapsed is not null)
            {
                lapsed = candidate.Lapsed;
                continue;
            }

            if (++examined > MaxChainCandidates)
            {
                search.Cut = true;
                return (revoked ?? fault ?? VerificationResult.Fail(VerificationOutcome.InvalidDelegation,
                    $"None of the first {MaxChainCandidates} chains named by the capability's delegation proofs verified."), null);
            }

            if (candidate.BuildFailure is { } failure)
            {
                (lastFailure, lastResult) = (failure, null);
                if (!IsExpectedFailure(failure))
                    search.MarkUndecided(candidate.LinkProofs.LastOrDefault(), failure.Message, failure);
                continue;
            }

            var result = await VerifyBuiltChainAsync(
                candidate.Chain, candidate.LinkProofs, search, applyExpirationCeiling, applyCreatedCheck,
                requireDelegatedExpires, applyCaveatPolicy, applyProofExpiry);
            if (result.IsValid && (accept is null || await accept(candidate.Chain, candidate.LinkProofs)))
                return (result, candidate.Chain);
            // A date can pass while the chain is being checked, after its proof was followed as a live one.
            search.HasExpiredProof |= applyProofExpiry &&
                candidate.LinkProofs.Any(proof => proof is not null && ReadProofExpiry(proof) != ProofExpiry.NotPassed);
            if (result.Outcome == VerificationOutcome.Revoked)
                revoked ??= result;
            else if (result.Outcome == VerificationOutcome.CouldNotVerify)
            {
                fault = WorseFault(fault, result);
                if (search.ReachedLeaf)
                    search.MarkUnchecked(candidate.LinkProofs[^1], result);
                else
                    search.MarkUndecided(candidate.LinkProofs[^1], result.Message ?? "The chain could not be checked.", result.Fault);
            }
            else if (search.ForRevocation && (result.Outcome == VerificationOutcome.MalformedCapability ||
                     result.Outcome == VerificationOutcome.InvalidSignature && !search.ReachedLeaf))
                search.MarkUndecided(candidate.LinkProofs[^1], result.Message ?? "The chain is malformed.");
            (lastFailure, lastResult) = (null, result.IsValid
                ? VerificationResult.Fail(VerificationOutcome.InvalidDelegation, "The verified chain was not accepted.")
                : result);
        }

        if ((revoked ?? fault) is { } decisive)
            return (decisive, null);
        if (lastFailure is not null)
            ExceptionDispatchInfo.Throw(lastFailure);
        return (lastResult ?? lapsed ?? VerificationResult.Fail(VerificationOutcome.InvalidDelegation,
            "No delegation chain could be built."), null);
    }

    /// <summary>
    /// Enumerates the chains from <paramref name="current"/> up to the root, strictly validating each
    /// link's <c>capabilityChain</c> against the spec-exact shape (Issue #50). The root is referenced by id
    /// only, so it is obtained via <see cref="ResolveRootCapabilityAsync"/> (an explicit root, else the
    /// configured <see cref="IRootCapabilityResolver"/>, else fail closed). Each delegation proof is
    /// followed only with the parent its own chain names, and a parent is reached only through a proof
    /// naming exactly the ancestors its child lists, so an unverified proof can neither choose the parent
    /// another proof is judged against (#157) nor hide a valid chain.
    /// </summary>
    /// <param name="current">The capability whose parent this step resolves.</param>
    /// <param name="below">The links already walked, leaf first.</param>
    /// <param name="belowProofs">For each of <paramref name="below"/>, the proof that named its parent.</param>
    /// <param name="requiredChainIds">The ancestor ids the child lists before <paramref name="current"/>,
    /// which <paramref name="current"/>'s proof must name; <see langword="null"/> for the leaf.</param>
    /// <param name="expectedRootId">The root id the walk has committed to, once known.</param>
    /// <param name="explicitRoot">A root supplied by the caller, preferred over the resolver.</param>
    /// <param name="search">Work shared by the candidates of this search.</param>
    /// <param name="applyProofExpiry">Whether the candidates' delegation proofs must be within their own
    /// <c>expires</c> (#176), so that one past it need not be followed.</param>
    private async IAsyncEnumerable<ChainCandidate> ExtendChainAsync(
        Capability current, ImmutableList<Capability> below, ImmutableList<Proof?> belowProofs,
        string? expectedRootId, string[]? requiredChainIds, Capability? explicitRoot, ChainSearch search,
        bool applyProofExpiry)
    {
        ChainCandidate Failed(CapabilityValidationException failure, Proof? proof = null) => new(
            [], (proof is null ? belowProofs : belowProofs.Add(proof)).Reverse().ToArray(), failure);
        static ChainCandidate Complete(ImmutableList<Capability> leafFirst, ImmutableList<Proof?> proofs)
            => new(leafFirst.Reverse().ToList(), proofs.Reverse().ToArray(), null);

        if (string.IsNullOrWhiteSpace(current.Id))
        {
            yield return Failed(new CapabilityValidationException("Capability in chain is missing required id."));
            yield break;
        }

        if (!CanonicalIri.IsCanonical(current.Id))
        {
            yield return Failed(new CapabilityValidationException(
                $"Capability id '{current.Id}' in chain {CanonicalIri.RequirementMessage}."));
            yield break;
        }

        if (below.Any(link => string.Equals(link.Id, current.Id, StringComparison.Ordinal)))
        {
            yield return Failed(new CapabilityValidationException(
                $"Detected a cycle in capability chain at capability ID '{current.Id}'."));
            yield break;
        }

        var path = below.Add(current);

        // Bound the WORK, not just the final acceptance: stop walking as soon as the chain exceeds the
        // maximum length, BEFORE deserializing the next embedded parent. The over-length chain is still
        // returned so VerifyBuiltChainAsync rejects it with the precise ChainTooLong outcome; the root
        // invariants are skipped because it is rejected for length regardless.
        if (path.Count > MaxChainLength)
        {
            yield return Complete(path, belowProofs.Add(null));
            yield break;
        }

        if (string.IsNullOrEmpty(current.ParentCapability))
        {
            CapabilityValidationException? rootFailure = null;
            if (!string.IsNullOrWhiteSpace(expectedRootId) &&
                !string.Equals(expectedRootId, current.Id, StringComparison.Ordinal))
            {
                rootFailure = new CapabilityValidationException(
                    $"Root capability ID '{current.Id}' does not match capabilityChain root ID '{expectedRootId}'.");
            }
            else
            {
                // Structural root invariants (shared with the standalone proof path); also covers a
                // direct-root verification, where the leaf IS the root and no resolver is consulted.
                try
                {
                    ValidateRootCapabilityInvariants(current, _policy.RejectUnknownRootFields);
                }
                catch (CapabilityValidationException ex)
                {
                    rootFailure = ex;
                }
            }

            yield return rootFailure is null ? Complete(path, belowProofs.Add(null)) : Failed(rootFailure);
            yield break;
        }

        var proofs = current.Proof?.DelegationProofs()
            .Where(proof => proof.CapabilityChain is { Length: > 0 } chain &&
                            (requiredChainIds is null || ChainIds(chain).SequenceEqual(requiredChainIds, StringComparer.Ordinal)))
            .ToList() ?? [];
        if (proofs.Count == 0)
        {
            yield return Failed(new CapabilityValidationException(requiredChainIds is null
                ? "Delegated capability missing capabilityChain in proof"
                : "capabilityChain ancestor ids are not minimal/ordered per spec (must equal the parent's chain rendered by id)."));
            yield break;
        }

        // A proof whose own `expires` has passed or is malformed cannot verify, so it is not followed and does not
        // use up the candidate limit, here or above a link that has one that can (#176). This needs no resolver or
        // signature work, and the profile check has bounded the number of proofs.
        if (applyProofExpiry)
        {
            VerificationResult? lapsed = null;
            List<Proof> live = [];
            foreach (var proof in proofs)
            {
                if (CheckDelegationProofExpires(proof) is { } failure)
                    lapsed = failure;
                else
                    live.Add(proof);
            }

            search.HasExpiredProof |= lapsed is not null;
            if (live.Count == 0)
            {
                yield return new ChainCandidate([], [], null, lapsed);
                yield break;
            }

            proofs = live;
        }

        foreach (var proof in proofs)
        {
            var rawChain = proof.CapabilityChain!;
            string? chainRootId = null;
            Capability? parent = null;
            CapabilityValidationException? failure = null;
            try
            {
                // capabilityChain[0] MUST be the root id string, consistent across the whole walk.
                chainRootId = TryExtractStringValue(rawChain[0]);
                if (string.IsNullOrWhiteSpace(chainRootId))
                    throw new CapabilityValidationException(
                        "capabilityChain first entry MUST be the root capability ID string");
                if (expectedRootId is not null && !string.Equals(expectedRootId, chainRootId, StringComparison.Ordinal))
                    throw new CapabilityValidationException(
                        $"Inconsistent root capability IDs in capabilityChain. Expected '{expectedRootId}', got '{chainRootId}'.");

                // Strictly validate this link's chain shape and obtain its immediate parent (the resolved
                // root for a first-level delegation, the embedded last entry for a deeper one).
                parent = await ValidateChainShapeAndResolveParentAsync(rawChain, current, chainRootId, explicitRoot, search);
            }
            catch (Exception ex) when (ex is CapabilityValidationException or DelegationException
                                           or InvocationException or FormatException or JsonException || search.ForRevocation)
            {
                // Malformed input in this proof's chain (an embedded parent that does not parse, a
                // non-spec shape) fails this candidate only, classified as VerifySingleDelegationProofAsync
                // classifies it; other proofs are still tried. Infrastructure faults propagate, except in a
                // revocation, which records the chains it can check and reports the rest (#195).
                failure = ex as CapabilityValidationException ?? new CapabilityValidationException(ex.Message, ex);
            }

            if (failure is not null)
            {
                // The chain names the right parent, but not in the right form. A first-level chain that is in the
                // right form failed at the root, and that is the root resolver's answer.
                if (search.ForRevocation && IsExpectedFailure(failure) &&
                    string.Equals(ExtractCapabilityId(rawChain[^1]), current.ParentCapability, StringComparison.Ordinal) &&
                    !(rawChain.Length == 1 && TryExtractStringValue(rawChain[0]) is not null))
                    search.MarkUndecided(belowProofs.IsEmpty ? proof : belowProofs[0]!, failure.Message);
                yield return Failed(failure, proof);
                continue;
            }

            // A deeper parent must itself be reached through a proof naming exactly these ancestors.
            var parentChainIds = string.Equals(current.ParentCapability, chainRootId, StringComparison.Ordinal)
                ? null
                : rawChain[..^1].Select(entry => TryExtractStringValue(entry) ?? string.Empty).ToArray();
            await foreach (var candidate in ExtendChainAsync(
                               parent!, path, belowProofs.Add(proof), chainRootId, parentChainIds, explicitRoot, search,
                               applyProofExpiry))
                yield return candidate;
        }
    }

    /// <summary>A <c>capabilityChain</c> rendered by id: strings as written, an embedded capability by its id.</summary>
    private static string[] ChainIds(object[] chain)
        => chain.Select(entry => ExtractCapabilityId(entry) ?? string.Empty).ToArray();

    /// <summary>
    /// Strictly validates one delegated capability's <c>capabilityChain</c> against the spec-exact
    /// shape and returns its immediate parent. For a first-level delegation the chain MUST be exactly
    /// <c>[rootId]</c> and the parent is the resolved root; for a deeper delegation the chain MUST be
    /// <c>[rootId, ...ancestorIds, {immediateParent}]</c> — the parent embedded as the last entry,
    /// every earlier entry an ancestor id string (root and ancestors by reference only, never
    /// embedded), with no duplicates, the immediate parent never also referenced by id, and the
    /// ancestor-id prefix exactly equal to the parent's own chain rendered by id (order + minimality).
    /// </summary>
    private async Task<Capability> ValidateChainShapeAndResolveParentAsync(
        object[] rawChain, Capability current, string chainRootId, Capability? explicitRoot,
        ChainSearch? search = null)
    {
        var parentId = current.ParentCapability!;

        // Every id the chain names is a revocation key; only the normalized form is signed. The check canonicalizes
        // each id, so the chain search leaves the ancestors' to ExtendChainAsync: a chain is complete only when every
        // id listed here equals that of a link it has visited and checked. Otherwise links that have lapsed, which do
        // not count toward the limit, could buy one canonicalization per listed id (#176).
        void RequireCanonicalIds()
        {
            if (rawChain.Any(entry => !CanonicalIri.IsCanonical(ExtractCapabilityId(entry))))
                throw new CapabilityValidationException(
                    $"Every capabilityChain id {CanonicalIri.RequirementMessage}.");
        }

        if (search is null)
            RequireCanonicalIds();

        // First-level delegation: the parent IS the root, referenced by id only -> chain is EXACTLY [rootId].
        if (string.Equals(parentId, chainRootId, StringComparison.Ordinal))
        {
            if (rawChain.Length != 1)
            {
                throw new CapabilityValidationException(
                    "First-level delegation capabilityChain MUST be exactly [rootCapabilityId] (root referenced by id only).");
            }

            RequireCanonicalIds(); // the root's id, before the resolver is asked for it
            if (search is null)
                return await ResolveRootCapabilityAsync(chainRootId, explicitRoot);
            if (search.Roots.TryGetValue(chainRootId, out var root))
                return root;
            if (search.UnreachableRoots.TryGetValue(chainRootId, out var known))
                throw new CapabilityValidationException(known.Message, known.InnerException!);
            try
            {
                return search.Roots[chainRootId] = await ResolveRootCapabilityAsync(
                    chainRootId, explicitRoot, markFaults: search.ForRevocation);
            }
            catch (InvalidOperationException ex) when (search.ForRevocation)
            {
                search.UnreachableRoots[chainRootId] = new CapabilityValidationException(ex.Message, ex);
                throw;
            }
        }

        // Deeper delegation: [rootId, ...ancestorIds, {immediate parent embedded}].
        if (rawChain.Length < 2)
        {
            throw new CapabilityValidationException(
                "Delegated capabilityChain MUST include the root id and the embedded immediate parent capability object.");
        }

        // The last entry MUST embed the immediate parent.
        if (!TryDeserializeCapability(rawChain[^1], out var embeddedParent) || embeddedParent == null)
        {
            throw new CapabilityValidationException(
                "capabilityChain last entry MUST embed the immediate parent capability object.");
        }

        if (string.IsNullOrEmpty(embeddedParent.Id) ||
            !string.Equals(embeddedParent.Id, parentId, StringComparison.Ordinal))
        {
            throw new CapabilityValidationException(
                $"Embedded parent capability ID '{embeddedParent.Id}' does not match parentCapability '{parentId}'.");
        }

        if (search is { ReadsAsSigned: true })
            embeddedParent = AsSigned(embeddedParent);
        else if (search is { ForRevocation: true })
            search.HasRespelling |= IsRespelled(embeddedParent);

        // Every entry before the embedded parent MUST be an ancestor id STRING — never an embedded
        // object (root and ancestors are by reference only), with no duplicates, and the immediate
        // parent MUST NOT also appear here (reject parent-both-id-and-embedded).
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < rawChain.Length - 1; i++)
        {
            var id = TryExtractStringValue(rawChain[i]);
            if (string.IsNullOrEmpty(id))
            {
                throw new CapabilityValidationException(
                    "capabilityChain ancestor entries MUST be id strings; an embedded ancestor (including the root) is not allowed.");
            }

            if (!seen.Add(id))
            {
                throw new CapabilityValidationException(
                    $"capabilityChain contains a duplicate ancestor id '{id}'.");
            }

            if (string.Equals(id, parentId, StringComparison.Ordinal))
            {
                throw new CapabilityValidationException(
                    "Immediate parent MUST be embedded only, not also referenced by id in capabilityChain.");
            }
        }

        // Order + minimality: this chain's ancestor-id prefix MUST equal the embedded parent's own
        // chain rendered by id (root + the parent's ancestors). This binds each level to its parent's
        // chain, rejecting injected, reordered, or extra ancestor ids. A parent with several delegation
        // proofs may name different chains; the chain walk then follows only the proofs naming this one.
        var parentChains = embeddedParent.Proof?.DelegationProofs()
            .Where(p => p.CapabilityChain is { Length: > 0 })
            .Select(p => ChainIds(p.CapabilityChain!))
            .ToList() ?? [];
        if (parentChains.Count == 0)
            parentChains.Add(new[] { chainRootId });
        var actualPrefix = rawChain.Take(rawChain.Length - 1).Select(e => TryExtractStringValue(e) ?? string.Empty).ToArray();
        if (!parentChains.Any(expectedPrefix => expectedPrefix.SequenceEqual(actualPrefix, StringComparer.Ordinal)))
        {
            throw new CapabilityValidationException(
                "capabilityChain ancestor ids are not minimal/ordered per spec (must equal the parent's chain rendered by id).");
        }

        return embeddedParent;
    }

    /// <summary>
    /// Validates that child capability is more restrictive than parent (attenuation)
    /// </summary>
    private bool ValidateAttenuation(Capability child, Capability parent)
    {
        // 1. Invocation target must match or be a valid prefix of parent
        if (!IsValidInvocationTarget(child.InvocationTarget, parent.InvocationTarget))
            return false;

        // 2. Expiration must not be later than parent
        var childExpires = child.ExpiresAt;
        var parentExpires = parent.ExpiresAt;
        if (childExpires.HasValue && parentExpires.HasValue)
        {
            if (childExpires.Value > parentExpires.Value)
                return false;
        }

        // 3. Allowed actions: when the parent restricts actions, the child MUST also restrict to a
        // subset. A child that OMITS allowedAction under a restricting parent is NOT a valid
        // attenuation — it would widen authority back to "any action" (the omit-to-widen bypass).
        // Matches @digitalbazaar/zcap hasValidAllowedAction (an undefined child allowedAction under
        // a restricting parent is rejected). A parent with no allowedAction is unrestricted, so a
        // first-level child of an action-less root may legitimately omit it.
        if (parent.AllowedAction is { Length: > 0 } parentActions)
        {
            if (child.AllowedAction is not { Length: > 0 } childActions ||
                !childActions.All(action => parentActions.Contains(action)))
                return false;
        }

        return true;
    }

    /// <summary>
    /// Caveat attenuation for one delegation link (#157): both capabilities' caveats must be
    /// registered and well formed, and every caveat type the parent carries must be restated by the
    /// child and narrowed (<see cref="Caveat.IsAttenuationOf"/>). A child may add caveat types.
    /// With <paramref name="applyPolicy"/> false (revocation) only integrity is checked.
    /// </summary>
    private VerificationResult? CheckCaveatAttenuation(Capability child, Capability parent, bool applyPolicy)
    {
        if (CaveatCodec.TryRead(child, _caveats, applyPolicy, out var childCaveats) is { } childFailure)
            return childFailure;
        if (CaveatCodec.TryRead(parent, _caveats, applyPolicy, out var parentCaveats) is { } parentFailure)
            return parentFailure;
        if (!applyPolicy)
            return null;

        foreach (var parentCaveat in parentCaveats)
        {
            var type = parentCaveat.Registration.Type;
            if (childCaveats.FirstOrDefault(entry => entry.Registration.Type == type)?.Value is not { } childCaveat)
                return VerificationResult.Fail(VerificationOutcome.AttenuationViolation,
                    $"Capability '{child.Id}' drops its parent's '{type}' caveat.");

            bool narrows;
            try
            {
                narrows = CaveatJsonEncoder.Outside(() => childCaveat.IsAttenuationOf(parentCaveat.Value!));
            }
            catch (Exception ex)
            {
                LogFailedClosed(ex, "Caveat {CaveatType} attenuation check failed for {CapabilityId}", type, child.Id);
                return VerificationResult.Fail(VerificationOutcome.CouldNotVerify,
                    $"The '{type}' attenuation rule failed: {ex.Message}");
            }

            if (!narrows)
                return VerificationResult.Fail(VerificationOutcome.AttenuationViolation,
                    $"Capability '{child.Id}' widens its parent's '{type}' caveat.");
        }

        return null;
    }

    /// <summary>
    /// The authenticated caveats of a verified chain, root side first, each keyed by the ids from the
    /// root to its capability. Empty when no caveat registry is configured.
    /// </summary>
    private IReadOnlyList<CaveatGrant> CollectCaveatGrants(List<Capability> chain)
    {
        var grants = new List<CaveatGrant>();
        if (_caveats is null)
            return grants;

        for (var i = 1; i < chain.Count; i++)
        {
            if (CaveatCodec.TryRead(chain[i], _caveats, materialize: true, out var entries) is { } failure)
                throw new CapabilityValidationException(failure.Message ?? "A verified capability's caveats are invalid.");
            if (entries.Count == 0)
                continue;
            var key = CaveatCodec.GrantKey(chain.Take(i + 1).Select(link => link.Id));
            grants.AddRange(entries.Select(entry => new CaveatGrant(chain[i].Id, key, entry.Value!)));
        }

        return grants;
    }

    /// <summary>The non-authorizing result for a valid chain that carries caveats (#157).</summary>
    private static VerificationResult CaveatEnforcementRequired(IReadOnlyList<CaveatGrant>? grants)
        => new()
        {
            Outcome = VerificationOutcome.CaveatEnforcementRequired,
            Message = "The chain is valid but carries caveats, which only invocation verification enforces.",
            Caveats = grants,
        };

    /// <summary>Fails when a caveat type in the chain has no handler at this verifier.</summary>
    private VerificationResult? RequireCaveatHandlers(IReadOnlyList<CaveatGrant> grants)
        => CaveatJsonEncoder.Outside(() => grants.Select(grant => grant.Caveat.Type)
                .FirstOrDefault(type => !_caveatHandlers.ContainsKey(type))) is { } missing
            ? VerificationResult.Fail(VerificationOutcome.UnsupportedCaveat,
                $"No caveat handler is registered for '{missing}', so this verifier cannot enforce it.")
            : null;

    /// <summary>
    /// Runs the caveat handlers after every other check has passed, in ordinal type order, stopping at
    /// the first denial and releasing the handlers that had already allowed the invocation.
    /// </summary>
    private async Task<VerificationResult?> EnforceCaveatsAsync(
        IReadOnlyList<CaveatGrant> grants, List<Capability> chain, string action, string target,
        string invocationId, string verificationMethod, DateTime created)
    {
        var allowed = new List<(ICaveatHandler Handler, CaveatEnforcementContext Context)>();
        foreach (var group in grants.GroupBy(grant => grant.Caveat.Type).OrderBy(group => group.Key, StringComparer.Ordinal))
        {
            var handler = _caveatHandlers[group.Key];
            var context = new CaveatEnforcementContext
            {
                CaveatType = group.Key,
                Grants = group.ToArray(),
                Chain = chain.ToArray(),
                RootCapabilityId = chain[0].Id,
                CapabilityAction = action,
                InvocationTarget = target,
                InvocationId = invocationId,
                VerificationMethod = verificationMethod,
                Created = created,
            };

            CaveatDecision decision;
            try
            {
                decision = await handler.EnforceAsync(context) ?? CaveatDecision.Deny("The caveat handler returned no decision.");
            }
            catch (Exception ex)
            {
                // Every exception, including a TaskCanceledException from a ledger timeout: there is
                // no caller token on this path, so cancellation is never the caller's (#151). The
                // earlier handlers' allowances must be released either way.
                await ReleaseCaveatsAsync(allowed);
                LogFailedClosed(ex, "Caveat handler for {CaveatType} failed closed for invocation {InvocationId}",
                    group.Key, invocationId);
                return VerificationResult.Fail(VerificationOutcome.CouldNotVerify,
                    $"The '{group.Key}' caveat handler failed: {ex.Message}");
            }

            if (!decision.IsSatisfied)
            {
                await ReleaseCaveatsAsync(allowed);
                return VerificationResult.Fail(VerificationOutcome.CaveatNotSatisfied,
                    decision.Reason ?? $"The '{group.Key}' caveat is not satisfied.");
            }

            allowed.Add((handler, context));
        }

        return null;
    }

    private async Task ReleaseCaveatsAsync(List<(ICaveatHandler Handler, CaveatEnforcementContext Context)> allowed)
    {
        foreach (var (handler, context) in allowed)
        {
            try
            {
                await handler.ReleaseAsync(context);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Caveat handler for {CaveatType} failed to release invocation {InvocationId}",
                    context.CaveatType, context.InvocationId);
            }
        }
    }

    /// <summary>
    /// Validates invocation target matches or is valid prefix of capability target
    /// Per spec: suffix MUST start with slash or question mark if no query exists,
    /// or ampersand when the capability target already contains a query.
    /// </summary>
    /// <remarks>Internal (not private) so the ordinal prefix matching can be unit-tested
    /// directly; the fail-closed call sites make a black-box test indistinguishable (Issue #74).</remarks>
    internal bool IsValidInvocationTarget(string invocationTarget, string capabilityTarget)
        => InvocationTargetPolicy.IsValid(invocationTarget, capabilityTarget, _policy.AllowTargetAttenuation);

    /// <summary>
    /// Checks if the proof's verification method is authorized by the capability's controller(s)
    /// for the given verification relationship (<see cref="VerificationRelationship.CapabilityInvocation"/>
    /// for an invocation, <see cref="VerificationRelationship.CapabilityDelegation"/> for a delegation).
    /// A capability may have multiple controllers; the proof is authorized when ANY one of them
    /// authorizes the verification method for that relationship.
    /// </summary>
    /// <remarks>
    /// Resolves each controller's DID document via <see cref="IVerificationRelationshipResolver"/>
    /// and confirms the verification method appears in the requested relationship — closing the
    /// remaining, architectural part of Issue #65. Unlike the prior DID-string match, this honors
    /// controllers whose authorized key lives under a different DID (cross-DID references) and the
    /// per-purpose key separation DID Core defines (a key authorized only for
    /// <c>capabilityInvocation</c> cannot delegate). Fail-closed and severity-aware (Issue #64):
    /// an expected denial logs at Debug; a controller that cannot be resolved
    /// (<see cref="AuthorizationDecision.ControllerNotResolvable"/>) is severity-classified by its
    /// resolution error (<see cref="IsExpectedResolutionError"/>) — an attacker-drivable malformed/
    /// unknown/unsupported controller DID logs at Debug (so a hostile client cannot flood the Warning
    /// channel — Issue #64), while an unexpected/transient resolver fault logs at Warning. Either way
    /// it is treated as not authorized. No forgery is enabled: the signature is always verified
    /// independently.
    /// </remarks>
    private async Task<bool> IsControllerAuthorizedAsync(
        string verificationMethod, Capability capability, VerificationRelationship relationship)
        => await CheckControllersAsync(verificationMethod, capability, relationship) == true;

    /// <summary>
    /// <see cref="IsControllerAuthorizedAsync"/> with a third answer: <see langword="null"/> when no controller
    /// authorizes the method, but one could not be asked, so a later try may answer otherwise. An
    /// <see cref="IsExpectedResolutionError">expected</see> resolution error is an answer.
    /// <paramref name="known"/>, set for a revocation, collects the controllers that refuse the method and those that
    /// could not be asked about it. Neither are asked about it again, and a resolver that throws counts as unreachable,
    /// as in <see cref="CompositeDidResolver"/>. The caller then logs the ones that mattered, so they are not a Warning
    /// here. After <paramref name="maxUnanswered"/> of the latter the rest are not asked, and the answer is
    /// <see langword="null"/>; a later call goes on from there.
    /// </summary>
    private async Task<bool?> CheckControllersAsync(
        string verificationMethod, Capability capability, VerificationRelationship relationship,
        ControllerAnswers? known = null, int maxUnanswered = int.MaxValue)
    {
        if (capability.Controller is null || capability.Controller.IsEmpty)
            return false;

        bool? answer = false;
        var unanswered = 0;
        foreach (var controller in capability.Controller.Values)
        {
            if (unanswered == maxUnanswered)
                break;

            // The relationship is the same for the whole revocation, so a refusal holds for every chain. Only
            // refusals are remembered: a controller that authorized one chain stays usable on another.
            if (known is not null && known.Refused.Contains((verificationMethod, controller)))
                continue;
            if (known is not null && known.Unreachable.ContainsKey((verificationMethod, controller)))
            {
                answer = null;
                unanswered++;
                continue;
            }

            VerificationRelationshipAuthorizationResult result;
            Exception? thrown = null;
            try
            {
                result = await _relationshipResolver.IsAuthorizedForRelationshipAsync(
                    controller, verificationMethod, relationship);
            }
            catch (Exception ex) when (known is not null)
            {
                thrown = ex;
                result = VerificationRelationshipAuthorizationResult.NotResolvable(
                    "internalError", $"The resolver threw {ex.GetType().Name}: {ex.Message}");
            }

            switch (result.Decision)
            {
                case AuthorizationDecision.Authorized:
                    return true;
                case AuthorizationDecision.ControllerNotResolvable:
                    // The controller string comes from the presented capability, so an attacker can
                    // drive this with a fabricated/undecodable controller (e.g. did:web:does-not-exist).
                    // Per the Issue #64 severity policy, an attacker-drivable resolution failure logs at
                    // Debug (so it cannot flood the Warning channel and mask a real fault); an unexpected
                    // resolution error code (possible transient/infrastructure fault on a legitimate
                    // controller) stays at Warning.
                    _logger.Log(
                        known is not null || IsExpectedResolutionError(result.ResolutionError)
                            ? LogLevel.Debug
                            : LogLevel.Warning,
                        "Controller '{Controller}' could not be resolved during {Relationship} authorization: {Error} — {Message}",
                        controller, relationship, result.ResolutionError, result.Message);
                    if (IsExpectedResolutionError(result.ResolutionError))
                    {
                        known?.Refused.Add((verificationMethod, controller));
                    }
                    else
                    {
                        answer = null;
                        unanswered++;
                        known?.Unreachable.Add((verificationMethod, controller), thrown ?? new InvalidOperationException(
                            ForLog($"{result.ResolutionError}: {result.Message}")));
                    }
                    break;
                default: // NotAuthorized
                    _logger.LogDebug(
                        "Verification method not authorized by controller '{Controller}' for {Relationship}.",
                        controller, relationship);
                    known?.Refused.Add((verificationMethod, controller));
                    break;
            }
        }

        return answer;
    }

    /// <summary>The fault to report when <see cref="CheckControllersAsync"/> had no answer for <paramref name="capability"/>.</summary>
    private static InvalidOperationException UnreachableController(
        string verificationMethod, Capability capability, ControllerAnswers known)
    {
        var controller = capability.Controller!.Values.First(did => known.Unreachable.ContainsKey((verificationMethod, did)));
        var cause = known.Unreachable[(verificationMethod, controller)];
        return new($"Controller '{ForLog(controller)}' of capability '{ForLog(capability.Id)}' could not be resolved: " +
                   ForLog(cause.Message), cause);
    }

    /// <summary>What one revocation has learnt about controllers and <c>capabilityDelegation</c> (#195).</summary>
    private sealed class ControllerAnswers
    {
        /// <summary>The verification methods that a controller does not authorize.</summary>
        public HashSet<(string VerificationMethod, string Controller)> Refused { get; init; } = [];

        /// <summary>
        /// The controllers that could not be asked about a verification method, and why. The method is part of the key
        /// because a holder can write anything there: a resolver that throws on one junk proof's method must not
        /// make the controller unreachable for the genuine signer or the revoker.
        /// </summary>
        public Dictionary<(string VerificationMethod, string Controller), Exception> Unreachable { get; } = [];
    }

    /// <summary>
    /// Resolves the immediate parent of a delegated <paramref name="capability"/> from its proof
    /// <paramref name="capabilityChain"/> on the standalone single-proof path, applying the SAME
    /// strict spec-exact shape validation as the chain walk (<see cref="ValidateChainShapeAndResolveParentAsync"/>)
    /// so both verifier entry points reject non-spec chains identically (Issue #50). Returns the
    /// resolved root for a first-level delegation (chain <c>[rootId]</c>) or the embedded last entry
    /// for a deeper one. Returns null only when the chain is absent/empty (so the caller fails closed
    /// where parent authorization is required); a malformed shape or an unobtainable root throws,
    /// which <see cref="VerifySingleDelegationProofAsync"/>'s catch turns into a fail-closed result.
    /// </summary>
    private async Task<Capability?> ResolveImmediateParentAsync(
        Capability capability, object[]? capabilityChain, Capability? explicitRoot)
    {
        if (capabilityChain is not { Length: > 0 } rawChain)
        {
            return null;
        }

        var chainRootId = TryExtractStringValue(rawChain[0]);
        if (string.IsNullOrWhiteSpace(chainRootId))
        {
            throw new CapabilityValidationException(
                "capabilityChain first entry MUST be the root capability ID string");
        }

        return await ValidateChainShapeAndResolveParentAsync(rawChain, capability, chainRootId, explicitRoot);
    }

    /// <summary>
    /// Obtains the root capability that a spec-exact chain references by id only. Precedence:
    /// an explicitly supplied root (from a verify/revoke overload), else the configured
    /// <see cref="IRootCapabilityResolver"/>, else fail closed. The result is bound to the chain —
    /// its <c>id</c> MUST equal <paramref name="rootCapabilityId"/>, and when the id uses the
    /// standard <c>urn:zcap:root:</c> form its encoded invocation target MUST match the root's
    /// <c>invocationTarget</c> — preventing a substituted or unrelated root (Issue #50).
    /// With <paramref name="markFaults"/>, whatever the resolver throws becomes an
    /// <see cref="InvalidOperationException"/>, so that a parse error in its backend is not read as one in the
    /// chain (#195). A <see cref="CapabilityValidationException"/> of its own stays the answer it is.
    /// </summary>
    private async Task<Capability> ResolveRootCapabilityAsync(
        string rootCapabilityId, Capability? explicitRoot, bool markFaults = false)
    {
        var root = explicitRoot;
        if (root == null && _rootResolver != null)
        {
            try
            {
                root = await _rootResolver.ResolveRootAsync(rootCapabilityId);
            }
            catch (Exception ex) when (markFaults && ex is not CapabilityValidationException { InnerException: null })
            {
                throw new InvalidOperationException(
                    $"The root capability '{ForLog(rootCapabilityId)}' could not be looked up: {ForLog(ex.Message)}", ex);
            }
        }

        if (root == null)
        {
            throw new CapabilityValidationException(
                $"Cannot obtain root capability '{rootCapabilityId}': supply it via an explicit-root " +
                "verify/revoke overload or register an IRootCapabilityResolver.");
        }

        if (string.IsNullOrEmpty(root.Id) ||
            !string.Equals(root.Id, rootCapabilityId, StringComparison.Ordinal))
        {
            throw new CapabilityValidationException(
                $"Resolved root capability id '{root.Id}' does not match the referenced root id '{rootCapabilityId}'.");
        }

        // Hardening: the standard root id encodes its invocation target, so a mismatch means a
        // substituted root. Only enforced for the canonical urn:zcap:root: form (the spec SHOULD).
        if (rootCapabilityId.StartsWith(RootIdPrefix, StringComparison.Ordinal))
        {
            var encodedTarget = rootCapabilityId.Substring(RootIdPrefix.Length);
            var decodedTarget = Uri.UnescapeDataString(encodedTarget);
            if (!string.Equals(decodedTarget, root.InvocationTarget, StringComparison.Ordinal))
            {
                throw new CapabilityValidationException(
                    $"Root capability invocationTarget '{root.InvocationTarget}' does not match the target " +
                    $"encoded in root id '{rootCapabilityId}'.");
            }
        }

        // Enforce the structural root invariants on the standalone proof path too, so it rejects a
        // malformed root identically to the chain-walk path (which validates chain[0] below).
        ValidateRootCapabilityInvariants(root, _policy.RejectUnknownRootFields);
        return root;
    }

    /// <summary>
    /// Enforces the structural invariants every root capability MUST satisfy per W3C ZCAP-LD v0.4.0:
    /// its <c>@context</c> is the single string <c>https://w3id.org/zcap/v1</c>; it has no
    /// <c>parentCapability</c>, no delegation <c>proof</c> (a root is an unsigned trust anchor), and
    /// no other fields beyond <c>@context</c>/<c>id</c>/<c>controller</c>/<c>invocationTarget</c> (so
    /// no <c>expires</c>/<c>allowedAction</c>/<c>caveat</c>/extension fields); a non-empty
    /// <c>controller</c>; and a valid absolute <c>invocationTarget</c>. Applied wherever a root is
    /// obtained — the resolved root on the standalone proof path (<see cref="ResolveRootCapabilityAsync"/>)
    /// and the <c>chain[0]</c> root on the chain-walk path — so both verifier entry points reject a
    /// malformed root identically. Mirrors the create-time checks in
    /// <c>CapabilityService.ValidateCapabilityAsync</c>, which the crypto verify paths never call.
    /// </summary>
    private static void ValidateRootCapabilityInvariants(Capability root, bool rejectUnknownRootFields)
    {
        // R-CTX-1 (MUST): a root @context is the single string "https://w3id.org/zcap/v1".
        if (AsStringContext(root.Context) != ZcapV1Context)
        {
            throw new CapabilityValidationException(
                $"Root capability @context MUST be the string \"{ZcapV1Context}\".");
        }

        if (!string.IsNullOrEmpty(root.ParentCapability))
        {
            throw new CapabilityValidationException("Root capability MUST NOT have parentCapability.");
        }

        if (root.Proof != null)
        {
            throw new CapabilityValidationException("Root capability MUST NOT include a delegation proof.");
        }

        // R-ROOT-NOEXTRA (MUST NOT): a root carries ONLY @context/id/controller/invocationTarget.
        // The unambiguous forbidden fields are rejected unconditionally: db's checkCapability rejects a
        // root that carries `expires`, and `allowedAction`/`caveat` are spec MUST-NOTs that are
        // meaningless on a root (zcap's own create path never emits them).
        if (root.Expires != null)
        {
            throw new CapabilityValidationException("Root capability MUST NOT have expires.");
        }
        if (root.AllowedAction != null)
        {
            throw new CapabilityValidationException("Root capability MUST NOT have allowedAction.");
        }
        CapabilityProfile.EnsureSupported(root);

        // Arbitrary unmodeled fields are rejected ONLY under the opt-in policy: db's checkCapability
        // IGNORES (does not reject) unknown root fields, and Capability.AdditionalProperties
        // ([JsonExtensionData]) exists to round-trip such fields — so rejecting them by default would
        // be stricter than the reference impl and fight that design. Verifiers that want strict
        // spec conformance enable VerificationPolicy.RejectUnknownRootFields.
        if (rejectUnknownRootFields && root.AdditionalProperties is { Count: > 0 })
        {
            throw new CapabilityValidationException(
                "Root capability MUST NOT carry fields other than @context, id, controller, invocationTarget.");
        }

        if (root.Controller is null || root.Controller.IsEmpty)
        {
            throw new CapabilityValidationException("Root capability MUST include a non-empty controller.");
        }

        if (string.IsNullOrWhiteSpace(root.InvocationTarget) ||
            !Uri.IsWellFormedUriString(root.InvocationTarget, UriKind.Absolute))
        {
            throw new CapabilityValidationException("Root capability MUST include a valid absolute invocationTarget URI.");
        }
    }

    /// <summary>The <c>@context</c> as a single string (native or deserialized JsonElement), else null.</summary>
    private static string? AsStringContext(object? context) => context switch
    {
        string s => s,
        JsonElement { ValueKind: JsonValueKind.String } e => e.GetString(),
        _ => null,
    };

    /// <summary>The <c>@context</c> entries when it is an array of strings (native or JsonElement), else null.</summary>
    private static IReadOnlyList<string>? AsArrayContext(object? context)
    {
        static string? AsStr(object? x) => x switch
        {
            string s => s,
            JsonElement { ValueKind: JsonValueKind.String } e => e.GetString(),
            _ => null,
        };

        switch (context)
        {
            case object[] arr:
            {
                var list = new List<string>(arr.Length);
                foreach (var x in arr)
                {
                    if (AsStr(x) is not { } s) return null;
                    list.Add(s);
                }
                return list;
            }
            case JsonElement { ValueKind: JsonValueKind.Array } e:
            {
                var list = new List<string>();
                foreach (var item in e.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String) return null;
                    list.Add(item.GetString()!);
                }
                return list;
            }
            default:
                return null;
        }
    }

    private static bool TryDeserializeCapability(object element, out Capability? capability)
    {
        capability = null;

        if (element is Capability cap)
        {
            capability = cap;
            return true;
        }

        if (element is JsonElement jsonElement && jsonElement.ValueKind == JsonValueKind.Object)
        {
            // Preserve the same JSON representation used by the signing boundary.
            capability = JsonSerializer.Deserialize(jsonElement.GetRawText(), ZcapJsonOptions.TypeInfo<Capability>());
            return capability != null;
        }

        return false;
    }

    private static string? TryExtractStringValue(object element)
    {
        if (element is string value)
        {
            return value;
        }

        if (element is JsonElement jsonElement && jsonElement.ValueKind == JsonValueKind.String)
        {
            return jsonElement.GetString();
        }

        return null;
    }

    /// <summary>
    /// The revocation lookups of a verified root→leaf chain (#158): the root in
    /// <see cref="RevocationScope.Root"/> and each delegated link under the delegator of the proof that
    /// verified it (<paramref name="linkProofs"/>, non-null for every delegated link once step 3 has run).
    /// </summary>
    private static List<RevocationLookup> ChainRevocationLookups(List<Capability> chain, IReadOnlyList<Proof?> linkProofs)
    {
        var lookups = new List<RevocationLookup>(chain.Count) { new(chain[0].Id, RevocationScope.Root) };
        for (var i = 1; i < chain.Count; i++)
            lookups.Add(new RevocationLookup(chain[i].Id, RevocationScope.ForDelegationProof(linkProofs[i]!)));
        return lookups;
    }

    /// <summary>How one delegation proof relates to the route the standalone sweep is walking.</summary>
    private enum RouteStep
    {
        /// <summary>The proof names the required prefix, verifies, and its ancestry is usable; lookups were added.</summary>
        Fits,

        /// <summary>The proof does not belong to this route (wrong prefix or parent, non-canonical id,
        /// unparsable or non-embedded parent) or does not verify; it is skipped, as the chain walk skips it.</summary>
        DoesNotFit,

        /// <summary>The route cannot be swept: an embedded parent has no proof that fits and verifies,
        /// the budget is spent, or an infrastructure fault interrupted the walk.</summary>
        Unusable,
    }

    /// <summary>
    /// The result of walking one delegation proof: its step; when it fits, the alternative routes it
    /// yields, one per combination of fitting ancestor proofs, each holding the lookups of its own links
    /// only (never shared with a sibling route), depth first in proof order; whether that enumeration was
    /// cut at <see cref="MaxChainCandidates"/>; and the failure to report when it does not fit.
    /// </summary>
    private sealed record RouteWalk(
        RouteStep Step, IReadOnlyList<IReadOnlyList<RevocationLookup>> Routes, bool Truncated, VerificationResult? Failure)
    {
        public static readonly RouteWalk NoFit = new(RouteStep.DoesNotFit, [], false, null);

        public static RouteWalk Unusable(VerificationResult failure) => new(RouteStep.Unusable, [], false, failure);

        public static RouteWalk Fits(IReadOnlyList<IReadOnlyList<RevocationLookup>> routes, bool truncated)
            => new(RouteStep.Fits, routes, truncated, null);
    }

    /// <summary>
    /// The alternative routes of one <b>verified</b> delegation proof of the leaf on the standalone
    /// <see cref="VerifyCapabilityProofAsync(Capability)"/> path (#158), each as the revocation lookups of
    /// its own links, or the failure to report when the ancestry that proof names cannot be authenticated.
    /// The leaf is looked up under the proof's delegator, authentic because the proof has verified.
    /// <see cref="WalkRouteAsync"/> then descends the proof's <c>capabilityChain</c> as the chain walk does:
    /// the first entry is the root (root scope); a deeper chain embeds the immediate parent as its last
    /// entry, whose own delegation proofs must name the chain's prefix and embed <i>its</i> parent in turn.
    /// Before an embedded parent's delegator is trusted, that parent's proof is verified as a chain link
    /// against the next ancestor (signature, parent-controller authorization, attenuation, expiry), up to
    /// the resolved or explicit root. The presented ancestry is otherwise unauthenticated: its controller
    /// could re-sign a child around a copy of a revoked parent with its proof stripped or its
    /// <c>verificationMethod</c> swapped, and the sweep would query the wrong scope (PR #162 review).
    /// Candidate isolation applies at every level and through revocation: each nested proof is walked as
    /// its own branch, a branch that does not fit, does not verify or has no usable ancestry is discarded
    /// together with everything it collected, and the routes of a parent are the routes of each complete
    /// branch extended by the parent under that branch's delegator. A co-signed ancestor therefore yields
    /// one route per co-signer, and the caller accepts the first route none of whose links is revoked,
    /// exactly as the chain walk accepts the first unrevoked chain: an ancestor revoked under one
    /// co-signer's proof does not reject a route through the other's. Only a parent with no complete
    /// branch fails this candidate, with a fault if any branch faulted, else the last branch's reason,
    /// else <see cref="VerificationOutcome.MalformedCapability"/>.
    /// </summary>
    private async Task<(VerificationResult? Failure, IReadOnlyList<IReadOnlyList<RevocationLookup>> Routes, bool Truncated)>
        SweepStandaloneRouteAsync(
            Capability leaf, Proof verifiedProof, Capability? explicitRoot, LookupTimeouts timeouts)
    {
        var walk = await WalkRouteAsync(leaf, verifiedProof, requiredChainIds: null, depth: 1, explicitRoot, timeouts);
        if (walk.Step != RouteStep.Fits)
        {
            return (walk.Failure ?? VerificationResult.Fail(VerificationOutcome.MalformedCapability,
                "The delegation proof's capabilityChain embeds an ancestor without a delegation proof that names the " +
                "chain's prefix, embeds its own parent and verifies."), [], false);
        }

        var leafLookup = new RevocationLookup(leaf.Id, RevocationScope.ForDelegationProof(verifiedProof));
        var routes = walk.Routes
            .Select(route => (IReadOnlyList<RevocationLookup>)route.Prepend(leafLookup).Distinct().ToList())
            .ToList();
        return (null, routes, walk.Truncated);
    }

    /// <summary>
    /// Counts the key lookups of one standalone proof check that raised <see cref="OperationCanceledException"/>,
    /// as an <see cref="HttpClient"/> timeout does. That is a fault of one proof only (#179), but each costs a full
    /// wait, so the check tries no further proof after <see cref="MaxChainCandidates"/> of them, the most the chain
    /// search can meet. Other faults, a <see cref="TimeoutException"/> or a wrapped timeout included, are not
    /// counted, because a valid proof behind any number of them has always been accepted.
    /// </summary>
    private sealed class LookupTimeouts
    {
        private int _count;

        public bool Exhausted => _count >= MaxChainCandidates;

        public void Count(VerificationResult link)
        {
            if (link.Fault is OperationCanceledException)
                _count++;
        }
    }

    /// <summary>
    /// Walks one delegation <paramref name="proof"/> of <paramref name="current"/> and returns the routes
    /// it yields, each as the lookups of its own links. <paramref name="requiredChainIds"/> is the prefix a
    /// nested proof must name (null for the leaf's own, already verified proof). Unparsable embeddings do
    /// not throw. At most <see cref="MaxChainCandidates"/> routes are kept per level, depth first in proof
    /// order, as the chain walk bounds its candidates.
    /// </summary>
    private async Task<RouteWalk> WalkRouteAsync(
        Capability current, Proof proof, string[]? requiredChainIds, int depth, Capability? explicitRoot,
        LookupTimeouts timeouts)
    {
        if (depth > MaxChainLength || proof.CapabilityChain is not { Length: > 0 } chain)
            return RouteWalk.NoFit;

        var ids = ChainIds(chain);
        if (ids.Any(id => !CanonicalIri.IsCanonical(id)) ||
            (requiredChainIds is not null && !ids.SequenceEqual(requiredChainIds, StringComparer.Ordinal)))
            return RouteWalk.NoFit;

        // First-level delegation: the parent IS the root, referenced by id only. One route: the root.
        if (chain.Length == 1)
        {
            return string.Equals(current.ParentCapability, ids[0], StringComparison.Ordinal)
                ? RouteWalk.Fits([[new RevocationLookup(ids[0], RevocationScope.Root)]], truncated: false)
                : RouteWalk.NoFit;
        }

        // Deeper: [rootId, ...ancestorIds, {immediate parent}], ancestors as id strings only.
        Capability? parent;
        try
        {
            if (chain[..^1].Any(entry => TryExtractStringValue(entry) is null) ||
                !TryDeserializeCapability(chain[^1], out parent) || parent is null)
                return RouteWalk.NoFit;
        }
        catch (JsonException)
        {
            return RouteWalk.NoFit;
        }

        if (!string.Equals(parent.Id, current.ParentCapability, StringComparison.Ordinal))
            return RouteWalk.NoFit;

        // Defense in depth (#159 review): the entry gate scanned this ancestor as raw JSON; the typed copy
        // verified below must pass the same profile, so a proof-level @context or other unsupported
        // vocabulary cannot ride in through a route the gate did not see.
        if (CapabilityProfile.Validate(parent, caveats: _caveats) is not null)
            return RouteWalk.NoFit;

        // The embedded parent is trusted only through a proof of its own that names the prefix AND
        // verifies as a chain link against the next ancestor AND whose own ancestry walks to the root; it
        // is then looked up under that proof's delegator. Each proof is its own branch: a branch that
        // fails is discarded with everything it collected, and a branch that completes contributes its
        // routes, each extended by this parent under that proof's delegator, so sibling routes stay
        // apart through the revocation check as well (PR #162 review). Intermediate ancestors are
        // reached the same way through their own embeddings.
        var prefix = ids[..^1];
        var routes = new List<IReadOnlyList<RevocationLookup>>();
        var truncated = false;
        VerificationResult? fault = null;
        VerificationResult? failure = null;
        foreach (var parentProof in parent.Proof?.DelegationProofs() ?? Enumerable.Empty<Proof>())
        {
            if (timeouts.Exhausted)
                break;

            if (parentProof.CapabilityChain is not { Length: > 0 } parentChain ||
                !ChainIds(parentChain).SequenceEqual(prefix, StringComparer.Ordinal) ||
                !RevocationScope.TryForDelegationProof(parentProof, out var parentScope))
                continue;

            // The proof's own expires applies here, unlike `created` (#176): otherwise a co-signer's expired
            // proof would offer an unrevoked route around a revocation recorded under the other co-signer.
            var verified = await VerifySingleDelegationProofAsync(
                parent, parentProof, parentCapabilityOverride: null, requireParentAuthorization: true,
                explicitRoot, applyCreatedCheck: false, applyCaveatPolicy: false);
            timeouts.Count(verified);
            var branch = verified.IsValid
                ? await WalkRouteAsync(parent, parentProof, prefix, depth + 1, explicitRoot, timeouts)
                : RouteWalk.Unusable(verified);
            if (branch.Step != RouteStep.Fits)
            {
                // An infrastructure fault is reported as such, never as a bad ancestor.
                if (branch.Failure?.Outcome == VerificationOutcome.CouldNotVerify)
                    fault = WorseFault(fault, branch.Failure);
                else if (branch.Failure is not null)
                    failure = branch.Failure;
                continue;
            }

            truncated |= branch.Truncated;
            var parentLookup = new RevocationLookup(parent.Id, parentScope);
            foreach (var route in branch.Routes)
            {
                if (routes.Count >= MaxChainCandidates)
                {
                    truncated = true;
                    break;
                }

                routes.Add(route.Append(parentLookup).ToList());
            }
        }

        if (routes.Count > 0)
            return RouteWalk.Fits(routes, truncated);

        return RouteWalk.Unusable(fault ?? failure ?? VerificationResult.Fail(VerificationOutcome.MalformedCapability,
            $"Embedded capability '{parent.Id}' carries no delegation proof that names the chain's prefix, embeds its own parent and verifies."));
    }

    /// <summary>
    /// True when two values are the same JSON (compared by RFC 8785 canonical form, so an in-memory
    /// <see cref="Capability"/> equals its wire JSON).
    /// </summary>
    // Comparison only, never signing: allow canonical forms larger than NetCid's 1 MB default so a
    // legitimate maximum-length chain is not refused as CouldNotVerify.
    private const int MaxComparedJsonBytes = 16 * 1024 * 1024;

    private static byte[] CanonicalForComparison(object value) => NetCid.JcsCanonicalizer.Canonicalize(
        JsonSerializer.SerializeToElement(value, ZcapJsonOptions.TypeInfo<object>()), MaxComparedJsonBytes);

    private static bool IsSameJson(object first, object second)
        => CanonicalForComparison(first).AsSpan().SequenceEqual(CanonicalForComparison(second));

    /// <summary>
    /// Extracts the capability id from a <c>capabilityChain</c> element — a bare id string for
    /// root/intermediate ancestors, or the <c>id</c> of an embedded parent object — without a
    /// full model deserialization. Returns null when no id can be read.
    /// </summary>
    private static string? ExtractCapabilityId(object element)
    {
        if (TryExtractStringValue(element) is { Length: > 0 } stringId)
        {
            return stringId;
        }

        if (element is Capability cap)
        {
            return cap.Id;
        }

        if (element is JsonElement obj && obj.ValueKind == JsonValueKind.Object &&
            obj.TryGetProperty("id", out var idProp) && idProp.ValueKind == JsonValueKind.String)
        {
            return idProp.GetString();
        }

        return null;
    }

    /// <summary>
    /// Revokes a capability from a <b>cryptographically signed</b> revocation request
    /// (proof-of-possession). The <paramref name="signedRevocation"/> must be a
    /// <see cref="Proof.CapabilityRevocationPurpose"/> proof, carrying <c>capabilityAction =
    /// "revoke"</c>, bound to <paramref name="capability"/> (its <c>capability</c> field equals
    /// <c>capability.Id</c>). The method <i>authenticates</i> the revoker by verifying the
    /// signature against the key resolved from <c>proof.verificationMethod</c> — possession of that
    /// private key is the proof of control — then <i>authorizes</i> by requiring that verification
    /// method to control the capability or any ancestor in its (cryptographically verified)
    /// delegation chain. Informational <c>reason</c>/<c>metadata</c> in the proof is recorded.
    /// </summary>
    /// <remarks>
    /// Fail-closed: structural, signature, authorization, replay or infrastructure failures
    /// return false. Unsupported vocabulary caveats are rejected in all capability representations.
    /// Authorization requires a valid chain, with expiration-ceiling, delegation-created and
    /// delegation-proof-expiry exceptions. The request's own proof gets none: past its <c>created</c>
    /// window or its own <c>expires</c> it is refused. Already-expired capabilities or chains with a revoked ancestor are
    /// already inert and cannot be explicitly revoked; by design, audit callers must not expect
    /// a new record for them, nor for a capability that is revoked already, which returns true (#195).
    /// Unsupported vocabulary is never exempted.
    /// The recorded RevokedBy is the authenticated verification method's bare DID. Replay keys
    /// on the request ID, so clients must mint a fresh ID for each request. Storage precedes nonce
    /// consumption to permit retries after store failures; a later replay denial does not undo a
    /// completed write. True means revoked and recorded, not that the request was used for the first time: see
    /// <see cref="IVerificationService.RevokeCapabilityAsync(Capability, Invocation)"/>.
    /// Only null arguments throw; other failures return false.
    /// COMPLIANCE: MUST-21, SHOULD-07.
    /// </remarks>
    /// <param name="capability">The capability to revoke, with its full delegation chain (for authorization).</param>
    /// <param name="signedRevocation">The signed revocation request (see <see cref="ISigningService.SignRevocationAsync"/>).</param>
    /// <returns>True if authenticated, authorized, fresh, and recorded for every chain on which the
    /// capability could still verify, by this call or before it; otherwise false.</returns>
    /// <exception cref="ArgumentNullException">Capability or signedRevocation is null.</exception>
    public Task<bool> RevokeCapabilityAsync(Capability capability, Invocation signedRevocation)
        => RevokeCapabilityInternalAsync(capability, signedRevocation, explicitRoot: null);

    /// <inheritdoc />
    public Task<bool> RevokeCapabilityAsync(Capability capability, Invocation signedRevocation, Capability rootCapability)
    {
        if (rootCapability == null)
            throw new ArgumentNullException(nameof(rootCapability));
        return RevokeCapabilityInternalAsync(capability, signedRevocation, rootCapability);
    }

    private async Task<bool> RevokeCapabilityInternalAsync(
        Capability capability, Invocation signedRevocation, Capability? explicitRoot)
    {
        if (capability == null)
            throw new ArgumentNullException(nameof(capability));
        if (signedRevocation == null)
            throw new ArgumentNullException(nameof(signedRevocation));

        try
        {
            if (CapabilityProfile.GetRejectionReason(capability, caveats: _caveats) is { } unsupported)
            {
                _logger.LogDebug("RevokeCapability denied for {CapabilityId}: {Reason}", capability.Id, unsupported);
                return false;
            }
            if (!CapabilityProfile.IsSupported(explicitRoot) ||
                CapabilityProfile.ValidateInvoked(signedRevocation.Capability, _caveats) is not null ||
                !CapabilityProfile.IsSupportedProof(signedRevocation.Proof, _caveats))
                return false;

            // The request id is the replay nonce and the capability id the revocation key; only their
            // normalized forms are bound by the signatures (#157).
            if (!CanonicalIri.IsCanonical(signedRevocation.Id) || !CanonicalIri.IsCanonical(capability.Id))
                return false;

            var proof = signedRevocation.Proof;
            // Must be a revocation-purpose proof carrying the revoke action, bound to THIS capability.
            if (proof is null || proof.ProofPurpose != Proof.CapabilityRevocationPurpose)
                return false;
            // Freshness (Issue #71): same created-window gate as the invocation path, so a captured
            // signed revocation cannot be replayed after its nonce entry evicts. The request's own
            // `expires` is enforced too (#176): only the revoker can have set it, and can sign again.
            if (GetFreshProofCreatedUtc(proof) is not { } createdUtc)
                return false;
            if (signedRevocation.CapabilityAction != Invocation.RevokeAction)
                return false;
            // Revocation references the target capability by id (a root-style reference); unlike a
            // delegated DI invocation it is not required to embed the full zcap (Issue #51 governs the
            // capabilityInvocation shape, not this control-plane capabilityRevocation action).
            if (signedRevocation.Capability is null ||
                !string.Equals(signedRevocation.Capability.CapabilityId, capability.Id, StringComparison.Ordinal))
                return false;

            // Proof payload fields MUST be consistent with the invocation body.
            var proofCapabilityId = proof.Capability?.CapabilityId;
            if (!string.Equals(proofCapabilityId, signedRevocation.Capability.CapabilityId, StringComparison.Ordinal) ||
                !string.Equals(proof.CapabilityAction, signedRevocation.CapabilityAction, StringComparison.Ordinal) ||
                !string.Equals(proof.InvocationTarget, signedRevocation.InvocationTarget, StringComparison.Ordinal))
                return false;
            if (!TryReadSignedRevocationDetails(proof, out var reason, out var metadata))
                return false;

            // AUTHENTICATE: the signature proves the caller holds verificationMethod's private key.
            if (await VerifyInvocationProofAsync(
                    ProofSigningPayloadBuilder.CloneInvocationWithoutProof(signedRevocation), proof) is { IsValid: false } denial)
            {
                _logger.LogDebug("RevokeCapability denied for {CapabilityId}: {Outcome} — {Reason}",
                    capability.Id, denial.Outcome, denial.Message);
                return false;
            }

            // AUTHORIZE: the authenticated verificationMethod must control the capability or an
            // ancestor. AuthorizeRevocationAsync verifies each chain first (fail-closed) and names the
            // scopes the records are written in (#158).
            var (grants, complete) = await AuthorizeRevocationAsync(capability, proof.VerificationMethod, explicitRoot);
            if (grants.Count == 0)
                return false;

            // The lookups may have been slow. The write comes before the nonce, so only its dates keep a
            // request that is no longer accepted from writing: read its age and its own expires again. Once,
            // for all grants: a date that passes meanwhile must not leave only some of the co-signers recorded.
            if (IsStale(createdUtc) || CheckInvocationProofExpires(proof) is not null)
                return false;

            // Record the revocation durably BEFORE consuming the replay nonce. If the store write
            // throws, control passes to the fail-closed catch with the nonce still unconsumed, so a
            // legitimate retry with the same signed request is not mistaken for a replay when nothing
            // was actually recorded. The cost of this ordering: a replay inside the freshness window
            // writes before the nonce check below rejects it, and the request binds the capability id,
            // not the copy, so a replay presenting a fuller copy also records that copy's scopes (#161).
            // Those scopes still come from a chain the signer may revoke. (INonceStore has no release
            // primitive, so reordering is the minimal robust fix.)
            var revokerDid = RevocationScope.DelegatorOf(proof.VerificationMethod);
            foreach (var grant in grants)
                await RevokeCapabilityCoreAsync(capability.Id, grant, revokerDid, reason, metadata);

            // Success means that the capability no longer verifies here (#195). When it still might, on a
            // chain this revoker may not revoke or one that could not be checked, what was recorded stands
            // and the nonce stays unconsumed, so the same request can be retried after a fault.
            if (!complete)
            {
                _logger.LogDebug(
                    "Revocation of {CapabilityId} covers {Count} chain(s), but the capability may still verify on another",
                    capability.Id, grants.Count);
                return false;
            }

            // Replay protection (nonce = request id): consumed only after the durable write
            // succeeded. A replayed id still returns false here, without undoing what it wrote. The date
            // is not read again: the record exists, so a slow write must not be reported as a failure. A
            // replay whose own write or nonce call outlasts the nonce entry therefore also returns true: it
            // is recorded.
            if (await _nonceStore.TryMarkAsUsedAsync(signedRevocation.Id, GetNonceEntryEnd(createdUtc)))
                return false;

            return true;
        }
        catch (Exception ex)
        {
            // Fail closed, but record the cause so a misconfiguration/transient fault (a signature
            // verification error, a store write failure, a DID-resolution error) is distinguishable
            // from a structurally invalid or unauthorized revocation request (Issue #64).
            LogFailedClosed(ex,
                "RevokeCapabilityAsync failed closed for capability {CapabilityId}", capability.Id);
            return false;
        }
    }

    /// <summary>
    /// The root the verifier trusts under <paramref name="capabilityId"/>, if any: the explicit root
    /// when its id matches, else the configured <see cref="IRootCapabilityResolver"/>'s root with
    /// exactly that id. Null means the verifier does not know this id as a root; a resolver result
    /// with a different id (a resolver that returns its one root for any id) is also "not a root".
    /// Resolver faults propagate so the caller fails closed.
    /// </summary>
    private async Task<Capability?> FindTrustedRootAsync(string capabilityId, Capability? explicitRoot)
    {
        if (explicitRoot is not null && string.Equals(explicitRoot.Id, capabilityId, StringComparison.Ordinal))
        {
            return explicitRoot;
        }

        if (_rootResolver is null)
        {
            return null;
        }

        var resolved = await _rootResolver.ResolveRootAsync(capabilityId);
        return resolved is not null && string.Equals(resolved.Id, capabilityId, StringComparison.Ordinal)
            ? resolved
            : null;
    }

    /// <summary>
    /// What a signed revocation records for one scope (#158): the root of the authorizing chain, and when the
    /// verified capability expires, up to which an existing record has to last (null: for good).
    /// </summary>
    private sealed record RevocationGrant(string RootCapabilityId, RevocationScope Scope, DateTime? CapabilityExpiresAt);

    /// <summary>
    /// One grant for each scope that <paramref name="verificationMethod"/> may revoke
    /// <paramref name="capability"/> in, and whether the capability can no longer verify here once they are
    /// recorded (#195). A chain gives a grant when it verifies and the method controls the capability or any
    /// ancestor on it; controlling a link of one chain never revokes another. Controller fields are trusted
    /// only after the chain has verified. A root is authorized against the trusted root (explicit or
    /// resolved), never the caller's copy, and an explicit root admits only itself as a revocable root.
    /// <para>
    /// What could not be checked is not a refusal. It keeps the answer incomplete until its scope is recorded,
    /// by this call or before it, and is logged once: as the cause when nothing was granted, else as a Warning
    /// that names the delegators left out.
    /// </para>
    /// <paramref name="verificationMethod"/> is the authenticated proof verification method (or a
    /// bare DID); authentication is performed by the caller.
    /// </summary>
    private async Task<(IReadOnlyList<RevocationGrant> Grants, bool Complete)> AuthorizeRevocationAsync(
        Capability capability, string verificationMethod, Capability? explicitRoot)
    {
        var grants = new List<RevocationGrant>();
        bool? isRevokedOnEveryLink = null;
        bool IsGranted(RevocationScope scope) => grants.Any(grant => grant.Scope == scope);
        try
        {
            // A root is a trust anchor and is never taken from the request. Whether the id names a root
            // is decided by the verifier's own trust (the explicit root or the configured resolver), not
            // by the request's shape: an id the verifier knows as a root is authorized against that
            // trusted root however the request presents it. A root-only chain has no delegation proof,
            // so a root-shaped body naming the caller as controller — or a delegated-shaped body that
            // merely borrows a root's id under the caller's own, validly signed chain — would otherwise
            // let anyone who knows a root id revoke it (Issue #155). A root-shaped or urn:zcap:root:-
            // named capability the verifier cannot resolve has nothing trusted to authorize against.
            //
            // With an explicit root the resolver is still consulted for any other id being revoked:
            // skipping it would let a forged delegation under the explicit root borrow the id of another
            // root the resolver trusts. The explicit root's own id is anchored to the explicit root itself,
            // which the caller vouches for (never build it from request input). A resolver fault fails the
            // revocation closed; nothing is recorded and the nonce is not consumed, so the request can be
            // retried.
            var trustedRoot = await FindTrustedRootAsync(capability.Id, explicitRoot);
            if (trustedRoot is not null)
            {
                // An explicit root scopes the whole call, exactly as a delegated chain must end at it: a
                // different root the resolver knows cannot be revoked through it.
                if (explicitRoot is not null &&
                    !string.Equals(trustedRoot.Id, explicitRoot.Id, StringComparison.Ordinal))
                {
                    return ([], false);
                }

                // Binds the trusted root to the id (and, for the standard form, to its encoded target).
                capability = await ResolveRootCapabilityAsync(capability.Id, trustedRoot);
            }
            else if (string.IsNullOrEmpty(capability.ParentCapability) ||
                     capability.Id.StartsWith(RootIdPrefix, StringComparison.OrdinalIgnoreCase))
            {
                // The "urn" scheme and the "zcap" namespace are case-insensitive (RFC 8141), so
                // URN:ZCAP:ROOT:… is the same reserved form. Refusing every casing keeps such a variant
                // from reaching a store whose keys compare case-insensitively and landing on a root.
                return ([], false);
            }

            // Verify the chain cryptographically before trusting controller fields. Without that
            // verification, a caller passing a crafted Capability with a tampered controller could
            // authorize themselves to revoke a legitimate capability.
            //
            // Do NOT apply the opt-in 3-month expiration ceiling (Issue #73), the delegation-proof
            // `created` soundness check (Issue #99), the delegation proof's own `expires` (#176), nor the
            // delegated-`expires` MUST here, which also covers a date that cannot be read (#185): revocation
            // must stay possible for a long-lived, malformed-`created`, expired-proof or non-expiring
            // delegation — refusing to authorize its removal would be exactly backwards. All four are
            // constraints on accepting/invoking a zcap, not on revoking one.
            // Caveat policy (Validate, IsAttenuationOf) is skipped for the same reason; caveat integrity
            // (registered types, declared parameters, signed context) is still required (#157).
            //
            // Document-based authorization (Issue #65): the revoker is authorized when ANY link in
            // a cryptographically verified chain authorizes its verification method for the
            // capabilityDelegation relationship — revocation is a delegation-authority action (the
            // authority to delegate is the authority to revoke that delegation). This resolves each
            // controller's DID document (via the same IVerificationRelationshipResolver the
            // invocation/delegation paths use), so it honors cross-DID references and per-purpose key
            // separation: a key the controller's document lists only under capabilityInvocation can
            // no longer revoke. Self-revoke (the leaf's own controller) and up-chain delegators are
            // both covered because every link is checked.
            //
            // When the proofs name several chains, every verified one is judged and recorded, up to the
            // search limit: a holder could otherwise keep using the capability on a chain that the first
            // match left alive (#195). The first walk reads the capability as verification does and tries the same
            // chains in the same order. So whatever verification accepts within its limit, this walk reaches within
            // the same limit, whatever a holder adds to the copy.
            // The second walk adds what verification does not follow in this copy but may accept elsewhere: a proof
            // past its own `expires`, for a verifier with a slower clock, and what was signed but is written in a way
            // that verification refuses or passes over, for the holder may keep a copy that is not. It can meet many
            // more chains than the first, and must not be the one that a live chain depends on.
            (List<Capability> Chain, Proof LeafProof)? firstGranted = null;
            var live = new ChainSearch { Controllers = new() };
            var (faults, outOfReach) = (live.Unchecked, live.OutOfReach); // of both walks
            await RecordChainsAsync(live, capability);
            var all = live;
            var asSigned = AsSigned(capability);
            if (live.HasExpiredProof || live.HasRespelling || !ReferenceEquals(asSigned, capability))
            {
                all = new ChainSearch
                {
                    ReadsAsSigned = true, Controllers = live.Controllers, Unchecked = faults, OutOfReach = outOfReach
                };
                await RecordChainsAsync(all, asSigned);
            }

            var undecided = all.Undecided; // the second walk reads every chain of the first again
            var cut = live.Cut || all.Cut;
            // A holder can add any number of names, so what is cut short starts with the controllers of the verified parent.
            var listed = firstGranted?.Chain[^2].Controller?.Values.ToHashSet(StringComparer.Ordinal) ?? [];
            if (firstGranted is { } granted && (cut || faults.Count > 0 || undecided.Count > 0))
                await RecordCoSignersAsync(granted.Chain, granted.LeafProof);
            if (grants.Count > 0)
                await CheckUndecidedAsync();

            if (grants.Count == 0)
            {
                // A fault without its exception was logged where it happened.
                var cause = WorstFault(faults.Values.Concat(undecided.Values));
                if (cut)
                    _logger.LogWarning(cause,
                        "The revocation of {CapabilityId} recorded nothing: none of the first {Limit} delegation chains that its proofs name " +
                        "is one that the signer may revoke. Send the capability without the extra proofs",
                        capability.Id, MaxChainCandidates);
                else if (cause is not null)
                    LogFailedClosed(cause, "AuthorizeRevocationAsync failed closed for capability {CapabilityId}", capability.Id);
                else if (outOfReach.Count > 0)
                    LogOutOfReach(outOfReach.First());
                return (grants, false);
            }

            // Past the limit nothing is known about the remaining chains, so every delegator on the leaf has to be
            // covered. An expired co-signer that could not be checked counts like any other: a verifier with a slower
            // clock, or a 6.x one sharing the store, still accepts that proof. The lookups stop at one more than the
            // Warning can name.
            var omitted = new List<RevocationScope>();
            foreach (var scope in ListedFirst(faults.Keys.Concat(cut ? DelegatorScopes(asSigned) : []).Distinct(), scope => scope))
            {
                if (!await IsCoveredAsync(scope))
                    omitted.Add(scope);
                if (omitted.Count > MaxChainCandidates)
                    break;
            }
            if (omitted.Count > 0)
            {
                // Always a Warning, even for a parse error: the revoker is authorized by now, and a copy with
                // only an omitted co-signer's proof stays usable.
                var cause = WorstFault(faults.Where(entry => omitted.Contains(entry.Key)).Select(entry => entry.Value));
                if (cut)
                    _logger.LogWarning(cause,
                        "The revocation of {CapabilityId} omits a co-signer, because the proofs name more than {Limit} delegation chains: " +
                        "{Delegators}. Send the capability without the extra proofs, or write a record for each delegator that has to be revoked",
                        capability.Id, MaxChainCandidates, NamesForLog(omitted));
                else
                    _logger.LogWarning(cause,
                        "The revocation of {CapabilityId} omits a co-signer that could not be checked: {Delegators}",
                        capability.Id, NamesForLog(omitted));
                return (grants, false);
            }

            foreach (var scope in outOfReach)
            {
                if (await IsCoveredAsync(scope))
                    continue;
                LogOutOfReach(scope);
                return (grants, false);
            }
            return (grants, true);

            void LogOutOfReach(RevocationScope scope) => _logger.LogDebug(
                "The revocation of {CapabilityId} leaves the chain that {Delegator} closed: the signer may not revoke it, " +
                "or a record that lapses only suspends it", capability.Id, ForLog(scope.Delegator ?? string.Empty));

            IEnumerable<T> ListedFirst<T>(IEnumerable<T> items, Func<T, RevocationScope?> scope)
                => items.OrderBy(item => scope(item)?.Delegator is not { } delegator || !listed.Contains(delegator));

            static Exception? WorstFault(IEnumerable<VerificationResult> faults)
                => faults.Aggregate((VerificationResult?)null, WorseFault)?.Fault;

            // An unscoped record covers every delegator, so it is read once, not for each of them.
            async Task<bool> IsCoveredAsync(RevocationScope scope)
                => IsGranted(scope) ||
                   (isRevokedOnEveryLink ??= await IsRevokedForGoodAsync(
                       [new(capability.Id, RevocationScope.Unscoped)], capability.ExpiresAt)) == true ||
                   await IsRevokedForGoodAsync([new(capability.Id, scope)], capability.ExpiresAt);

            async Task RecordChainsAsync(ChainSearch search, Capability leaf)
            {
                try
                {
                    await BuildAndVerifyChainAsync(
                        leaf, explicitRoot, applyExpirationCeiling: false, applyCreatedCheck: false,
                        requireDelegatedExpires: false, applyCaveatPolicy: false,
                        applyProofExpiry: !search.ReadsAsSigned, search,
                        accept: async (chain, linkProofs) =>
                        {
                            var scope = chain.Count == 1
                                ? RevocationScope.Root
                                : RevocationScope.ForDelegationProof(linkProofs[^1]!);
                            if (IsGranted(scope))
                                return false;

                            Exception? unknown = null;
                            foreach (var link in chain)
                            {
                                var mayRevoke = await CheckControllersAsync(
                                    verificationMethod, link, VerificationRelationship.CapabilityDelegation,
                                    search.Controllers);
                                if (mayRevoke is null)
                                    unknown ??= UnreachableController(verificationMethod, link, search.Controllers!);
                                if (mayRevoke != true)
                                    continue;

                                grants.Add(new(chain[0].Id, scope, chain[^1].ExpiresAt));
                                if (chain.Count > 1)
                                    firstGranted ??= (chain, linkProofs[^1]!);
                                return false;
                            }

                            if (unknown is null)
                                search.MarkOutOfReach(scope, linkProofs);
                            else
                                search.MarkUnchecked(scope, new()
                                {
                                    Outcome = VerificationOutcome.CouldNotVerify, Message = unknown.Message, Fault = unknown
                                });
                            return false;
                        });
                }
                catch (CapabilityValidationException ex)
                {
                    // The last chain could not be built, which says nothing about the others. If a fault was
                    // the reason, the search has marked it.
                    _logger.LogDebug(ex,
                        "AuthorizeRevocationAsync could not build a chain of capability {CapabilityId}", capability.Id);
                }
            }

            // The proofs that the searches did not reach, could not check or could not read, as far as they name the
            // first granted chain, parent included: with a single record, a holder could drop the recorded signer's
            // proof and present the leaf under a co-signer's. One whose own `expires` has passed is recorded
            // too (#176): a verifier with a slower clock, or a 6.x one sharing the store, still accepts it.
            async Task RecordCoSignersAsync(List<Capability> chain, Proof accepted)
            {
                var (leaf, parent) = (asSigned, AsSigned(chain[^2])); // as the last walk read them
                var controllers = new ControllerAnswers { Refused = live.Controllers!.Refused }; // one more try for the others
                var failures = 0;
                foreach (var proof in ListedFirst(leaf.Proof!.DelegationProofs(),
                             proof => RevocationScope.TryForDelegationProof(proof, out var signer) ? signer : null))
                {
                    if (!RevocationScope.TryForDelegationProof(proof, out var scope) || IsGranted(scope) ||
                        proof.CapabilityChain is not { Length: > 0 } rawChain ||
                        !all.IsSameChain(rawChain, accepted.CapabilityChain!))
                        continue;

                    var isKnown = all.Links.TryGetValue(all.LinkKey(leaf, proof, parent), out var link) &&
                                  link!.Outcome != VerificationOutcome.CouldNotVerify;
                    if (!isKnown)
                        link = await VerifySingleDelegationProofAsync(
                            leaf, proof, parent, requireParentAuthorization: true, applyCreatedCheck: false,
                            applyCaveatPolicy: false, applyProofExpiry: false, requireDelegatedExpires: false,
                            controllers: controllers);
                    if (link!.IsValid)
                    {
                        grants.Add(new(chain[0].Id, scope, leaf.ExpiresAt));
                        continue;
                    }

                    if (link.Outcome == VerificationOutcome.CouldNotVerify)
                        all.MarkUnchecked(proof, link);
                    undecided.Remove(proof);
                    if (!isKnown && ++failures == MaxChainCandidates)
                        return;
                }
            }

            // The other proofs on a chain that cannot be judged here. If the signature verifies, the signer made these
            // statements, and they may lead to a valid chain in another copy or once an outage ends. If it does not,
            // nothing in this copy ties the proof to its signer. A holder gains no more by that than by leaving the
            // proof out, which no revocation can see either.
            async Task CheckUndecidedAsync()
            {
                foreach (var (proof, fault) in undecided)
                {
                    if (!RevocationScope.TryForDelegationProof(proof, out var scope) || IsGranted(scope) || faults.ContainsKey(scope))
                        continue;

                    var signature = await VerifySingleDelegationProofAsync(
                        capability, proof, parentCapabilityOverride: null, requireParentAuthorization: false,
                        applyCreatedCheck: false, applyCaveatPolicy: false, applyProofExpiry: false,
                        requireDelegatedExpires: false, signatureOnly: true);
                    if (signature.Outcome == VerificationOutcome.CouldNotVerify)
                        all.MarkUnchecked(scope, signature);
                    else if (signature.IsValid)
                        all.MarkUnchecked(scope, fault);
                }
            }
        }
        catch (Exception ex)
        {
            // Fail closed on ANY fault from the chain walk, not just a malformed chain.
            // Building the chain can throw CapabilityValidationException, JsonException, or a
            // DID-resolution error — all of which mean "cannot establish authorization", i.e. not
            // authorized. RevokeCapabilityAsync's own top-level catch would also fail closed (no caller
            // was ever at crash risk), but catching here keeps the authorization decision local and
            // attributes the cause to THIS step rather than the broader revocation flow (PR #84 review;
            // Issue #64). Severity is chosen by LogFailedClosed. What was granted before the fault stands.
            LogFailedClosed(ex,
                "AuthorizeRevocationAsync failed closed for capability {CapabilityId}", capability.Id);
            return (grants, false);
        }
    }

    /// <summary>
    /// <paramref name="capability"/> written the way verification reads it, without changing what is signed; the same
    /// instance when nothing changes. RDFC drops a null in <c>allowedAction</c>, but attenuation would refuse it as an
    /// action that the parent does not allow. For the proofs see <see cref="ProofSet.AsSigned"/>.
    /// </summary>
    private static Capability AsSigned(Capability capability)
    {
        if (!IsRespelled(capability))
            return capability;
        var copy = ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(capability);
        copy.Proof = capability.Proof?.AsSigned();
        copy.AllowedAction = capability.AllowedAction?.Where(action => action is not null).ToArray();
        return copy;
    }

    /// <summary>Whether <see cref="AsSigned"/> changes <paramref name="capability"/>.</summary>
    private static bool IsRespelled(Capability capability)
        => capability.Proof?.IsRespelled == true || capability.AllowedAction?.Contains(null) == true;

    /// <summary>Delegators for one log entry. A holder can choose them, so their number and length are bounded.</summary>
    private static string NamesForLog(IReadOnlyCollection<RevocationScope> scopes)
        => string.Join(", ", scopes.Take(MaxChainCandidates).Select(scope => ForLog(scope.Delegator ?? string.Empty))) +
           (scopes.Count > MaxChainCandidates ? " and more" : string.Empty);

    /// <summary>
    /// A text that a holder can choose, for a log entry. A shortened delegator says so, because a record written for it
    /// would have another key.
    /// </summary>
    private static string ForLog(string text)
        => text.Length > MaxLoggedNameLength ? text[..MaxLoggedNameLength] + "… (shortened)" : text;

    /// <summary>The scopes of the delegators whose proofs <paramref name="capability"/> carries, valid or not.</summary>
    private static IEnumerable<RevocationScope> DelegatorScopes(Capability capability)
    {
        foreach (var proof in capability.Proof?.DelegationProofs() ?? [])
            if (RevocationScope.TryForDelegationProof(proof, out var scope))
                yield return scope;
    }

    /// <summary>
    /// Whether one of <paramref name="lookups"/> finds a record, its own or an unscoped one, that stays active
    /// until <paramref name="expiresAt"/>, when the capability expires anyway (null: that never expires).
    /// </summary>
    private async Task<bool> IsRevokedForGoodAsync(IEnumerable<RevocationLookup> lookups, DateTime? expiresAt)
    {
        foreach (var (capabilityId, scope) in lookups)
        {
            // The service answers with the record in this scope, if any, before an unscoped one.
            if (await _revocationService.GetRevocationAsync(capabilityId, scope) is not { } record)
                continue;
            if (Lasts(record, expiresAt))
                return true;
            if (record.Scope != RevocationScope.Unscoped &&
                await _revocationService.GetRevocationAsync(capabilityId, RevocationScope.Unscoped) is { } unscoped &&
                Lasts(unscoped, expiresAt))
                return true;
        }

        return false;
    }

    private static bool Lasts(RevocationRecord record, DateTime? expiresAt)
        => record.ExpiresAtUtc is not { } until || until >= expiresAt;

    /// <summary>
    /// Reads the informational reason/metadata, which the revocation context makes RDFC sign. They
    /// must not be used for authorization. Only the shapes the signer emits are accepted: a reason
    /// written as an array (<c>["…"]</c>) signs the same statement, so the record would silently lose it.
    /// </summary>
    private static bool TryReadSignedRevocationDetails(
        Proof proof, out string? reason, out IDictionary<string, string>? metadata)
    {
        reason = null;
        metadata = null;
        if (proof.AdditionalProperties is not { } extra)
            return true;

        if (extra.TryGetValue(Proof.RevocationReasonField, out var reasonElement))
        {
            if (reasonElement.ValueKind != JsonValueKind.String)
                return false;
            reason = reasonElement.GetString();
        }

        if (extra.TryGetValue(Proof.RevocationMetadataField, out var metadataElement))
        {
            if (metadataElement.ValueKind != JsonValueKind.Object ||
                metadataElement.EnumerateObject().Any(entry => entry.Value.ValueKind != JsonValueKind.String))
                return false;
            metadata = metadataElement.Deserialize(ZcapJsonOptions.TypeInfo<Dictionary<string, string>>());
        }

        return true;
    }

    /// <summary>
    /// Checks whether a capability id is revoked in <paramref name="scope"/> (#158): by a record in that
    /// scope or by an unscoped one.
    /// COMPLIANCE FIX: MUST-21 - Check revocation status
    /// </summary>
    public Task<bool> IsCapabilityRevokedAsync(string capabilityId, RevocationScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (string.IsNullOrEmpty(capabilityId))
            return Task.FromResult(false);

        return _revocationService.IsRevokedAsync(capabilityId, scope);
    }

    /// <summary>
    /// Records one grant, naming the authorizing chain's root (informational). A record already in its scope is
    /// left as it is (#195), since it tells who revoked first and why, unless it lapses before the capability
    /// expires. An unscoped record is an operator's to withdraw, so it does not stand in for this one.
    /// </summary>
    private async Task RevokeCapabilityCoreAsync(
        string capabilityId,
        RevocationGrant grant,
        string revokerDid,
        string? reason = null,
        IDictionary<string, string>? metadata = null)
    {
        if (await _revocationService.GetRevocationAsync(capabilityId, grant.Scope) is { } existing &&
            existing.Scope == grant.Scope && Lasts(existing, grant.CapabilityExpiresAt))
            return;

        await _revocationService.RevokeAsync(new RevocationRequest
        {
            CapabilityId = capabilityId,
            Scope = grant.Scope,
            RootCapabilityId = grant.RootCapabilityId,
            RevokedBy = revokerDid,
            Reason = reason,
            Metadata = metadata
        });
    }
}

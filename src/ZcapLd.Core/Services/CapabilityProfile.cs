using System.Text.Json;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Services;

/// <summary>
/// Reject unsupported vocabulary before trusting or signing authority. Without a caveat registry
/// every <c>caveat</c> is rejected; with one, registered caveats are admitted at capability level
/// only and checked by <see cref="CaveatCodec"/> (#157).
/// </summary>
internal static class CapabilityProfile
{
    internal const string RejectionMessage =
        "Unsupported caveat vocabulary or capability/proof context. Use expires, allowedAction and invocationTarget attenuation with the supported suite contexts, or register the caveat type.";
    // A maximum-length chain with array-form proofs uses more than 32 JSON levels.
    // These inspection limits allow that shape and substantial action lists, while still
    // bounding work on arbitrary extension data and programmatically constructed cycles.
    internal const int MaxInspectionDepth = 64;
    internal const int MaxInspectionValues = 65_536;
    internal const string KeywordKeyMessage =
        "Capability and proof JSON may not use JSON-LD keywords (other than @context) or IRIs as keys: they " +
        "can restate signed terms the verifier does not read.";
    internal const string ProofMemberTypeMessage =
        "A proof member has a JSON type the Data Integrity proof model does not accept (for example, a " +
        "domain, challenge or nonce that is not a string).";
    internal const string InspectionLimitMessage =
        "Capability/proof inspection exceeds the depth (64) or visited-value (65536) limit.";
    internal const string ProofContextMessage =
        "A proof may not carry its own @context: proofs are canonicalized under the document's context, so a " +
        "proof-level @context is never signed.";
    internal const string SelfReferenceMessage =
        "An object nested in a capability may not carry that capability's own id: it can hold signed terms, such as " +
        "allowedAction or expires, that the verifier does not read.";
    internal const string NestedAuthorityMessage =
        "allowedAction, invocationTarget, parentCapability and capabilityChain may not appear in an object nested in a " +
        "capability or proof member: there they can hide a signed restriction or a co-signer's proof, or describe a " +
        "second capability.";
    internal const string OwnIdMentionMessage =
        "A new capability may not name its own id in an extension member: a holder could move signed terms, such as " +
        "allowedAction, under that reference.";
    internal const string NullProofMemberMessage =
        "A proof member is null. Null makes no RDF statement, so the member is not signed; remove it.";

    // The members the typed Proof reads. The metadata also lists [JsonIgnore] properties, which have no setter.
    internal static readonly HashSet<string> ModeledProofMembers = ZcapJsonOptions.TypeInfo<Proof>().Properties
        .Where(property => property.Set is not null && !property.IsExtensionData)
        .Select(property => property.Name).ToHashSet(StringComparer.Ordinal);

    // Expanded and prefixed forms of the zcap/v1 caveat term are never accepted: only the compact
    // key at capability level, checked against registered types, can carry a caveat.
    private static readonly HashSet<string> CaveatAliases = new(StringComparer.Ordinal)
    {
        "https://w3id.org/security#caveat", "sec:caveat"
    };

    // Terms with no use outside a capability or its proof. controller and expires are absent on purpose:
    // a verification-method object may carry a controller, and the id rule already keeps both from being
    // hidden from their own capability. capabilityChain marks a delegation proof: where a signed proof member
    // names the capability embedded in that proof, a holder can move one of that capability's proofs into an
    // object there, and the model no longer sees the co-signer (#195).
    private static readonly HashSet<string> AuthorityTerms = new(StringComparer.Ordinal)
    {
        "allowedAction", "invocationTarget", "parentCapability", "capabilityChain"
    };

    internal static bool IsSupportedProof(Proof? proof, CaveatTypeRegistry? caveats = null)
        => GetProofRejectionReason(proof, caveats) is null;

    internal static string? GetProofRejectionReason(Proof? proof, CaveatTypeRegistry? caveats = null)
        => proof is null ? null : Validate(new Capability { Proof = proof }, null, caveats,
            () => CanonicalizationBudget.AllowsProof(proof))?.Message;

    internal static void EnsureSupported(Capability? capability, object[]? chain = null, CaveatTypeRegistry? caveats = null)
    {
        if (Validate(capability, chain, caveats) is { } failure)
            throw new CapabilityValidationException(failure.Message ?? RejectionMessage);
    }

    internal static void EnsureInvokedSupported(InvocationCapability? capability, CaveatTypeRegistry? caveats)
    {
        if (ValidateInvoked(capability, caveats) is { } failure)
            throw new CapabilityValidationException(failure.Message ?? RejectionMessage);
    }

    // Inspect capability/proof JSON, including extension data: @nest/@graph or a nested object
    // with the capability's id can hold RDF properties of that same capability, and an object that
    // describes a second capability can be written as the outer one (#175). Application
    // document bodies are outside this scan. Restrict contexts to prevent alternate aliases.
    // Bounds also reject cycles in programmatically constructed capability graphs.
    internal static bool IsSupported(Capability? capability, object[]? chain = null, CaveatTypeRegistry? caveats = null)
        => Validate(capability, chain, caveats) is null;

    internal static string? GetRejectionReason(Capability? capability, object[]? chain = null, CaveatTypeRegistry? caveats = null)
        => Validate(capability, chain, caveats)?.Message;

    /// <summary>
    /// Returns <see langword="null"/> when the capability (and optional chain) uses only supported
    /// vocabulary, otherwise the failure: <see cref="VerificationOutcome.UnsupportedCaveat"/> for an
    /// unregistered caveat type, else <see cref="VerificationOutcome.MalformedCapability"/>.
    /// </summary>
    internal static VerificationResult? Validate(Capability? capability, object[]? chain = null, CaveatTypeRegistry? caveats = null)
        // Only a proof makes a verifier canonicalize a capability, so a trusted root is not charged. The signer
        // charges a new capability together with its new proof.
        => Validate(capability, chain, caveats, () => capability?.Proof is null || CanonicalizationBudget.Allows(capability));

    /// <summary>
    /// The same checks for a capability inside a signed invocation. The invocation's proof covers it, so it is
    /// charged even when it has no proof of its own.
    /// </summary>
    internal static VerificationResult? ValidateInvoked(InvocationCapability? capability, CaveatTypeRegistry? caveats)
        => Validate(capability?.EmbeddedCapability, null, caveats, () => CanonicalizationBudget.Allows(capability?.EmbeddedCapability));

    private static VerificationResult? Validate(
        Capability? capability, object[]? chain, CaveatTypeRegistry? caveats, Func<bool> withinBudget)
    {
        var registry = caveats is { IsEmpty: false } ? caveats : null;
        var remaining = MaxInspectionValues;
        VerificationResult? failure = null;
        try
        {
            return Check(capability, 0, capabilityLevel: true) &&
                   (chain == null || chain.All(entry => Check(entry, 0, capabilityLevel: true))) &&
                   // Last: it charges only JSON the scan has accepted.
                   (withinBudget() || Fail(Malformed(CanonicalizationBudget.LimitMessage)))
                ? null
                : failure ?? Malformed(RejectionMessage);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
        {
            // The cause is part of the message: a serializer without metadata for a value (reflection
            // disabled under native AOT, #154) reads very differently from a malformed body.
            return Malformed($"Capability/proof JSON could not be inspected safely: {ex.Message}");
        }

        // capabilityLevel: the value sits where a capability object belongs (the scanned capability,
        // a capabilityChain entry, an invocation's capability), the only place a caveat may appear.
        // ownId: the id of the capability whose extension members hold the value.
        bool Check(object? value, int depth, bool capabilityLevel = false, string? ownId = null)
        {
            if (--remaining < 0 || depth > MaxInspectionDepth)
                return Fail(Malformed(InspectionLimitMessage));
            if (value is null or string) return true;
            if (value is Capability cap)
            {
                if (BindingFailure(cap) is { } binding)
                    return Fail(Malformed(binding));
                if (!CheckContext(cap.Context) ||
                    cap.AdditionalProperties?.ContainsKey("@context") == true ||
                    !CheckCapabilityProperties(cap.AdditionalProperties, cap.Context, depth, cap.Id ?? string.Empty)) return false;
                return cap.Proof == null || cap.Proof.Values.All(proof =>
                    (string.IsNullOrEmpty(proof.VerificationMethod) || CanonicalIri.IsBindable(proof.VerificationMethod) ||
                     Fail(Malformed($"verificationMethod {CanonicalIri.BindableMessage}."))) &&
                    (proof.AdditionalProperties == null ||
                     proof.AdditionalProperties.All(member => CheckProofMember(member.Key, member.Value, depth + 1))) &&
                    (proof.CapabilityChain == null || proof.CapabilityChain.All(entry => Check(entry, depth + 1, capabilityLevel: true))) &&
                    CheckProofCapability(proof, depth + 1) &&
                    // Last, once the scan has bounded the proof: DataProofs must be able to model it.
                    (LegacyProofCrypto.TryMapProof(proof, out _) || Fail(Malformed(ProofMemberTypeMessage))));
            }

            var json = value is JsonElement element ? element :
                JsonSerializer.SerializeToElement(value, ZcapJsonOptions.TypeInfo<object>());
            if (json.ValueKind == JsonValueKind.Array)
                return json.EnumerateArray().All(entry => Check(entry, depth + 1, ownId: ownId));
            if (json.ValueKind != JsonValueKind.Object)
                return true;

            if (capabilityLevel)
                ownId = json.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String ? id.GetString() : string.Empty;

            JsonElement? caveat = null;
            JsonElement? context = null;
            foreach (var property in json.EnumerateObject())
            {
                if (!capabilityLevel && NestedMemberFailure(property, ownId) is { } nested)
                    return Fail(Malformed(nested));
                if (capabilityLevel && property.Name == CaveatCodec.Property)
                    caveat = property.Value;
                else if (capabilityLevel && property.Name == "proof")
                {
                    // A serialized capability's proofs (an embedded ancestor on the wire) follow the typed
                    // Proof rules below; elsewhere "proof" is an ordinary member.
                    if (!CheckRawProofs(property.Value, depth + 1)) return false;
                }
                else if (!CheckProperty(property.Name, property.Value, depth, ownId))
                    return false;
                if (property.Name == "@context")
                    context = property.Value;
            }

            return caveat is not { } caveatValue || CheckCaveat(caveatValue, context);
        }

        // A proof reached as JSON: an embedded ancestor's proof or proof array on the wire. As in a typed Proof
        // (#159 review), capabilityChain entries and an invocation's capability are capability-level. Every other
        // member goes through CheckProofMember, which both forms share.
        bool CheckRawProofs(JsonElement value, int depth)
        {
            if (--remaining < 0 || depth > MaxInspectionDepth)
                return Fail(Malformed(InspectionLimitMessage));
            if (value.ValueKind == JsonValueKind.Array)
                return value.EnumerateArray().All(entry => CheckRawProofs(entry, depth + 1));
            if (value.ValueKind != JsonValueKind.Object)
                return Check(value, depth);

            foreach (var member in value.EnumerateObject())
            {
                // The typed Proof reads a null member that it models as absent, so it is no extension here either.
                if (member.Value.ValueKind == JsonValueKind.Null && ModeledProofMembers.Contains(member.Name))
                    continue;
                if (member.Name == "capabilityChain" && member.Value.ValueKind == JsonValueKind.Array)
                {
                    if (!member.Value.EnumerateArray().All(entry => Check(entry, depth + 1, capabilityLevel: true)))
                        return false;
                }
                else if (member.Name == "capability" && member.Value.ValueKind == JsonValueKind.Object)
                {
                    var purpose = value.TryGetProperty("proofPurpose", out var text) && text.ValueKind == JsonValueKind.String
                        ? text.GetString() : null;
                    if (!Check(member.Value, depth + 1, capabilityLevel: EmbedsCapability(purpose))) return false;
                }
                else if (!CheckProofMember(member.Name, member.Value, depth))
                {
                    return false;
                }
            }

            return true;
        }

        // Only an invocation embeds a capability here. On a delegation proof the member is one more place to move a
        // co-signer's proof to, so an object there is scanned like any other nested one (#195).
        static bool EmbedsCapability(string? proofPurpose)
            => proofPurpose is Proof.CapabilityInvocationPurpose or Proof.CapabilityRevocationPurpose;

        bool CheckProofCapability(Proof proof, int depth)
            => proof.Capability?.EmbeddedCapability is not { } embedded ||
               (EmbedsCapability(proof.ProofPurpose)
                   ? Check(embedded, depth, capabilityLevel: true)
                   : Check(JsonSerializer.SerializeToElement(embedded, ZcapJsonOptions.TypeInfo<Capability>()), depth));

        // One proof member, for a typed proof's extensions and for a proof on the wire, so that these rules cannot
        // differ between the two forms (#175 review). A proof carries no @context of its own: it is canonicalized
        // under the document's, so one on the wire is unsigned under RDFC (DataProofs replaces it) and unread, and is
        // refused (#159 review). A revocation's metadata is a JSON literal under the revocation context: its member
        // names are data, not JSON-LD keys, but its values count towards the inspection limits. A capability may not
        // use that context, so in a delegation proof the member is an undefined term and DataProofs refuses the proof.
        // A null member makes no RDF statement, so a holder could add one to a signed proof (#176). A null inside the
        // metadata is data like its other values: it is part of the signed literal, and the revocation path refuses
        // every metadata value that is not a string.
        // The verifier reads a proof's own expires, so a wrong JSON type refuses the capability in both forms. A string
        // that is not a date, or has passed, fails that proof only (#176).
        bool CheckProofMember(string name, JsonElement value, int depth) => name switch
        {
            "@context" => Fail(Malformed(ProofContextMessage)),
            Proof.RevocationMetadataField => value.ValueKind == JsonValueKind.Object && CheckLiteral(value, depth + 1),
            _ => CheckProperty(name, value, depth) &&
                 (value.ValueKind != JsonValueKind.Null || Fail(Malformed(NullProofMemberMessage))) &&
                 (name != Proof.ExpiresField || value.ValueKind == JsonValueKind.String || Fail(Malformed(ProofMemberTypeMessage))),
        };

        // A JSON literal: of the rules of this scan, only the inspection limits apply. The work limit charges it too.
        bool CheckLiteral(JsonElement value, int depth)
        {
            if (--remaining < 0 || depth > MaxInspectionDepth)
                return Fail(Malformed(InspectionLimitMessage));
            return value.ValueKind switch
            {
                JsonValueKind.Object => value.EnumerateObject().All(member => CheckLiteral(member.Value, depth + 1)),
                JsonValueKind.Array => value.EnumerateArray().All(entry => CheckLiteral(entry, depth + 1)),
                _ => true,
            };
        }

        bool CheckCapabilityProperties(Dictionary<string, JsonElement>? properties, object? context, int depth, string ownId)
        {
            if (properties is null) return true;
            foreach (var (name, value) in properties)
            {
                if (name == CaveatCodec.Property)
                {
                    if (!CheckCaveat(value, context)) return false;
                }
                else if (!CheckProperty(name, value, depth, ownId))
                {
                    return false;
                }
            }
            return true;
        }

        bool CheckProperty(string name, JsonElement value, int depth, string? ownId = null)
        {
            if (name == CaveatCodec.Property || CaveatAliases.Contains(name)) return false;
            // A JSON-LD keyword or an IRI used as a key restates a term the model does not read:
            // "@nest": {"allowedAction": …}, an "@included" node with the capability's id, or
            // "https://w3id.org/security#allowedAction" signs the same triples as allowedAction, so a
            // holder could hide a signed restriction (actions, expiry) from the verifier.
            if (name.Contains(':') || (name.StartsWith('@') && name != "@context"))
                return Fail(Malformed(KeywordKeyMessage));
            if (registry is not null && !IsAllowedUnderCaveatProfile(name, value)) return false;
            return name == "@context" ? CheckContext(value) : Check(value, depth + 1, ownId: ownId);
        }

        // With caveats enabled the scanned JSON may not reach caveat vocabulary any other way: no
        // property named after a caveat type, and no type naming a caveat type outside a caveat entry.
        bool IsAllowedUnderCaveatProfile(string name, JsonElement value)
        {
            if (registry!.Resolve(name) is not null)
                return false;
            if (name != "type") return true;
            return value.ValueKind switch
            {
                JsonValueKind.String => registry.Resolve(value.GetString()!) is null,
                JsonValueKind.Array => value.EnumerateArray().All(item =>
                    item.ValueKind != JsonValueKind.String || registry.Resolve(item.GetString()!) is null),
                _ => true,
            };
        }

        bool CheckCaveat(JsonElement value, object? context)
            => CaveatCodec.TryRead(value, CaveatCodec.ContextUrls(context), registry, materialize: false, out _) is not { } problem
               || Fail(problem);

        bool CheckContext(object? context)
        {
            bool Known(string? url) => url == ZcapSuiteCatalog.ZcapContextUrl || ZcapSuiteCatalog.IsSupportedContext(url) ||
                                       (registry is not null && url is not null && registry.TryGetByContextUrl(url, out _));
            if (context is string url) return Known(url);
            var json = context is JsonElement element ? element
                : JsonSerializer.SerializeToElement(context!, ZcapJsonOptions.TypeInfo<object>());
            if (json.ValueKind == JsonValueKind.String) return Known(json.GetString());
            // No inline definitions, scoped aliases, or unrelated offline vocabulary. This is
            // intentionally a supported-profile restriction, not a second JSON-LD expander.
            if (json.ValueKind == JsonValueKind.Array && json.GetArrayLength() is > 0 and <= 32 &&
                json.EnumerateArray().All(entry => entry.ValueKind == JsonValueKind.String && Known(entry.GetString())))
                return true;
            if (registry is not null && json.ValueKind == JsonValueKind.Array &&
                json.EnumerateArray().Any(entry => entry.ValueKind == JsonValueKind.String &&
                                                    entry.GetString()!.StartsWith(CaveatTypeRegistry.ContextUrlPrefix, StringComparison.Ordinal) &&
                                                    !registry.TryGetByContextUrl(entry.GetString()!, out _)))
                return Fail(VerificationResult.Fail(VerificationOutcome.UnsupportedCaveat,
                    "The capability uses a caveat context this verifier has not registered."));
            return false;
        }

        bool Fail(VerificationResult result)
        {
            failure ??= result;
            return false;
        }
    }

    // RDFC signs statements, not positions (#175). Where the signed JSON refers to the capability's id, a holder
    // can put an object with that id and move signed terms into it; the bytes stay the same and the model no
    // longer sees them. And an object that describes a second capability can change places with the outer one.
    // DataProofs refuses an IRI it would respell, so an exact comparison finds every object for the same node.
    private static string? NestedMemberFailure(JsonProperty member, string? ownId)
    {
        if (ownId is not null && member.Name == "id" && member.Value.ValueKind == JsonValueKind.String &&
            member.Value.ValueEquals(ownId))
            return SelfReferenceMessage;
        return AuthorityTerms.Contains(member.Name) ? NestedAuthorityMessage : null;
    }

    /// <summary>
    /// Refuses to issue a capability that names its own id in an extension member, at any depth. Only a new
    /// capability is held to this: one already issued with a plain reference verifies, but 6.x verifiers accept
    /// altered copies of it. Caveat parameters are JSON literals, where the id is not a reference.
    /// </summary>
    internal static void EnsureDoesNotNameItself(Capability capability)
    {
        bool named;
        try
        {
            named = capability.AdditionalProperties?.Any(
                member => member.Key != CaveatCodec.Property && Names(member.Value)) == true;
        }
        catch (InvalidOperationException ex)
        {
            // A string that is not valid UTF-16 cannot be compared, nor signed.
            throw new CapabilityValidationException($"Capability JSON could not be inspected safely: {ex.Message}");
        }

        if (named)
            throw new CapabilityValidationException(OwnIdMentionMessage);

        bool Names(JsonElement value) => value.ValueKind switch
        {
            JsonValueKind.String => value.ValueEquals(capability.Id),
            JsonValueKind.Array => value.EnumerateArray().Any(Names),
            JsonValueKind.Object => value.EnumerateObject().Any(member => Names(member.Value)),
            _ => false,
        };
    }

    // Fields RDFC would silently drop (or normalize) cannot be trusted: a malformed id removes the
    // whole capability from the signed graph, a malformed target or controller removes that triple.
    private static string? BindingFailure(Capability capability)
    {
        if (!string.IsNullOrEmpty(capability.Id) && !CanonicalIri.IsCanonical(capability.Id))
            return $"Capability id {CanonicalIri.RequirementMessage}.";
        if (!string.IsNullOrEmpty(capability.ParentCapability) && !CanonicalIri.IsCanonical(capability.ParentCapability))
            return $"parentCapability {CanonicalIri.RequirementMessage}.";
        if (!string.IsNullOrEmpty(capability.InvocationTarget) && !CanonicalIri.IsSignedTarget(capability.InvocationTarget))
            return $"invocationTarget {CanonicalIri.TargetMessage}.";
        if (capability.Controller?.Values.Any(controller => !CanonicalIri.IsBindable(controller)) == true)
            return $"Every controller {CanonicalIri.BindableMessage}.";
        return null;
    }

    private static VerificationResult Malformed(string message)
        => VerificationResult.Fail(VerificationOutcome.MalformedCapability, message);
}

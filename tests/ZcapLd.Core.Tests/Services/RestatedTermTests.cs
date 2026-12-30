using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using NetCrypto;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Services;

/// <summary>
/// JSON-LD lets a holder restate a signed term under a key the model does not read: inside
/// <c>@nest</c>, in an <c>@included</c> node with the capability's own id, or under its full IRI.
/// The signed graph, and so the delegator's signature, is unchanged, but the model would see no
/// <c>allowedAction</c> or <c>expires</c>. The verifier must refuse such keys in every profile.
/// <para>
/// No unusual key is needed when the delegator signed a member that refers to the capability's own id
/// (#175): an object with that id under the member is the same node, so the terms can move there.
/// </para>
/// </summary>
public class RestatedTermTests
{
    private readonly InMemoryDidProvider _did = new();
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;

    public RestatedTermTests()
    {
        _signing = new SigningService(_did, _did);
        _caps = new CapabilityService(_signing);
    }

    private VerificationService Verifier(InMemoryRevocationStore? store = null)
        => new(_did, new RevocationService(store ?? new InMemoryRevocationStore()), new InMemoryNonceStore());

    private static Capability Rewrite(Capability capability, Action<JsonObject> edit)
    {
        var json = JsonSerializer.SerializeToNode(capability, ZcapJsonOptions.Default)!.AsObject();
        edit(json);
        return json.Deserialize<Capability>(ZcapJsonOptions.Default)!;
    }

    private static void Hide(JsonObject node, string term, string carrier)
    {
        var value = node[term]!.DeepClone();
        node.Remove(term);
        switch (carrier)
        {
            case "@nest":
                node["@nest"] = new JsonObject { [term] = value };
                break;
            case "@included":
                node["@included"] = new JsonArray(new JsonObject { ["id"] = node["id"]!.DeepClone(), [term] = value });
                break;
            default:
                node[carrier] = value;
                break;
        }
    }

    private async Task<(Capability root, Capability readOnly, string holder)> ReadOnlyGrantAsync(string target)
    {
        var owner = _did.GenerateDidKey();
        var holder = _did.GenerateDidKey();
        var root = await TestRoots.CreateAndRegisterRootAsync(_caps, _did, owner, target); // no allowedAction
        var readOnly = await _caps.DelegateCapabilityAsync(root, holder, new[] { "read" }, DateTime.UtcNow.AddDays(5));
        return (root, readOnly, holder);
    }

    [Theory(DisplayName = "A holder cannot hide its allowedAction to invoke another action")]
    [InlineData("@nest")]
    [InlineData("@included")]
    [InlineData("https://w3id.org/security#allowedAction")]
    public async Task HiddenAllowedAction_Refused(string carrier)
    {
        var (_, readOnly, holder) = await ReadOnlyGrantAsync("https://example.com/restated/" + Uri.EscapeDataString(carrier));
        var tampered = Rewrite(readOnly, json => Hide(json, "allowedAction", carrier));
        tampered.AllowedAction.Should().BeNull("the model no longer sees the restriction");

        var envelope = new Invocation
        {
            Capability = InvocationCapability.FromCapability(tampered), CapabilityAction = "write",
            InvocationTarget = tampered.InvocationTarget,
        };
        // SigningService refuses to embed such a capability; the holder's own signer would not.
        envelope.Proof = await RawProofSigner.SignInvocationAsync(_did, envelope, holder);
        // The profile check runs before the signature, so swapping the capability into an honest
        // Data Integrity proof reaches it as a holder-signed document would.
        var secured = await _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(readOnly), "write", tampered.InvocationTarget, holder);
        secured["proof"]!["capability"] = JsonSerializer.SerializeToNode(tampered, ZcapJsonOptions.Default);

        (await Verifier().VerifyInvocationDetailedAsync(envelope, tampered)).Outcome
            .Should().Be(VerificationOutcome.MalformedCapability);
        (await Verifier().VerifyCapabilityInvocationDetailedAsync(secured, "write", new[] { tampered.InvocationTarget }))
            .Outcome.Should().Be(VerificationOutcome.MalformedCapability);
        (await Verifier().VerifyCapabilityChainDetailedAsync(tampered)).Outcome
            .Should().Be(VerificationOutcome.MalformedCapability);
    }

    [Fact(DisplayName = "Signing refuses a capability that restates a term under a keyword")]
    public async Task Signing_RestatedTerm_Throws()
    {
        var (root, readOnly, _) = await ReadOnlyGrantAsync("https://example.com/restated/signing");
        var tampered = Rewrite(readOnly, json => Hide(json, "allowedAction", "@nest"));

        var sign = () => _signing.SignCapabilityAsync(
            tampered, root.Controller!.Values.Single(), Proof.CapabilityDelegationPurpose, new object[] { root.Id });

        (await sign.Should().ThrowAsync<CapabilityValidationException>())
            .WithMessage(CapabilityProfile.KeywordKeyMessage);
    }

    [Fact(DisplayName = "A holder cannot hide the restrictions of an embedded ancestor either")]
    public async Task HiddenAncestorRestriction_Refused()
    {
        var owner = _did.GenerateDidKey();
        var middle = _did.GenerateDidKey();
        var holder = _did.GenerateDidKey();
        var root = await TestRoots.CreateAndRegisterRootAsync(_caps, _did, owner, "https://example.com/restated/depth");
        var parent = await _caps.DelegateCapabilityAsync(root, middle, new[] { "read" }, DateTime.UtcNow.AddDays(5));
        var leaf = await _caps.DelegateCapabilityAsync(parent, holder, new[] { "read" }, DateTime.UtcNow.AddDays(4), signerDid: middle);
        var tampered = Rewrite(leaf, json =>
        {
            Hide(json, "allowedAction", "@nest");
            Hide(json["proof"]!["capabilityChain"]![1]!.AsObject(), "allowedAction", "@nest");
        });
        var invocation = new Invocation
        {
            Capability = InvocationCapability.FromCapability(tampered), CapabilityAction = "write",
            InvocationTarget = tampered.InvocationTarget,
        };
        invocation.Proof = await RawProofSigner.SignInvocationAsync(_did, invocation, holder);

        (await Verifier().VerifyInvocationDetailedAsync(invocation, tampered)).Outcome
            .Should().Be(VerificationOutcome.MalformedCapability);
    }

    [Fact(DisplayName = "Standalone proof verification cannot be shown an expired link as current")]
    public async Task HiddenExpiry_StandaloneProof_Refused()
    {
        var owner = _did.GenerateDidKey();
        var root = await TestRoots.CreateAndRegisterRootAsync(_caps, _did, owner, "https://example.com/restated/expiry");
        var expired = new Capability
        {
            Context = new object[] { "https://w3id.org/zcap/v1", "https://w3id.org/security/suites/ed25519-2020/v1" },
            Id = $"urn:uuid:{Guid.NewGuid()}",
            ParentCapability = root.Id,
            Controller = _did.GenerateDidKey(),
            InvocationTarget = root.InvocationTarget,
            AllowedAction = new[] { "read" },
            Expires = ZcapTimestamps.Format(DateTime.UtcNow.AddDays(-1)),
        };
        expired.Proof = await _signing.SignCapabilityAsync(expired, owner, Proof.CapabilityDelegationPurpose, new object[] { root.Id });
        (await Verifier().VerifyCapabilityProofDetailedAsync(expired)).Outcome.Should().Be(VerificationOutcome.Expired);

        var tampered = Rewrite(expired, json => Hide(json, "expires", "@nest"));

        (await Verifier().VerifyCapabilityProofDetailedAsync(tampered)).Outcome
            .Should().Be(VerificationOutcome.MalformedCapability);
    }

    [Theory(DisplayName = "A signed revocation reason or metadata cannot be erased in transit")]
    [InlineData("value-object")]
    [InlineData("array")]
    [InlineData("@nest")]
    [InlineData("metadata-array")]
    public async Task RevocationDetails_ErasureForms_Refused(string form)
    {
        var (_, readOnly, holder) = await ReadOnlyGrantAsync("https://example.com/restated/revocation-" + form.TrimStart('@'));
        var store = new InMemoryRevocationStore();
        var signed = await _signing.SignRevocationAsync(readOnly.Id, holder, readOnly.InvocationTarget,
            reason: "key compromised", metadata: new Dictionary<string, string> { ["ticket"] = "SEC-1" });

        // Each form signs the same statements, so only the verifier's shape check can refuse it.
        var wire = JsonSerializer.SerializeToNode(signed, ZcapJsonOptions.Default)!.AsObject();
        var proof = wire["proof"]!.AsObject();
        var reason = proof[Proof.RevocationReasonField]!.DeepClone();
        var metadata = proof[Proof.RevocationMetadataField]!.DeepClone();
        switch (form)
        {
            case "value-object":
                proof[Proof.RevocationReasonField] = new JsonObject { ["@value"] = reason };
                break;
            case "array":
                proof[Proof.RevocationReasonField] = new JsonArray(reason);
                break;
            case "@nest":
                proof.Remove(Proof.RevocationReasonField);
                proof.Remove(Proof.RevocationMetadataField);
                proof["@nest"] = new JsonObject { [Proof.RevocationReasonField] = reason, [Proof.RevocationMetadataField] = metadata };
                break;
            case "metadata-array":
                proof[Proof.RevocationMetadataField] = new JsonArray(metadata);
                break;
        }
        var tampered = wire.Deserialize<Invocation>(ZcapJsonOptions.Default)!;

        (await Verifier(store).RevokeCapabilityAsync(readOnly, tampered)).Should().BeFalse();
        var key = RevocationScope.ForDelegationProof(readOnly.Proof!.Primary).KeyFor(readOnly.Id);
        (await store.GetAsync([key])).Should().BeEmpty();
        (await Verifier(store).RevokeCapabilityAsync(readOnly, signed)).Should().BeTrue();
        (await store.GetAsync([key])).Single().Reason.Should().Be("key compromised");
    }

    // ─── A capability that refers to its own id (#175) ───────────────────────────────────────────────

    private const string OwnId = "$own";
    private static readonly string[] CapabilityTerms =
        ["id", "parentCapability", "controller", "invocationTarget", "expires", "allowedAction"];

    /// <summary>
    /// A link signed below the issuer's own checks, as a 6.x issuer signs it, received as wire JSON.
    /// <see cref="OwnId"/> in <paramref name="extension"/> stands for the link's id.
    /// </summary>
    private async Task<Capability> SignLinkAsync(
        Capability parent, string signer, string controller, string extension, DateTime? expires = null,
        string[]? actions = null, string? id = null, CaveatTypeRegistry? caveats = null)
    {
        id ??= $"urn:uuid:{Guid.NewGuid()}";
        var suite = ZcapSuiteCatalog.GetByKeyType((await _did.ResolvePublicKeyAsync(signer)).KeyType)!;
        var contexts = new List<object> { ZcapSuiteCatalog.ZcapContextUrl, suite.ContextUrl };
        if (caveats is not null)
            contexts.Add(CaveatTypeRegistry.GetContextUrl(EpsilonBudgetCaveat.TypeName));
        var link = new Capability
        {
            Context = contexts.ToArray(),
            Id = id,
            ParentCapability = parent.Id,
            Controller = controller,
            InvocationTarget = parent.InvocationTarget,
            AllowedAction = actions ?? ["read"],
            Expires = expires is { } at ? ZcapTimestamps.Format(at) : parent.Expires ?? ZcapTimestamps.Format(DateTime.UtcNow.AddHours(1)),
            AdditionalProperties = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(extension.Replace(OwnId, id)),
        };
        object[] chain = string.IsNullOrEmpty(parent.ParentCapability) ? [parent.Id] : [parent.ParentCapability, parent];
        link.Proof = await RawProofSigner.SignCapabilityAsync(
            _did, link, signer, chain, caveats is null ? null : new LenientRdfcCanonicalizer(caveats));
        return CapabilityJson.Parse(CapabilityJson.Serialize(link));
    }

    private async Task<(Capability Root, string Owner, string Holder)> UnlimitedRootAsync(KeyType keyType = KeyType.Ed25519)
    {
        var owner = _did.GenerateDidKey(keyType);
        var root = await TestRoots.CreateAndRegisterRootAsync(_caps, _did, owner, $"https://example.com/own-id/{Guid.NewGuid()}");
        return (root, owner, _did.GenerateDidKey(keyType));
    }

    /// <summary>Removes <paramref name="terms"/> from the capability and returns them in an object with its id.</summary>
    private static JsonObject Move(JsonObject node, params string[] terms)
    {
        var moved = new JsonObject { ["id"] = node["id"]!.DeepClone() };
        foreach (var term in terms)
        {
            moved[term] = node[term]!.DeepClone();
            node.Remove(term);
        }
        return moved;
    }

    /// <summary>The results of every path that authorizes, each over proofs that are valid for the presented JSON.</summary>
    private async Task<VerificationResult[]> VerifyEverywhereAsync(
        Capability presented, string holder, string action, CaveatTypeRegistry? caveats = null)
    {
        VerificationService NewVerifier() => new(_did, new RevocationService(new InMemoryRevocationStore()),
            new InMemoryNonceStore(), caveats: caveats);
        var envelope = new Invocation
        {
            Capability = InvocationCapability.FromCapability(presented),
            CapabilityAction = action,
            InvocationTarget = presented.InvocationTarget,
        };
        envelope.Proof = await RawProofSigner.SignInvocationAsync(_did, envelope, holder);
        var secured = await RawProofSigner.SignDataIntegrityInvocationAsync(_did, presented, action, holder);
        return
        [
            await NewVerifier().VerifyInvocationDetailedAsync(envelope, presented),
            await NewVerifier().VerifyCapabilityInvocationDetailedAsync(secured, action, [presented.InvocationTarget]),
            await NewVerifier().VerifyCapabilityChainDetailedAsync(presented),
            await NewVerifier().VerifyCapabilityProofDetailedAsync(presented),
        ];
    }

    private static void AssertRefused(IEnumerable<VerificationResult> results, string message)
        => results.Should().AllSatisfy(result =>
        {
            result.Outcome.Should().Be(VerificationOutcome.MalformedCapability);
            result.Message.Should().Be(message);
        });

    private static VerificationOutcome[] Outcomes(IEnumerable<VerificationResult> results)
        => results.Select(result => result.Outcome).ToArray();

    // The original link: read is allowed, write is not, and the chain and proof are valid.
    private async Task AssertUnalteredAsync(Capability link, string holder, CaveatTypeRegistry? caveats = null)
    {
        Outcomes(await VerifyEverywhereAsync(link, holder, "read", caveats)).Should().AllBeEquivalentTo(VerificationOutcome.Valid);
        Outcomes(await VerifyEverywhereAsync(link, holder, "write", caveats)).Should().Equal(
            VerificationOutcome.ActionNotAllowed, VerificationOutcome.ActionNotAllowed,
            VerificationOutcome.Valid, VerificationOutcome.Valid);
    }

    [Theory(DisplayName = "A holder cannot move allowedAction under a member that refers to the capability itself")]
    [InlineData("publicAlias", """{"publicAlias":"$own"}""")]
    [InlineData("delegator", """{"delegator":"$own"}""")]
    [InlineData("invoker", """{"invoker":"$own"}""")]
    [InlineData("capability", """{"capability":"$own"}""")]
    [InlineData("capabilityDelegation", """{"capabilityDelegation":"$own"}""")]
    [InlineData("capabilityInvocation", """{"capabilityInvocation":["$own"]}""")]
    [InlineData("capabilityChain", """{"capabilityChain":["$own"]}""")]
    [InlineData("publicAlias", """{"publicAlias":["$own","urn:example:other"]}""")]
    [InlineData("publicAlias", """{"publicAlias":{"id":"urn:example:other","delegator":"$own"}}""")]
    [InlineData("publicAlias", """{"publicAlias":{"delegator":"$own"}}""")]
    public async Task SelfReference_HiddenAllowedAction_Refused(string term, string extension)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, extension);
        await AssertUnalteredAsync(link, holder);

        var altered = CapabilityJson.Edit(link, json =>
        {
            var moved = Move(json, "allowedAction");
            if (json[term] is JsonObject nested)
                nested["delegator"] = moved;
            else if (json[term] is JsonArray array)
                array[0] = moved;
            else
                json[term] = moved;
        });
        altered.AllowedAction.Should().BeNull("the model no longer sees the restriction");

        AssertRefused(await VerifyEverywhereAsync(altered, holder, "write"), CapabilityProfile.SelfReferenceMessage);
    }

    [Theory(DisplayName = "Every way of writing the moved allowedAction is refused")]
    [InlineData("nested arrays")]
    [InlineData("reference kept beside it")]
    [InlineData("empty top-level list")]
    [InlineData("null at the top level")]
    [InlineData("single string")]
    [InlineData("own context")]
    [InlineData("terms before the id")]
    public async Task SelfReference_Spellings_Refused(string form)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, """{"publicAlias":"$own"}""");
        var altered = CapabilityJson.Edit(link, json =>
        {
            var moved = Move(json, "allowedAction");
            json["publicAlias"] = moved;
            switch (form)
            {
                case "nested arrays":
                    json["publicAlias"] = new JsonArray(new JsonArray(moved.DeepClone()));
                    break;
                case "reference kept beside it":
                    json["publicAlias"] = new JsonArray(json["id"]!.DeepClone(), moved.DeepClone());
                    break;
                case "empty top-level list":
                    json["allowedAction"] = new JsonArray();
                    break;
                case "null at the top level":
                    json["allowedAction"] = null;
                    break;
                case "single string":
                    moved["allowedAction"] = "read";
                    break;
                case "own context":
                    moved["@context"] = ZcapSuiteCatalog.ZcapContextUrl;
                    break;
                case "terms before the id":
                    json["publicAlias"] = new JsonObject
                    {
                        ["allowedAction"] = moved["allowedAction"]!.DeepClone(),
                        ["id"] = json["id"]!.DeepClone(),
                    };
                    break;
            }
        });

        AssertRefused(await VerifyEverywhereAsync(altered, holder, "write"),
            form == "terms before the id" ? CapabilityProfile.NestedAuthorityMessage : CapabilityProfile.SelfReferenceMessage);
    }

    [Theory(DisplayName = "A reference signed as an object is refused under any term")]
    [InlineData("publicAlias")]
    [InlineData("referenceId")]
    [InlineData("capabilityAction")]
    [InlineData("Ed25519VerificationKey2020")]
    public async Task SelfReference_SignedAsObject_Refused(string term)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, $$$"""{"{{{term}}}":{"id":"$own"}}""");
        var altered = CapabilityJson.Edit(link, json => json[term] = Move(json, "allowedAction"));

        AssertRefused(await VerifyEverywhereAsync(altered, holder, "write"), CapabilityProfile.SelfReferenceMessage);
        AssertRefused(await VerifyEverywhereAsync(link, holder, "read"), CapabilityProfile.SelfReferenceMessage);
    }

    [Fact(DisplayName = "Standalone proof verification cannot be shown an expired self-referring link as current")]
    public async Task SelfReference_HiddenExpiry_Standalone_Refused()
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var expired = await SignLinkAsync(root, owner, holder, """{"publicAlias":"$own"}""", DateTime.UtcNow.AddDays(-1));
        (await Verifier().VerifyCapabilityProofDetailedAsync(expired)).Outcome.Should().Be(VerificationOutcome.Expired);

        var altered = CapabilityJson.Edit(expired, json => json["publicAlias"] = Move(json, "expires"));

        // expires is not on the nested-term list, so only the id rule can refuse this.
        AssertRefused([await Verifier().VerifyCapabilityProofDetailedAsync(altered)], CapabilityProfile.SelfReferenceMessage);
    }

    [Theory(DisplayName = "The other authority terms cannot be moved under a self-reference either")]
    [InlineData("expires")]
    [InlineData("controller")]
    [InlineData("invocationTarget")]
    [InlineData("parentCapability")]
    public async Task SelfReference_OtherAuthorityTerms_Refused(string term)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, """{"publicAlias":"$own"}""");
        var altered = CapabilityJson.Edit(link, json => json["publicAlias"] = Move(json, term));

        AssertRefused(
            [await Verifier().VerifyCapabilityChainDetailedAsync(altered), await Verifier().VerifyCapabilityProofDetailedAsync(altered)],
            CapabilityProfile.SelfReferenceMessage);
    }

    [Fact(DisplayName = "A second capability described inside a link cannot be written as the outer one")]
    public async Task SwappedTopLevel_Refused()
    {
        // The delegator signs X (read) with an extension that describes a complete capability Y (write)
        // and refers back to X. Written with Y outside and X inside, the statements are the same.
        var (root, owner, holder) = await UnlimitedRootAsync();
        var other = $"urn:uuid:{Guid.NewGuid()}";
        var description = new JsonObject
        {
            ["capability"] = new JsonObject
            {
                ["id"] = other,
                ["parentCapability"] = root.Id,
                ["controller"] = holder,
                ["invocationTarget"] = root.InvocationTarget,
                ["expires"] = ZcapTimestamps.Format(DateTime.UtcNow.AddHours(1)),
                ["allowedAction"] = new JsonArray("write"),
                ["publicAlias"] = OwnId,
            },
        };
        var link = await SignLinkAsync(root, owner, holder, description.ToJsonString());
        var swapped = CapabilityJson.Edit(link, json =>
        {
            var inner = json["capability"]!.AsObject();
            json.Remove("capability");
            var outer = Move(json, CapabilityTerms[1..]);
            outer["capability"] = other;
            foreach (var term in CapabilityTerms)
                json[term] = inner[term]!.DeepClone();
            json["publicAlias"] = outer;
        });
        swapped.Id.Should().Be(other);
        swapped.AllowedAction.Should().Equal("write");

        // The nested object's id is not the outer one's, so only the nested-term rule can refuse this.
        AssertRefused(await VerifyEverywhereAsync(swapped, holder, "write"), CapabilityProfile.NestedAuthorityMessage);
        AssertRefused(await VerifyEverywhereAsync(link, holder, "read"), CapabilityProfile.NestedAuthorityMessage);
    }

    [Theory(DisplayName = "Each term on the nested-term list is refused in any nested object")]
    [InlineData("""{"allowedAction":"read"}""")]
    [InlineData("""{"invocationTarget":"https://example.com/other"}""")]
    [InlineData("""{"parentCapability":"urn:example:parent"}""")]
    [InlineData("""{"capabilityChain":["urn:example:root"]}""")]
    public async Task NestedAuthorityTerm_Refused(string nested)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, $$"""{"delegator":[{{nested}}]}""");

        AssertRefused(await VerifyEverywhereAsync(link, holder, "read"), CapabilityProfile.NestedAuthorityMessage);
    }

    [Theory(DisplayName = "The nested-term rule covers proof members, typed and in an embedded ancestor")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NestedAuthorityTerm_InProofMember_Refused(bool ancestor)
    {
        var (root, owner, middle) = await UnlimitedRootAsync();
        var holder = _did.GenerateDidKey();
        var leaf = await SignLinkAsync(await SignLinkAsync(root, owner, middle, "{}"), middle, holder, "{}");
        var altered = CapabilityJson.Edit(leaf, json =>
        {
            var proof = json["proof"]!;
            if (ancestor)
                proof = proof["capabilityChain"]![1]!["proof"]!;
            proof["delegator"] = new JsonObject { ["parentCapability"] = "urn:example:parent" };
        });

        AssertRefused([await Verifier().VerifyCapabilityChainDetailedAsync(altered)], CapabilityProfile.NestedAuthorityMessage);
    }

    [Fact(DisplayName = "A middle controller cannot hide its own limit to issue a wider child")]
    public async Task SelfReference_EmbeddedAncestor_MiddleWidens_Refused()
    {
        var (root, owner, middle) = await UnlimitedRootAsync();
        var holder = _did.GenerateDidKey();
        var parent = await SignLinkAsync(root, owner, middle, """{"publicAlias":"$own"}""");
        var child = await SignLinkAsync(parent, middle, holder, "{}", actions: ["write"]);
        Outcomes(await VerifyEverywhereAsync(child, holder, "write")).Should().AllBeEquivalentTo(VerificationOutcome.AttenuationViolation);

        var alteredParent = CapabilityJson.Edit(parent, json => json["publicAlias"] = Move(json, "allowedAction"));
        var widened = await SignLinkAsync(alteredParent, middle, holder, "{}", actions: ["write"]);

        AssertRefused(await VerifyEverywhereAsync(widened, holder, "write"), CapabilityProfile.SelfReferenceMessage);
        var redelegate = () => _caps.DelegateCapabilityAsync(alteredParent, holder, ["write"], signerDid: middle);
        (await redelegate.Should().ThrowAsync<CapabilityValidationException>()).WithMessage(CapabilityProfile.SelfReferenceMessage);
    }

    [Theory(DisplayName = "A limited parent is no floor: the holder cannot alter the leaf and its embedded parent together")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SelfReference_LeafAndEmbeddedParent_Refused(bool parentOnly)
    {
        var (root, owner, middle) = await UnlimitedRootAsync();
        var holder = _did.GenerateDidKey();
        var parent = await SignLinkAsync(root, owner, middle, """{"publicAlias":"$own"}""");
        var leaf = await SignLinkAsync(parent, middle, holder, """{"publicAlias":"$own"}""");
        await AssertUnalteredAsync(leaf, holder);

        var altered = CapabilityJson.Edit(leaf, json =>
        {
            if (!parentOnly)
                json["publicAlias"] = Move(json, "allowedAction");
            var embedded = json["proof"]!["capabilityChain"]![1]!.AsObject();
            embedded["publicAlias"] = Move(embedded, "allowedAction");
        });

        AssertRefused(await VerifyEverywhereAsync(altered, holder, parentOnly ? "read" : "write"), CapabilityProfile.SelfReferenceMessage);
    }

    [Fact(DisplayName = "An unaltered self-reference keeps working: invoke, delegate and revoke")]
    public async Task UnalteredSelfReference_StillWorks()
    {
        var (root, owner, middle) = await UnlimitedRootAsync();
        var holder = _did.GenerateDidKey();
        var issued = await SignLinkAsync(root, owner, middle, """{"publicAlias":"$own"}""");
        await AssertUnalteredAsync(issued, middle);

        // The library's own signer still embeds it, as a parent and in an invocation.
        var child = await _caps.DelegateCapabilityAsync(issued, holder, ["read"], signerDid: middle);
        await AssertUnalteredAsync(child, holder);
        var invocation = _caps.CreateInvocation(child, "read");
        invocation.Proof = await _signing.SignInvocationAsync(invocation, holder);
        (await Verifier().VerifyInvocationDetailedAsync(invocation, child)).Outcome.Should().Be(VerificationOutcome.Valid);

        var verifier = Verifier();
        (await verifier.RevokeCapabilityAsync(issued, await _signing.SignRevocationAsync(issued.Id, middle, issued.InvocationTarget)))
            .Should().BeTrue();
        (await verifier.VerifyCapabilityChainDetailedAsync(child)).Outcome.Should().Be(VerificationOutcome.Revoked);
    }

    [Fact(DisplayName = "An altered copy cannot be used to revoke; the original can")]
    public async Task AlteredCopy_CannotBeRevoked_OriginalCan()
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, """{"publicAlias":"$own"}""");
        var altered = CapabilityJson.Edit(link, json => json["publicAlias"] = Move(json, "allowedAction"));
        var request = await _signing.SignRevocationAsync(link.Id, holder, link.InvocationTarget);
        var verifier = Verifier();

        (await verifier.RevokeCapabilityAsync(altered, request)).Should().BeFalse();
        (await verifier.RevokeCapabilityAsync(link, request)).Should().BeTrue();
    }

    [Theory(DisplayName = "Signing refuses a new capability that names its own id in an extension member")]
    [InlineData("""{"publicAlias":"$own"}""")]
    [InlineData("""{"capabilityInvocation":["urn:example:other","$own"]}""")]
    [InlineData("""{"publicAlias":{"id":"urn:example:other","delegator":"$own"}}""")]
    [InlineData("""{"publicAlias":[[{"delegator":["$own"]}]]}""")]
    [InlineData("""{"referenceId":"$own"}""")]
    public async Task Signing_SelfReference_Throws(string extension)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, extension);
        var sign = () => _signing.SignCapabilityAsync(link, owner, Proof.CapabilityDelegationPurpose, [root.Id]);
        (await sign.Should().ThrowAsync<CapabilityValidationException>()).WithMessage(CapabilityProfile.OwnIdMentionMessage);

        // The same members naming another capability are signed.
        link = await SignLinkAsync(root, owner, holder, extension.Replace(OwnId, "urn:example:another"));
        link.Proof = await _signing.SignCapabilityAsync(link, owner, Proof.CapabilityDelegationPurpose, [root.Id]);
        (await Verifier().VerifyCapabilityChainDetailedAsync(link)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Fact(DisplayName = "Signing reports a string it cannot compare with the id as invalid content")]
    public async Task Signing_InvalidUtf16_Throws()
    {
        var owner = _did.GenerateDidKey();
        var link = new Capability
        {
            Id = "urn:uuid:3f0f2c0e-7f0b-4f43-9a8e-6f1c0c1f5a10",
            ParentCapability = "urn:zcap:root:x",
            Controller = owner,
            InvocationTarget = "https://example.com/x",
            Expires = ZcapTimestamps.Format(DateTime.UtcNow.AddHours(1)),
            // As long as the id once decoded, and equal to it up to the unpaired surrogate.
            AdditionalProperties = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
                """{"publicAlias":"urn:uuid:3f0f2c0e-7f0b-4f43-9a8e-6f1c0c1f5\ud800"}"""),
        };

        var sign = () => _signing.SignCapabilityAsync(link, owner, Proof.CapabilityDelegationPurpose, [link.ParentCapability]);
        await sign.Should().ThrowAsync<CapabilityValidationException>();
    }

    // A trusted root is unsigned, but it is inspected like any other capability. The resolver path reports a root it
    // cannot use as CouldNotVerify, as it already did for other unsupported content.
    [Theory(DisplayName = "A trusted root follows the nested-object rules, and may name its own id as a string")]
    [InlineData("""{"publicAlias":"$own"}""", VerificationOutcome.Valid, VerificationOutcome.Valid)]
    [InlineData("""{"publicAlias":{"id":"$own"}}""", VerificationOutcome.CouldNotVerify, VerificationOutcome.MalformedCapability)]
    [InlineData("""{"delegator":{"invocationTarget":"https://example.com/other"}}""", VerificationOutcome.CouldNotVerify, VerificationOutcome.MalformedCapability)]
    public async Task TrustedRoot_FollowsTheSameRules(string extension, VerificationOutcome resolved, VerificationOutcome supplied)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, "{}");
        root.AdditionalProperties = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(extension.Replace(OwnId, root.Id));
        _did.RegisterRoot(root);

        (await Verifier().VerifyCapabilityChainDetailedAsync(link)).Outcome.Should().Be(resolved);
        (await Verifier().VerifyCapabilityChainDetailedAsync(link, root)).Outcome.Should().Be(supplied);
    }

    [Theory(DisplayName = "A signed request cannot revoke a capability with unsupported content; an operator record can")]
    [InlineData("""{"publicAlias":{"id":"$own"}}""")]
    [InlineData("""{"capability":{"id":"urn:example:x","allowedAction":["read"]}}""")]
    public async Task UnsupportedNestedObject_RevokedByOperatorRecord(string extension)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, extension);
        var scope = RevocationScope.ForDelegationProof(link.Proof!.Primary);
        var revocations = new RevocationService(new InMemoryRevocationStore());
        var verifier = new VerificationService(_did, revocations, new InMemoryNonceStore());

        (await verifier.RevokeCapabilityAsync(link, await _signing.SignRevocationAsync(link.Id, owner, link.InvocationTarget)))
            .Should().BeFalse();
        (await revocations.IsRevokedAsync(link.Id, scope)).Should().BeFalse();

        await revocations.RevokeAsync(new RevocationRequest { CapabilityId = link.Id, Scope = scope, RevokedBy = owner });
        (await revocations.IsRevokedAsync(link.Id, scope)).Should().BeTrue();
    }

    [Theory(DisplayName = "Signing refuses the nested shapes the verifier refuses")]
    [InlineData("""{"publicAlias":{"id":"$own"}}""", true)]
    [InlineData("""{"delegator":{"id":"urn:example:other","parentCapability":"urn:example:parent"}}""", false)]
    public async Task Signing_NestedRestatement_Throws(string extension, bool ownId)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, extension);
        var message = ownId ? CapabilityProfile.SelfReferenceMessage : CapabilityProfile.NestedAuthorityMessage;

        var sign = () => _signing.SignCapabilityAsync(link, owner, Proof.CapabilityDelegationPurpose, [root.Id]);
        var create = () => _caps.CreateInvocation(link, "read");
        var embed = () => _signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(link), "read", link.InvocationTarget, holder);

        (await sign.Should().ThrowAsync<CapabilityValidationException>()).WithMessage(message);
        create.Should().Throw<CapabilityValidationException>().WithMessage(message);
        (await embed.Should().ThrowAsync<CapabilityValidationException>()).WithMessage(message);
        (await _caps.ValidateCapabilityAsync(link)).Should().BeFalse();
    }

    [Theory(DisplayName = "Ordinary extension members, nested objects included, still verify")]
    [InlineData("""{"publicAlias":["https://example.com/alias","urn:example:alias"],"referenceId":"case-7"}""")]
    [InlineData("""{"delegator":{"id":"did:example:one","referenceId":"r"}}""")]
    [InlineData("""{"capabilityInvocation":[{"id":"did:example:one#k","type":"Ed25519VerificationKey2020","controller":"did:example:one","publicKeyMultibase":"z6Mk"}]}""")]
    public async Task OrdinaryExtensionMembers_StillVerify(string extension)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, extension);
        await AssertUnalteredAsync(link, holder);

        link.Proof = await _signing.SignCapabilityAsync(link, owner, Proof.CapabilityDelegationPurpose, [root.Id]);
        await AssertUnalteredAsync(link, holder);
    }

    // The id rule compares strings exactly. That is enough only because DataProofs refuses to sign or verify an IRI
    // it would respell, so another spelling of the id never stands for the same node.
    [Theory(DisplayName = "A respelled own id does not stand for the capability")]
    [InlineData("HTTPS://example.com/own/")]
    [InlineData("https://EXAMPLE.com/own/")]
    [InlineData("https://example.com:443/own/")]
    [InlineData("https://example.com/./own/")]
    [InlineData("https://example.com/%6Fwn/")]
    [InlineData(" https://example.com/own/")]
    public async Task RespelledNestedId_Refused(string prefix)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var suffix = Guid.NewGuid().ToString();
        var expired = await SignLinkAsync(root, owner, holder, """{"publicAlias":"$own"}""", DateTime.UtcNow.AddDays(-1),
            id: "https://example.com/own/" + suffix);
        var altered = CapabilityJson.Edit(expired, json =>
        {
            var moved = Move(json, "expires");
            moved["id"] = prefix + suffix;
            json["publicAlias"] = moved;
        });

        (await Verifier().VerifyCapabilityProofDetailedAsync(altered)).Outcome.Should().Be(VerificationOutcome.InvalidSignature);
    }

    // DataProofs requires that nothing points at the proof node, so its terms have nowhere to move.
    [Theory(DisplayName = "A proof that refers to its own id does not verify")]
    [InlineData("urn:example:proof", VerificationOutcome.InvalidSignature)]
    [InlineData("urn:example:other", VerificationOutcome.Valid)]
    public async Task ProofSelfReference_Refused(string reference, VerificationOutcome expected)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, "{}");
        var proof = link.Proof!.Primary;
        proof.AdditionalProperties = new()
        {
            ["id"] = JsonSerializer.SerializeToElement("urn:example:proof"),
            ["publicAlias"] = JsonSerializer.SerializeToElement(reference),
        };
        proof.ProofValue = string.Empty;
        proof.ProofValue = MultibaseCodec.Encode((await _did.SignAsync(owner, ProofSigningPayloadBuilder.CanonicalizeCapabilityPayload(
            ProofSigningPayloadBuilder.CloneCapabilityWithoutProof(link), proof, LenientRdfcCanonicalizer.Instance))).Signature);

        (await Verifier().VerifyCapabilityChainDetailedAsync(CapabilityJson.Parse(CapabilityJson.Serialize(link)))).Outcome
            .Should().Be(expected);
    }

    // The documented exception: unsupported content in any proof of the set refuses the whole capability.
    [Theory(DisplayName = "A junk proof that embeds a restated ancestor refuses the capability, as other unsupported content does")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ProofSet_JunkMemberWithNestedAuthority_RefusesCapability(bool junkFirst)
    {
        var (root, owner, holder) = await UnlimitedRootAsync();
        var link = await SignLinkAsync(root, owner, holder, "{}");
        Capability WithJunk(Action<JsonObject> editAncestor) => CapabilityJson.Edit(link, json =>
        {
            var genuine = json["proof"]!.DeepClone();
            var ancestor = json.DeepClone().AsObject();
            editAncestor(ancestor);
            var junk = genuine.DeepClone();
            junk["capabilityChain"] = new JsonArray(root.Id, ancestor);
            json["proof"] = junkFirst ? new JsonArray(junk, genuine) : new JsonArray(genuine, junk);
        });

        (await Verifier().VerifyCapabilityChainDetailedAsync(WithJunk(_ => { }))).Outcome
            .Should().Be(VerificationOutcome.Valid, "a junk proof with supported content does not veto the genuine one");
        AssertRefused([await Verifier().VerifyCapabilityChainDetailedAsync(
            WithJunk(ancestor => ancestor["publicAlias"] = Move(ancestor, "allowedAction")))], CapabilityProfile.SelfReferenceMessage);
    }

    [Fact(DisplayName = "P-256 capabilities follow the same rule")]
    public async Task SelfReference_P256_Refused()
    {
        var (root, owner, holder) = await UnlimitedRootAsync(KeyType.P256);
        var link = await SignLinkAsync(root, owner, holder, """{"publicAlias":"$own"}""");
        await AssertUnalteredAsync(link, holder);
        var altered = CapabilityJson.Edit(link, json => json["publicAlias"] = Move(json, "allowedAction"));

        AssertRefused(await VerifyEverywhereAsync(altered, holder, "write"), CapabilityProfile.SelfReferenceMessage);
    }

    [Fact(DisplayName = "A verifier with a caveat registry follows the same rule")]
    public async Task SelfReference_WithCaveatRegistry_Refused()
    {
        var caveats = CaveatTestBed.NewRegistry();
        var (root, owner, holder) = await UnlimitedRootAsync();
        var plain = await SignLinkAsync(root, owner, holder, """{"publicAlias":"$own"}""");
        await AssertUnalteredAsync(plain, holder, caveats);
        AssertRefused(await VerifyEverywhereAsync(
            CapabilityJson.Edit(plain, json => json["publicAlias"] = Move(json, "allowedAction")), holder, "write", caveats),
            CapabilityProfile.SelfReferenceMessage);

        // The same with a caveat on the link. A caveat parameter that names the id is a JSON literal, not a reference.
        var verifier = new VerificationService(_did, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore(), caveats: caveats);
        var limited = await SignLinkAsync(root, owner, holder,
            """{"publicAlias":"$own","caveat":[{"type":"EpsilonBudget","maxEpsilon":3}]}""", caveats: caveats);
        (await verifier.VerifyCapabilityChainDetailedAsync(limited)).Outcome.Should().Be(VerificationOutcome.CaveatEnforcementRequired);
        AssertRefused([await verifier.VerifyCapabilityChainDetailedAsync(
            CapabilityJson.Edit(limited, json => json["publicAlias"] = Move(json, "allowedAction")))], CapabilityProfile.SelfReferenceMessage);
    }

    [Fact(DisplayName = "A caveat parameter may hold the capability's own id")]
    public async Task Signing_OwnIdInsideCaveatLiteral_Allowed()
    {
        var caveats = CaveatTestBed.NewRegistry();
        var (root, owner, holder) = await UnlimitedRootAsync();
        var id = $"urn:uuid:{Guid.NewGuid()}";
        var link = new Capability
        {
            Context = new object[]
            {
                ZcapSuiteCatalog.ZcapContextUrl, ZcapSuiteCatalog.Ed25519ContextUrl, CaveatTypeRegistry.GetContextUrl(TagCaveat.TypeName),
            },
            Id = id,
            ParentCapability = root.Id,
            Controller = holder,
            InvocationTarget = root.InvocationTarget,
            AllowedAction = ["read"],
            Expires = ZcapTimestamps.Format(DateTime.UtcNow.AddHours(1)),
            AdditionalProperties = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
                $$$"""{"caveat":[{"type":"Tag","data":{"id":"{{{id}}}","allowedAction":["read"]}}]}"""),
        };
        link.Proof = await new SigningService(_did, _did, caveats)
            .SignCapabilityAsync(link, owner, Proof.CapabilityDelegationPurpose, [root.Id]);

        var verifier = new VerificationService(_did, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore(), caveats: caveats);
        (await verifier.VerifyCapabilityChainDetailedAsync(CapabilityJson.Parse(CapabilityJson.Serialize(link)))).Outcome
            .Should().Be(VerificationOutcome.CaveatEnforcementRequired);
    }
}

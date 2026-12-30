using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.Rdfc;
using FluentAssertions;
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
/// <see cref="CanonicalizationBudget"/> refuses a capability or document before any canonicalization of it. These
/// tests assert the outcome, its message and that no key was resolved, never a duration. The largest inputs
/// that pass are the positive control, and state the limits the documentation gives.
/// </summary>
public class CanonicalizationBudgetTests
{
    private const string Target = "https://api.example.com/res";
    private const string Zcap = ZcapSuiteCatalog.ZcapContextUrl;
    private const string Suite = "https://w3id.org/security/suites/ed25519-2020/v1";
    private const string CredentialsV1 = "https://www.w3.org/2018/credentials/v1";
    private const string CredentialsV2 = "https://www.w3.org/ns/credentials/v2";
    private const string UndefinedTerms = "https://www.w3.org/ns/credentials/undefined-terms/v2";

    // The documented limits. A change here is a change of what verifies.
    private const int MaxActionsInOneLink = 990;
    private const int MaxActionsInEachLinkOfTen = 280;
    private const int MaxDocumentArray = 980;
    private const int MaxEmbeddedCredentials = 160;

    private readonly InMemoryDidProvider _did = new();
    private readonly CountingResolver _keys;
    private readonly SigningService _signing;
    private readonly string _owner;
    private readonly string _holder;
    private readonly Capability _root;
    private readonly string _expires = ZcapTimestamps.Format(DateTime.UtcNow.AddDays(1));

    public CanonicalizationBudgetTests()
    {
        _keys = new CountingResolver(_did);
        _signing = new SigningService(_did, _did);
        _owner = _did.GenerateDidKey();
        _holder = _did.GenerateDidKey();
        _root = new Capability
        {
            Id = $"urn:zcap:root:{Uri.EscapeDataString(Target)}", Controller = _owner, InvocationTarget = Target,
        };
        _did.RegisterRoot(_root);
    }

    /// <summary>Each changes a capability so that its work, not its size, is over the limit.</summary>
    public static TheoryData<string> OverBudgetCapabilities => new(CapabilityShapes.Keys);

    private static readonly Dictionary<string, Action<JsonObject>> CapabilityShapes = new()
    {
        ["allowedAction"] = c => c["allowedAction"] = Array(1_000, i => $"a{i}"),
        ["the same action again"] = c => c["allowedAction"] = Array(1_000, _ => "read"),
        ["controller"] = c => c["controller"] = Array(1_000, i => $"did:example:{i}"),
        ["type"] = c => c["type"] = Array(1_000, i => $"urn:t:{i}"),
        ["an extension member"] = c => c["referenceId"] = Array(1_000, i => i),
        ["arrays in an array"] = c => c["referenceId"] = Array(40, i => Array(25, j => i * j)),
        ["objects in an array"] = c => c["publicAlias"] = Array(400, i => new JsonObject { ["referenceId"] = i }),
        ["an array in each nested object"] = c =>
        {
            JsonNode inner = new JsonObject { ["referenceId"] = Array(80, i => i) };
            for (var depth = 0; depth < 20; depth++)
                inner = new JsonObject { ["publicAlias"] = Array(80, i => i == 0 ? inner : $"urn:t:{i}") };
            c["publicAlias"] = inner;
        },
        ["contexts in nested objects"] = c => c["publicAlias"] =
            Array(40, _ => new JsonObject { ["@context"] = Array(32, _ => Zcap), ["referenceId"] = "x" }),
        ["a proof's extension member"] = c => c["proof"]!["referenceId"] = Array(1_000, i => i),
        ["16 proofs over 250 actions"] = c =>
        {
            c["allowedAction"] = Array(250, i => $"a{i}");
            c["proof"] = Array(16, _ => c["proof"]!.DeepClone());
        },
        ["200 proofs"] = c => c["proof"] = Array(200, _ => c["proof"]!.DeepClone()),
        ["16 proofs over linked blank nodes"] = c =>
        {
            c["publicAlias"] = Array(6, i => new JsonObject { ["id"] = $"_:b{i}", ["publicAlias"] = Array(6, j => $"_:b{j}") });
            c["proof"] = Array(16, _ => c["proof"]!.DeepClone());
        },
        ["16 proofs over long text"] = c =>
        {
            c["referenceId"] = new string('x', 300_000);
            c["proof"] = Array(16, _ => c["proof"]!.DeepClone());
        },
        ["a long id over 400 actions"] = c =>
        {
            c["id"] = $"urn:x:{new string('a', 20_000)}";
            c["allowedAction"] = Array(400, i => $"a{i}");
        },
        ["a nested object with a long id"] = c => c["publicAlias"] =
            new JsonObject { ["id"] = $"urn:x:{new string('a', 20_000)}", ["referenceId"] = Array(202, i => i) },
        ["objects in a node with a long id"] = c => c["publicAlias"] = new JsonObject
        {
            ["id"] = $"urn:x:{new string('a', 20_000)}",
            ["publicAlias"] = Array(170, i => new JsonObject { ["referenceId"] = i }),
        },
        ["a proof with a long id"] = c =>
        {
            c["proof"]!["id"] = $"urn:x:{new string('a', 20_000)}";
            c["proof"]!["referenceId"] = Array(202, i => i);
        },
        ["one node in 25 places"] = c =>
        {
            JsonNode? inner = null;
            for (var depth = 0; depth < 25; depth++)
            {
                var node = new JsonObject { ["id"] = "urn:x:same", ["referenceId"] = Array(40, i => depth * 40 + i) };
                if (inner is not null) node["publicAlias"] = inner;
                inner = node;
            }
            c["publicAlias"] = inner;
        },
        ["ids in a chain"] = c => c["proof"]!["capabilityChain"] = Array(940, i => $"urn:x:{i}"),
        ["an embedded parent"] = c =>
        {
            var parent = c.DeepClone();
            parent["allowedAction"] = Array(1_000, i => $"a{i}");
            c["proof"]!["capabilityChain"]!.AsArray().Add(parent);
        },
    };

    [Theory]
    [MemberData(nameof(OverBudgetCapabilities))]
    public async Task OverBudgetCapability_IsRefusedOnEveryPath_BeforeAnyKeyIsResolved(string shape)
    {
        var capability = await DelegateAsync(["read"]);
        var json = JsonSerializer.SerializeToNode(capability, ZcapJsonOptions.Default)!.AsObject();
        CapabilityShapes[shape](json);

        await ExpectRefusedOnEveryPathAsync(CapabilityJson.Parse(json.ToJsonString()));
        // JSON may escape any character: here the one that starts a blank node label.
        await ExpectRefusedOnEveryPathAsync(CapabilityJson.Parse(json.ToJsonString().Replace("\"_:", "\"\\u005f:")));
        // Control: the paths themselves accept the capability this shape changed.
        await ExpectValidOnEveryPathAsync(capability);
    }

    [Theory]
    [InlineData("three caveats", 100, 115)]
    [InlineData("a caveat with 1,000 values", 110, 125)]
    [InlineData("a caveat with 60 KB of text", 70, 85)]
    public async Task Caveats_CountOnceForEachProof(string shape, int allowedProofs, int refusedProofs)
    {
        var bed = new CaveatTestBed();
        var owner = bed.Keys.GenerateDidKey();
        var root = await TestRoots.CreateAndRegisterRootAsync(bed.Capabilities, bed.Keys, owner, CaveatTestBed.Target);
        Caveat[] caveats = shape switch
        {
            "three caveats" => [new EpsilonBudgetCaveat { MaxEpsilon = 1 }, new RegionCaveat { Allowed = ["eu"] }, Tag(1)],
            "a caveat with 1,000 values" => [Tag(Enumerable.Range(0, 1_000).ToArray())],
            _ => [Tag(Enumerable.Repeat(new string('x', 4_000), 15).ToArray())],
        };
        var capability = await bed.Capabilities.DelegateCapabilityAsync(
            root, owner, ["query"], DateTime.UtcNow.AddDays(1), caveats: caveats);

        Validate(allowedProofs).Should().BeNull();
        Validate(refusedProofs)!.Message.Should().Be(CanonicalizationBudget.LimitMessage);

        VerificationResult? Validate(int proofs)
        {
            var copy = CaveatTestBed.RoundTrip(capability);
            copy.Proof = ProofSet.FromValues([.. Enumerable.Repeat(copy.Proof!.Primary, proofs)]);
            return CapabilityProfile.Validate(copy, caveats: bed.Registry);
        }

        static TagCaveat Tag<T>(T data) => new() { Data = JsonSerializer.SerializeToElement(data) };
    }

    [Fact]
    public async Task OneLink_VerifiesUpToTheLimit_AndIsRefusedAboveIt()
    {
        var largest = await RawDelegationAsync(MaxActionsInOneLink);
        await ExpectValidOnEveryPathAsync(largest);

        // One action more, from a signer without this limit: the signature is as valid as the one above.
        await ExpectRefusedOnEveryPathAsync(await RawDelegationAsync(MaxActionsInOneLink + 1));
    }

    [Fact]
    public async Task Signing_RefusesExactlyWhatVerificationRefuses()
    {
        await ExpectValidOnEveryPathAsync(await DelegateAsync(Actions(MaxActionsInOneLink)));

        var delegation = () => DelegateAsync(Actions(MaxActionsInOneLink + 1));
        (await delegation.Should().ThrowAsync<CapabilityValidationException>())
            .Which.Message.Should().Be(CanonicalizationBudget.LimitMessage);
    }

    [Fact]
    public async Task ChainOfTen_WithTheLargestActionLists_Verifies()
        => await ExpectValidOnEveryPathAsync(await ChainOfTenAsync(MaxActionsInEachLinkOfTen, leafProofs: 1));

    [Fact]
    public async Task ChainOfTen_WithSixteenProofsOnTheLeaf_Verifies()
    {
        // Not invoked here: signing over this many copies of one chain can exceed DataProofs' own work limit for
        // blank nodes, depending on the random ids and keys.
        var capability = await ChainOfTenAsync(actions: 5, leafProofs: VerificationService.MaxChainCandidates);

        CapabilityProfile.ValidateInvoked(InvocationCapability.FromCapability(capability), caveats: null).Should().BeNull();
        (await Verifier().VerifyCapabilityProofDetailedAsync(capability, _root)).Outcome.Should().Be(VerificationOutcome.Valid);
        (await Verifier().VerifyCapabilityChainDetailedAsync(capability, _root)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Fact]
    public async Task DocumentUpToTheLimit_Verifies()
    {
        await ExpectValidAsync(Document("referenceId", Array(MaxDocumentArray, i => i)));
        await ExpectValidAsync(Document("publicAlias", Array(MaxEmbeddedCredentials, i => new JsonObject
        {
            ["@context"] = CredentialsV2, ["type"] = "VerifiableCredential", ["name"] = $"credential {i}",
        })));
        // The payload's text is not limited here, only by the application's own body limit.
        await ExpectValidAsync(Document("referenceId", new string('x', 5_000_000)));
    }

    [Fact]
    public async Task DocumentsOfAnOrdinaryShape_Verify()
    {
        // Terms, and IRIs as keys, which the budget must not take for one array.
        await ExpectValidAsync(AnyTerms("records", Array(120, i => Record(i, ""))));
        await ExpectValidAsync(Document("https://schema.org/itemListElement", Array(120, i => Record(i, "https://schema.org/"))));
        // The processor does not look inside a JSON literal, so a large payload can be one.
        await ExpectValidAsync(AnyTerms("payload", Payload()));
        await ExpectValidAsync(Inline(new JsonObject { ["payload"] = "https://schema.org/payload" }, "payload", Payload()));
        // Credentials that define their own terms, each within itself.
        await ExpectValidAsync(Document("publicAlias", Array(40, i => new JsonObject
        {
            ["@context"] = new JsonArray(CredentialsV1, new JsonObject { ["degree"] = "https://schema.org/degree" }),
            ["id"] = $"urn:vc:{i}",
            ["type"] = "VerifiableCredential",
            ["issuer"] = "did:web:issuer.example",
            ["credentialSubject"] = new JsonObject { ["id"] = $"urn:person:{i}", ["degree"] = "BSc" },
        })));

        static JsonObject Payload() => new() { ["@type"] = "@json", ["@value"] = Array(2_000, i => Record(i, "xs:")) };

        static JsonObject Record(int number, string prefix)
        {
            var record = new JsonObject { ["id"] = $"urn:record:{number}" };
            for (var i = 0; i < 8; i++)
                record[$"{prefix}field{i}"] = $"value {number}-{i}";
            return record;
        }
    }

    [Fact]
    public async Task TrustedRoot_IsNotCharged_BecauseNothingCanonicalizesIt()
    {
        const string target = "https://api.example.com/large";
        var controllers = Enumerable.Range(0, 1_500).Select(i => $"did:web:users.example:{i}").Append(_owner).ToArray();
        var root = new Capability
        {
            Id = $"urn:zcap:root:{Uri.EscapeDataString(target)}", Controller = controllers, InvocationTarget = target,
        };
        _did.RegisterRoot(root);
        var capability = Unsigned(["read"], root.Id);
        capability.InvocationTarget = target;
        capability.Proof = await _signing.SignCapabilityAsync(capability, _owner, Proof.CapabilityDelegationPurpose, [root.Id]);

        (await Verifier().VerifyCapabilityProofDetailedAsync(capability, root)).Outcome.Should().Be(VerificationOutcome.Valid);
        (await Verifier().VerifyCapabilityChainDetailedAsync(capability, root)).Outcome.Should().Be(VerificationOutcome.Valid);
        (await Verifier().VerifyCapabilityChainDetailedAsync(capability)).Outcome.Should().Be(VerificationOutcome.Valid, "the resolver supplies the root");
        var document = await _signing.SignCapabilityInvocationAsync(root.Id, "read", target, _owner);
        (await Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", [target])).Outcome.Should().Be(VerificationOutcome.Valid);
        var revocation = await _signing.SignRevocationAsync(capability.Id, _owner, target);
        (await Verifier().RevokeCapabilityAsync(capability, revocation, root)).Should().BeTrue();

        // Inside an invocation the same object is signed, and so canonicalized, with it.
        var envelope = new Invocation { Capability = InvocationCapability.FromCapability(root), CapabilityAction = "read", InvocationTarget = target };
        var sign = () => _signing.SignInvocationAsync(envelope, _owner);
        (await sign.Should().ThrowAsync<CapabilityValidationException>()).Which.Message.Should().Be(CanonicalizationBudget.LimitMessage);
        envelope.Capability = root.Id;
        envelope.Proof = await _signing.SignInvocationAsync(envelope, _owner);
        envelope.Capability = InvocationCapability.FromCapability(root);
        _keys.Resolved = 0;
        var result = await Verifier().VerifyInvocationDetailedAsync(envelope, root, root);
        result.Message.Should().Be(CanonicalizationBudget.LimitMessage);
        revocation = await _signing.SignRevocationAsync(root.Id, _owner, target);
        revocation.Capability = InvocationCapability.FromCapability(root);
        (await Verifier().RevokeCapabilityAsync(root, revocation, root)).Should().BeFalse();
        _keys.Resolved.Should().Be(0);
    }

    [Fact]
    public async Task DocumentThatIsNotValidUnicode_IsMalformed()
    {
        var document = JsonNode.Parse($$"""{ "@context": ["{{Zcap}}", "{{Suite}}"], "id": "urn:x:1", "referenceId": "\ud800" }""")!.AsObject();
        var sign = () => _signing.SignCapabilityInvocationAsync(_root.Id, "read", Target, _owner, document);
        await sign.Should().ThrowAsync<CapabilityValidationException>();

        var secured = await _signing.SignCapabilityInvocationAsync(_root.Id, "read", Target, _owner);
        document["proof"] = secured["proof"]!.DeepClone();
        (await VerifyDocumentAsync(document)).Outcome.Should().Be(VerificationOutcome.MalformedCapability);
    }

    private async Task ExpectValidAsync(JsonObject document)
    {
        var secured = await _signing.SignCapabilityInvocationAsync(_root.Id, "read", Target, _owner, document);
        var result = await VerifyDocumentAsync(secured);
        result.Outcome.Should().Be(VerificationOutcome.Valid, result.Message);
    }

    /// <summary>Values that end up in one array although the JSON spreads them, and contexts applied again for each value.</summary>
    public static TheoryData<string> OverBudgetDocuments => new(DocumentShapes.Keys);

    private static readonly Dictionary<string, Func<JsonObject>> DocumentShapes = new()
    {
        ["an array"] = () => Document("referenceId", Array(1_000, i => i)),
        ["arrays in an array"] = () => Document("referenceId", Array(40, i => Array(25, j => i * j))),
        ["@set objects"] = () => Document("referenceId", Array(40, i => new JsonObject { ["@set"] = Array(25, j => i * j) })),
        ["@set in arrays under a scoped alias"] = () => Inline(new JsonObject { ["all"] = "@set", ["t"] = "urn:t" },
            "t", Array(40, i => new JsonObject { ["all"] = Array(25, j => i * j) })),
        ["@nest objects"] = () => Document("@nest", Array(40, i => new JsonObject { ["referenceId"] = Array(25, j => i * j) })),
        ["a language map"] = () => Inline(new JsonObject { ["t"] = Term("@container", "@language") }, "t", Members(1_000, i => $"v{i}")),
        ["an index map"] = () => Inline(new JsonObject { ["t"] = Term("@container", "@index") }, "t", Members(1_000, i => i)),
        ["many terms for one IRI"] = () =>
        {
            var node = Members(500, i => i);
            node["@context"] = Members(500, _ => "urn:t");
            return Document("publicAlias", node);
        },
        ["a context applied for each value"] = () => Inline(new JsonObject { ["t"] = Term("@context", CredentialsV2) }, "t", Array(300, i => i)),
        ["a context applied for each type"] = () => Inline(
            new JsonObject { ["T"] = Term("@context", Members(100, i => $"urn:s:{i}")), ["t"] = "urn:t" },
            "t", Array(130, _ => new JsonObject { ["type"] = "T" })),
        ["embedded contexts"] = () => Document("publicAlias", Array(260, _ => new JsonObject { ["@context"] = CredentialsV2 })),
        ["purposes under a credential context"] = () => Document("publicAlias", Array(40, _ => new JsonObject
        {
            ["@context"] = CredentialsV1, ["type"] = "Ed25519Signature2018", ["proofPurpose"] = Array(25, i => $"urn:p:{i}"),
        })),
        ["contexts in an array, applied for each value"] = () => Inline(
            new JsonObject { ["t"] = Term("@context", new JsonArray(CredentialsV2)) }, "t", Array(300, i => i)),
        ["contexts under many definitions"] = () =>
        {
            // Each context alone is well under the limit, and so are the definitions.
            var node = new JsonObject { ["publicAlias"] = Array(100, _ => new JsonObject { ["@context"] = CredentialsV2 }) };
            node["@context"] = Members(100, i => $"urn:t:{i}");
            return Document("publicAlias", node);
        },
        ["types, under an alias and many definitions"] = () =>
        {
            var node = new JsonObject { ["publicAlias"] = Array(200, _ => new JsonObject { ["kind"] = "urn:t:1" }) };
            node["@context"] = With(Members(100, i => $"urn:t:{i}"), "kind", "@type");
            return Document("publicAlias", node);
        },
        ["a long id over many members"] = () => AnyTerms("node", Node($"urn:x:{new string('a', 10_000)}", Members(4_000, i => i))),
        ["a long id under an alias"] = () =>
        {
            var node = Members(400, i => i);
            node["@context"] = new JsonObject { ["@vocab"] = "urn:v:", ["name"] = "@id", ["again"] = "name" };
            node["again"] = $"urn:x:{new string('a', 20_000)}";
            return Document("publicAlias", node);
        },
        ["a long vocabulary over many members"] = () => Inline(
            new JsonObject { ["@vocab"] = $"urn:v:{new string('a', 50_000)}" }, "all", Members(400, i => i)),
        ["one node in many places"] = () => AnyTerms("places",
            Members(250, i => Node("urn:x:same", new JsonObject { ["p"] = Array(16, j => i * 16 + j) }))),
        ["one node in many places, its id spelled in many ways"] = () => AnyTerms("places", Members(250, i => new JsonObject
        {
            ["@context"] = new JsonObject { [$"p{i}"] = "urn:x:" }, ["id"] = $"p{i}:same", ["p"] = Array(16, j => i * 16 + j),
        })),
        ["one node in many places under an alias"] = () =>
        {
            var node = Members(100, i => new JsonObject { ["name"] = "urn:x:same", ["p"] = Array(16, j => i * 16 + j) });
            node["@context"] = new JsonObject { ["@vocab"] = "urn:v:", ["name"] = "@id" };
            return Document("publicAlias", node);
        },
        ["JSON literals in an array"] = () => AnyTerms("payload", Array(200, i =>
            new JsonObject { ["@type"] = "@json", ["@value"] = new JsonObject { ["@value"] = Array(40, j => i * 40 + j) } })),
        ["a base, which doubles the work"] = () => With(Document("referenceId", Array(700, i => i)), "publicAlias",
            new JsonObject { ["@context"] = new JsonObject { ["@base"] = "https://b.example/" }, ["id"] = "x" }),
        ["an index, which doubles the work"] = () => With(Document("referenceId", Array(700, i => i)), "publicAlias",
            new JsonObject { ["@context"] = new JsonObject { ["i"] = "@index" }, ["i"] = "x" }),
        ["a term and an IRI key for one property"] = () => With(Document("referenceId", Array(500, i => i)),
            "https://w3id.org/security#referenceId", Array(500, i => i + 500)),
        ["a proof member the document's context defines"] = () => AnyTerms("referenceId", "x"),
        ["@set objects in a proof member the document's context defines"] = () => AnyTerms("referenceId", "x"),
    };

    [Theory]
    [MemberData(nameof(OverBudgetDocuments))]
    public async Task OverBudgetDocument_IsRefused_BeforeAnyKeyIsResolved(string shape)
    {
        var document = DocumentShapes[shape]();
        var secured = await _signing.SignCapabilityInvocationAsync(_root.Id, "read", Target, _owner);
        var proof = secured["proof"]!;
        secured.Remove("proof");
        document["proof"] = proof;
        // In this proof the member is an ordinary array, not the JSON literal it is in a revocation request.
        if (shape.EndsWith("a proof member the document's context defines"))
            proof["revocationMetadata"] = new JsonObject
            {
                ["any"] = shape.StartsWith("@set")
                    ? Array(40, i => new JsonObject { ["@set"] = Array(25, j => i * j) })
                    : Array(1_000, i => i),
            };

        _keys.Resolved = 0;
        var result = await VerifyDocumentAsync(document);

        result.Outcome.Should().Be(VerificationOutcome.MalformedCapability);
        result.Message.Should().Be(CanonicalizationBudget.LimitMessage);
        _keys.Resolved.Should().Be(0);

        if (proof["revocationMetadata"] is null)
        {
            document.Remove("proof");
            var sign = () => _signing.SignCapabilityInvocationAsync(_root.Id, "read", Target, _owner, document);
            (await sign.Should().ThrowAsync<CapabilityValidationException>())
                .Which.Message.Should().Be(CanonicalizationBudget.LimitMessage);
        }
    }

    [Fact]
    public async Task OverBudgetRevocationRequest_IsRefused()
    {
        var capability = await DelegateAsync(["read"]);
        var request = JsonSerializer.SerializeToNode(
            await _signing.SignRevocationAsync(capability.Id, _owner, Target), ZcapJsonOptions.Default)!;
        request["proof"]!["referenceId"] = Array(1_000, i => i);

        _keys.Resolved = 0;
        (await Verifier().RevokeCapabilityAsync(capability, request.Deserialize<Invocation>(ZcapJsonOptions.Default)!)).Should().BeFalse();
        _keys.Resolved.Should().Be(0);
    }

    [Fact]
    public async Task RevocationMetadata_IsALiteral_AndKeepsItsOwnLimits()
    {
        // Under the revocation context the metadata is one JSON literal. Its values and bytes are charged, at a low
        // rate and without the charge for values in an array.
        var capability = await DelegateAsync(["read"]);
        var metadata = Enumerable.Range(0, 30_000).ToDictionary(i => $"k{i}", i => $"value {i}");

        var request = await _signing.SignRevocationAsync(capability.Id, _owner, Target, "reason", metadata);
        (await Verifier().RevokeCapabilityAsync(capability, request)).Should().BeTrue();

        request.Proof!.AdditionalProperties![Proof.RevocationMetadataField] = Metadata(7_000_000);
        CapabilityProfile.GetProofRejectionReason(request.Proof).Should().BeNull();
        request.Proof.AdditionalProperties[Proof.RevocationMetadataField] = Metadata(8_400_000);
        CapabilityProfile.GetProofRejectionReason(request.Proof).Should().Be(CanonicalizationBudget.LimitMessage);

        static JsonElement Metadata(int length)
            => JsonSerializer.SerializeToElement(new Dictionary<string, string> { ["k"] = new('x', length) });
    }

    [Fact]
    public void ServedContexts_OnlyMergeAndScopeWhatTheBudgetKnows()
    {
        // The charge relies on two facts about the contexts a document can name by URL: every term with a
        // context of its own is in ScopedTerms, and nothing but an array puts values in one array.
        var loader = new RdfcContextDocumentLoader(CaveatTestBed.NewRegistry());
        var urls = OfflineDocumentLoader.BundledContextUrls
            .Concat(ZcapSuiteCatalog.Suites.Select(suite => suite.ContextUrl))
            .Append(Zcap).Append(RdfcContextDocumentLoader.RevocationContextUrl).ToArray();
        var types = new List<string>();

        foreach (var url in urls)
        {
            using var context = JsonDocument.Parse(loader.Load(new Uri(url)).Content);
            Check(context.RootElement.GetProperty("@context"), url);
        }

        types.Should().Contain("VerifiableCredential", "control: the walk reaches scoped contexts");

        void Check(JsonElement definitions, string url)
        {
            if (definitions.ValueKind == JsonValueKind.Array)
                definitions.EnumerateArray().ToList().ForEach(entry => Check(entry, url));
            if (definitions.ValueKind != JsonValueKind.Object) return;
            foreach (var term in definitions.EnumerateObject())
            {
                term.Name.Should().NotBe("@base", $"DataProofs expands a document again for it, in {url}");
                if (term.Name.StartsWith('@')) continue;
                if (term.Value.ValueKind == JsonValueKind.String)
                {
                    if (term.Value.GetString()!.StartsWith('@'))
                        term.Value.GetString().Should().BeOneOf(["@id", "@type"], $"{term.Name} in {url}");
                    continue;
                }

                if (term.Value.ValueKind != JsonValueKind.Object) continue;
                term.Value.TryGetProperty("@nest", out _).Should().BeFalse($"{term.Name} in {url}");
                term.Value.TryGetProperty("@reverse", out _).Should().BeFalse($"{term.Name} in {url}");
                if (term.Value.TryGetProperty("@container", out var container))
                    container.GetString().Should().BeOneOf(["@set", "@list", "@graph"], $"{term.Name} in {url}");
                if (!term.Value.TryGetProperty("@context", out var scoped)) continue;
                // A type's scoped context is charged with the type.
                if (char.IsUpper(term.Name[0])) types.Add(term.Name);
                else CanonicalizationBudget.ScopedTerms.Should().Contain(term.Name, $"it has a context in {url}");
                Check(scoped, url);
            }
        }
    }

    private static JsonArray Array(int count, Func<int, JsonNode?> entry) => new(Enumerable.Range(0, count).Select(entry).ToArray());

    private static JsonObject Members(int count, Func<int, JsonNode?> value)
        => new(Enumerable.Range(0, count).Select(i => KeyValuePair.Create($"x{i}", value(i))));

    private static JsonObject Term(string keyword, JsonNode value) => new() { ["@id"] = "urn:t", [keyword] = value };

    private static string[] Actions(int count) => ["read", .. Enumerable.Range(1, count - 1).Select(i => $"a{i}")];

    private static JsonObject Document(string member, JsonNode value) => new()
    {
        ["@context"] = new JsonArray(Zcap, Suite),
        ["id"] = $"urn:uuid:{Guid.NewGuid()}",
        [member] = value,
    };

    /// <summary>A document whose context defines every term.</summary>
    private static JsonObject AnyTerms(string member, JsonNode value)
    {
        var document = Document(member, value);
        document["@context"]!.AsArray().Add(UndefinedTerms);
        return document;
    }

    private static JsonObject With(JsonObject value, string member, JsonNode more)
    {
        value[member] = more;
        return value;
    }

    private static JsonObject Node(string id, JsonObject members) => With(members, "id", id);

    /// <summary>A document with one nested object that brings its own definitions.</summary>
    private static JsonObject Inline(JsonObject definitions, string member, JsonNode value)
        => Document("publicAlias", new JsonObject { ["@context"] = definitions, [member] = value });

    private Capability Unsigned(string[] actions, string parent) => new()
    {
        Context = new object[] { Zcap, Suite },
        Id = $"urn:uuid:{Guid.NewGuid()}",
        ParentCapability = parent,
        Controller = _holder,
        InvocationTarget = Target,
        AllowedAction = actions,
        Expires = _expires,
    };

    private async Task<Capability> DelegateAsync(string[] actions)
    {
        var capability = Unsigned(actions, _root.Id);
        capability.Proof = await _signing.SignCapabilityAsync(capability, _owner, Proof.CapabilityDelegationPurpose, [_root.Id]);
        return CapabilityJson.Parse(CapabilityJson.Serialize(capability));
    }

    private async Task<Capability> RawDelegationAsync(int actions)
    {
        var capability = Unsigned(Actions(actions), _root.Id);
        capability.Proof = await RawProofSigner.SignCapabilityAsync(_did, capability, _owner, [_root.Id]);
        return CapabilityJson.Parse(CapabilityJson.Serialize(capability));
    }

    /// <summary>The root and nine delegations. The leaf's valid proof is the last of <paramref name="leafProofs"/>.</summary>
    private async Task<Capability> ChainOfTenAsync(int actions, int leafProofs)
    {
        var ids = new List<object> { _root.Id };
        Capability? parent = null;
        for (var link = 1; link < 10; link++)
        {
            var capability = Unsigned(Actions(actions), parent?.Id ?? _root.Id);
            object[] chain = parent is null ? [_root.Id] : [.. ids[..^1], parent];
            capability.Proof = await _signing.SignCapabilityAsync(
                capability, parent is null ? _owner : _holder, Proof.CapabilityDelegationPurpose, chain);
            parent = CapabilityJson.Parse(CapabilityJson.Serialize(capability));
            ids.Add(parent.Id);
        }

        var valid = parent!.Proof!.Primary;
        parent.Proof = ProofSet.FromValues(
        [
            .. Enumerable.Range(0, leafProofs - 1).Select(i => new Proof
            {
                Type = valid.Type, Created = valid.Created, ProofPurpose = valid.ProofPurpose,
                VerificationMethod = valid.VerificationMethod, CapabilityChain = valid.CapabilityChain,
                ProofValue = MultibaseCodec.Encode([.. new byte[63], (byte)i]),
            }),
            valid,
        ]);
        return CapabilityJson.Parse(CapabilityJson.Serialize(parent));
    }

    private VerificationService Verifier() =>
        new(_keys, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore());

    private Task<VerificationResult> VerifyDocumentAsync(JsonObject document)
        => Verifier().VerifyCapabilityInvocationDetailedAsync(document, "read", [Target], null, _root);

    private async Task<(Invocation Envelope, JsonObject Document, Invocation Revocation)> RequestsAsync(Capability capability)
    {
        // Signed over a small capability, so that a request can also be built for one that signing refuses.
        var standIn = await DelegateAsync(["read"]);
        var valid = CapabilityProfile.Validate(capability) is null;
        var invoked = valid ? capability : standIn;

        var envelope = new Invocation { Capability = InvocationCapability.FromCapability(invoked), CapabilityAction = "read", InvocationTarget = Target };
        envelope.Proof = await _signing.SignInvocationAsync(envelope, _holder);
        var document = await _signing.SignCapabilityInvocationAsync(InvocationCapability.FromCapability(invoked), "read", Target, _holder);
        if (!valid)
        {
            envelope.Capability = envelope.Proof.Capability = InvocationCapability.FromCapability(capability);
            document["proof"]!["capability"] = JsonSerializer.SerializeToNode(capability, ZcapJsonOptions.Default);
        }

        return (envelope, document, await _signing.SignRevocationAsync(capability.Id, _holder, Target));
    }

    private async Task ExpectRefusedOnEveryPathAsync(Capability capability)
    {
        var (envelope, document, revocation) = await RequestsAsync(capability);
        _keys.Resolved = 0;

        VerificationResult[] results =
        [
            await Verifier().VerifyCapabilityProofDetailedAsync(capability, _root),
            await Verifier().VerifyCapabilityChainDetailedAsync(capability, _root),
            await Verifier().VerifyInvocationDetailedAsync(envelope, capability, _root),
            await VerifyDocumentAsync(document),
        ];
        foreach (var result in results)
        {
            result.Outcome.Should().Be(VerificationOutcome.MalformedCapability);
            result.Message.Should().Be(CanonicalizationBudget.LimitMessage);
        }

        (await Verifier().RevokeCapabilityAsync(capability, revocation, _root)).Should().BeFalse();
        _keys.Resolved.Should().Be(0, "the limit applies before any key is resolved");
    }

    private async Task ExpectValidOnEveryPathAsync(Capability capability)
    {
        var (envelope, document, revocation) = await RequestsAsync(capability);
        VerificationResult[] results =
        [
            await Verifier().VerifyCapabilityProofDetailedAsync(capability, _root),
            await Verifier().VerifyCapabilityChainDetailedAsync(capability, _root),
            await Verifier().VerifyInvocationDetailedAsync(envelope, capability, _root),
            await VerifyDocumentAsync(document),
        ];
        foreach (var result in results)
            result.Outcome.Should().Be(VerificationOutcome.Valid, result.Message);
        (await Verifier().RevokeCapabilityAsync(capability, revocation, _root)).Should().BeTrue();
    }

    /// <summary>The provider's own answers, and a count of the keys asked for.</summary>
    private sealed class CountingResolver(InMemoryDidProvider inner)
        : IDidResolver, IVerificationRelationshipResolver, IRootCapabilityResolver
    {
        internal int Resolved { get; set; }

        public Task<ResolvedKey> ResolvePublicKeyAsync(string didOrVerificationMethod)
        {
            Resolved++;
            return inner.ResolvePublicKeyAsync(didOrVerificationMethod);
        }

        public Task<string> GetVerificationMethodAsync(string did) => inner.GetVerificationMethodAsync(did);

        public Task<VerificationRelationshipAuthorizationResult> IsAuthorizedForRelationshipAsync(
            string controllerDid, string verificationMethod, VerificationRelationship relationship, CancellationToken cancellationToken = default)
        {
            Resolved++;
            return inner.IsAuthorizedForRelationshipAsync(controllerDid, verificationMethod, relationship, cancellationToken);
        }

        public Task<Capability?> ResolveRootAsync(string rootCapabilityId) => inner.ResolveRootAsync(rootCapabilityId);
    }
}

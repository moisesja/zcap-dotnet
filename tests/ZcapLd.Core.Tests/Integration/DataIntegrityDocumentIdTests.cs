using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet;
using FluentAssertions;
using NetCrypto;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;
using JsonLdDataLossException = DataProofsDotnet.Rdfc.JsonLdDataLossException;
using RdfCanonicalizationException = DataProofsDotnet.Rdfc.RdfCanonicalizationException;

namespace ZcapLd.Core.Tests.Integration;

/// <summary>
/// A Data Integrity invocation's document id is the replay nonce, and the signature covers RDF statements
/// rather than JSON positions. These tests present one signature under other ids (GHSA-g6wg-665g-gvxc).
/// <see cref="VerificationOutcome.MalformedCapability"/> with <see cref="SignedDocumentRoot.RequirementMessage"/>
/// can only come from the check after the signature, so it also proves that the rewrite kept the signature valid.
/// </summary>
public class DataIntegrityDocumentIdTests
{
    private const string Target = "https://api.example.com/res";
    private const string Vocabulary = "https://app.example/v#";
    private const string UndefinedTermsContext = "https://www.w3.org/ns/credentials/undefined-terms/v2";
    private const string Credential =
        """{"id":"{B}","type":"P#Cred","P#name":"x","proof":{"type":"Ed25519Signature2020","created":"2026-01-01T00:00:00Z","proofPurpose":"assertionMethod","verificationMethod":"did:example:i#k","proofValue":"z3"}}""";

    private readonly InMemoryDidProvider _did = new();
    private readonly CountingSigner _signer;
    private readonly SigningService _signing;
    private readonly CapabilityService _caps;

    public DataIntegrityDocumentIdTests()
    {
        _signer = new CountingSigner(_did);
        _signing = new SigningService(_signer, _did);
        _caps = new CapabilityService(_signing);
    }

    /// <summary>
    /// A signed body, and the same statements under an id the signature does not single out. {A} is the
    /// signed id, {B} another node the document names, {N} a new id for each use and P# the vocabulary.
    /// </summary>
    public static TheoryData<string, string, string> Rewrites => new()
    {
        // A new id over the signed node. Every use of {N} is a new nonce.
        { "@included", """{"id":"{A}","type":"P#Req"}""", """{"id":"{N}","@included":[{"id":"{A}","type":"P#Req"}]}""" },
        { "@included as one object", """{"id":"{A}","type":"P#Req"}""", """{"id":"{N}","@included":{"id":"{A}","type":"P#Req"}}""" },
        { "@included twice", """{"id":"{A}","type":"P#Req"}""", """{"id":"{N}","@included":[{"id":"urn:x:1","@included":[{"id":"{A}","type":"P#Req"}]}]}""" },
        { "@included inside @nest", """{"id":"{A}","type":"P#Req"}""", """{"id":"{N}","@nest":{"@included":[{"id":"{A}","type":"P#Req"}]}}""" },
        { "@included under an alias", """{"id":"{A}","type":"P#Req"}""", """{"id":"{N}","@included":[{"@context":{"inc":"@included"},"id":"urn:x:1","inc":[{"id":"{A}","type":"P#Req"}]}]}""" },
        { "a null member beside it", """{"id":"{A}","type":"P#Req"}""", """{"id":"{N}","P#amount":null,"@included":[{"id":"{A}","type":"P#Req"}]}""" },
        { "nested node", """{"id":"{A}","type":"P#Req","P#item":{"id":"{B}","type":"P#Item"}}""", """{"id":"{N}","@included":[{"id":"{A}","type":"P#Req","P#item":{"id":"{B}","type":"P#Item"}}]}""" },
        { "nested blank node", """{"id":"{A}","P#item":{"P#n":"x"}}""", """{"id":"{N}","@included":[{"id":"{A}","P#item":{"P#n":"x"}}]}""" },
        { "list", """{"id":"{A}","P#items":{"@list":[{"id":"{B}","type":"P#Item"},"x"]}}""", """{"id":"{N}","@included":[{"id":"{A}","P#items":{"@list":[{"id":"{B}","type":"P#Item"},"x"]}}]}""" },
        { "self-reference", """{"id":"{A}","type":"P#Req","P#self":{"@id":"{A}"}}""", """{"id":"{N}","@included":[{"id":"{A}","type":"P#Req","P#self":{"@id":"{A}"}}]}""" },
        { "shared node", """{"id":"{A}","P#a":{"id":"{B}","type":"P#Item"},"P#b":{"id":"urn:x:c","P#x":{"@id":"{B}"}}}""", """{"id":"{N}","@included":[{"id":"{A}","P#a":{"id":"{B}","type":"P#Item"},"P#b":{"id":"urn:x:c","P#x":{"@id":"{B}"}}}]}""" },
        { "embedded credential with a proof", $$"""{"id":"{A}","type":"P#Store","P#credential":{{Credential}}}""", $$"""{"id":"{N}","@included":[{"id":"{A}","type":"P#Store","P#credential":{{Credential}}}]}""" },
        { "typed named graph", """{"id":"{A}","type":"P#Req","@graph":[{"id":"{B}","type":"P#Item"}]}""", """{"id":"{N}","@included":[{"id":"{A}","type":"P#Req","@graph":[{"id":"{B}","type":"P#Item"}]}]}""" },

        // Another IRI of the document on top.
        { "nested node on top, @reverse", """{"id":"{A}","type":"P#Req","P#item":{"id":"{B}","type":"P#Item"}}""", """{"id":"{B}","type":"P#Item","@reverse":{"P#item":{"id":"{A}","type":"P#Req"}}}""" },
        { "nested node on top, @included", """{"id":"{A}","type":"P#Req","P#item":{"id":"{B}","type":"P#Item"}}""", """{"id":"{B}","type":"P#Item","@included":[{"id":"{A}","type":"P#Req","P#item":{"@id":"{B}"}}]}""" },
        { "mentioned IRI on top, @reverse", """{"id":"{A}","type":"P#Req","P#item":{"@id":"{B}"}}""", """{"id":"{B}","@reverse":{"P#item":{"id":"{A}","type":"P#Req"}}}""" },
        { "mentioned IRI on top, @included", """{"id":"{A}","type":"P#Req","P#item":{"@id":"{B}"}}""", """{"id":"{B}","@included":[{"id":"{A}","type":"P#Req","P#item":{"@id":"{B}"}}]}""" },
        { "the type IRI on top", """{"id":"{A}","type":"P#Req"}""", """{"id":"P#Req","@included":[{"id":"{A}","type":"P#Req"}]}""" },
    };

    [Theory]
    [MemberData(nameof(Rewrites))]
    public async Task OneSignature_UnderAnotherId_IsRefused(string shape, string signed, string rewritten)
    {
        var holder = await HolderAsync();
        var ids = new Ids();
        var secured = await holder.SignAsync(Document(ids.Fill(signed)));
        var verifier = NewVerifier();

        await ExpectUnboundIdAsync(verifier, Present(secured, ids.Fill(rewritten)), shape);
        (await VerifyAsync(verifier, secured)).Outcome.Should().Be(VerificationOutcome.Valid, "control: {0}", shape);
        (await VerifyAsync(verifier, secured)).Outcome.Should().Be(VerificationOutcome.Replayed);
        for (var i = 0; i < 2; i++)
            await ExpectUnboundIdAsync(verifier, Present(secured, ids.Fill(rewritten)), shape);
    }

    [Fact]
    public async Task OneSignature_UnderAnotherId_WithAnAddedContext_IsRefused()
    {
        // The added context defines every term, so the member beside @included is legal JSON-LD.
        var holder = await HolderAsync();
        var secured = await holder.SignAsync(Document($$"""{"id":"urn:uuid:signed","type":"{{Vocabulary}}Req"}"""));
        var rewritten = Present(secured, $$"""{"id":"urn:uuid:new","anything":null,"@included":[{"id":"urn:uuid:signed","type":"{{Vocabulary}}Req"}]}""");
        rewritten["@context"]!.AsArray().Add(UndefinedTermsContext);

        await ExpectUnboundIdAsync(NewVerifier(), rewritten, "added context");
        (await VerifyAsync(NewVerifier(), secured)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    /// <summary>Documents whose own statements single out no id. Each names two layouts of one signed graph.</summary>
    public static TheoryData<string, string, string> UnboundDocuments => new()
    {
        { "back-reference", """{"id":"{A}","type":"P#Req","P#item":{"id":"{B}","type":"P#Item","P#of":{"@id":"{A}"}}}""", """{"id":"{B}","type":"P#Item","P#of":{"id":"{A}","type":"P#Req","P#item":{"@id":"{B}"}}}""" },
        { "back-reference by plain terms", """{"id":"{A}","referenceId":"pay 100","publicAlias":{"id":"{B}","publicAlias":"{A}"}}""", """{"id":"{B}","publicAlias":{"id":"{A}","referenceId":"pay 100","publicAlias":"{B}"}}""" },
        { "back-reference from a blank node", """{"id":"{A}","P#item":{"P#of":{"@id":"{A}"}}}""", """{"id":"{N}","@included":[{"id":"{A}","P#item":{"P#of":{"@id":"{A}"}}}]}""" },
        { "two roots", """{"id":"{A}","type":"P#Req","@included":[{"id":"{B}","type":"P#Item"}]}""", """{"id":"{B}","type":"P#Item","@included":[{"id":"{A}","type":"P#Req"}]}""" },
        { "a second, blank root", """{"id":"{A}","type":"P#Req","@included":[{"type":"P#Item"}]}""", """{"id":"{N}","@included":[{"id":"{A}","type":"P#Req"},{"type":"P#Item"}]}""" },
        { "only an id", """{"id":"{A}"}""", """{"id":"{N}"}""" },
        { "an id that only names a graph", """{"id":"{A}","@graph":[{"id":"{B}","type":"P#Item"}]}""", """{"id":"{N}","@included":[{"id":"{A}","@graph":[{"id":"{B}","type":"P#Item"}]}]}""" },
    };

    [Theory]
    [MemberData(nameof(UnboundDocuments))]
    public async Task DocumentWhoseIdTheSignatureCannotBind_IsRefused_AtSigningAndVerification(string shape, string layout, string otherLayout)
    {
        var holder = await HolderAsync();
        var ids = new Ids();
        var document = Document(ids.Fill(layout));

        var calls = _signer.Calls;
        var sign = () => holder.SignAsync(document);
        (await sign.Should().ThrowAsync<CapabilityValidationException>(shape))
            .Which.Message.Should().Contain(SignedDocumentRoot.RequirementMessage);
        _signer.Calls.Should().Be(calls, "the refusal needs no signature, so the key must not be used");
        await holder.SignAsync(Document(ids.Fill("""{"id":"{A}","type":"P#Req"}""")));
        _signer.Calls.Should().Be(calls + 1, "control");

        var secured = await holder.SignRawAsync(document);
        await ExpectUnboundIdAsync(NewVerifier(), secured, shape);
        await ExpectUnboundIdAsync(NewVerifier(), Present(secured, ids.Fill(otherLayout)), shape + ", other layout");
    }

    /// <summary>Documents that DataProofs refuses to sign, of which the first three also bind no id.</summary>
    [Theory]
    [InlineData("""{"@context":["https://w3id.org/zcap/v1"],"id":"{A}"}""", typeof(JsonLdDataLossException))]
    [InlineData("""{"id":"{A}","nobodyDefinesThis":1}""", typeof(JsonLdDataLossException))]
    [InlineData("""{"id":"{A}","@included":[{"id":"{B}","type":"relative"}]}""", typeof(JsonLdDataLossException))]
    [InlineData("""{"id":"{A}","type":"P#Req","nobodyDefinesThis":1}""", typeof(JsonLdDataLossException))]
    [InlineData("""{"@context":["https://w3id.org/zcap/v1","https://nobody.example/v1"],"id":"{A}","type":"P#Req"}""", typeof(RdfCanonicalizationException))]
    public async Task DocumentThatCannotBeCanonicalized_KeepsThatRefusal_AtSigning(string body, Type cause)
    {
        // The id check canonicalizes the document too. It must not come first and answer in place of DataProofs.
        var holder = await HolderAsync();
        var calls = _signer.Calls;

        var sign = () => holder.SignAsync(Document(new Ids().Fill(body)));

        (await sign.Should().ThrowAsync<ProofGenerationException>()).Which.InnerException.Should().BeOfType(cause);
        _signer.Calls.Should().Be(calls);
    }

    [Fact]
    public async Task InvokerWithoutAuthority_IsRefusedBeforeTheIdIsChecked()
    {
        // The id check canonicalizes the document again, so only an authorized invoker may cause that work.
        var holder = await HolderAsync();
        var document = Document(new Ids().Fill("""{"id":"{A}"}"""));

        await ExpectUnboundIdAsync(NewVerifier(), await holder.SignRawAsync(document), "control");
        var stranger = await (holder with { Did = _did.GenerateDidKey() }).SignRawAsync(document);
        (await VerifyAsync(NewVerifier(), stranger)).Outcome.Should().Be(VerificationOutcome.UnauthorizedController);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    public async Task ReferenceCycle_IsRefused_WithAnyOfItsNodesOnTop(int length)
    {
        // Each node of a cycle can take the top without a keyword, so accepting one would allow a replay per node.
        var holder = await HolderAsync();
        var nodes = Enumerable.Range(0, length).Select(_ => $"urn:uuid:{Guid.NewGuid()}").ToArray();
        JsonObject StartingAt(int first)
        {
            JsonNode inner = nodes[first];
            for (var i = length - 1; i >= 0; i--)
            {
                var node = new JsonObject { ["id"] = nodes[(first + i) % length], ["publicAlias"] = inner };
                if ((first + i) % length == 0)
                    node["referenceId"] = "pay 100";
                inner = node;
            }

            return Document(inner.ToJsonString());
        }

        var secured = await holder.SignRawAsync(StartingAt(0));
        for (var i = 0; i < length; i++)
        {
            var layout = StartingAt(i);
            layout["proof"] = secured["proof"]!.DeepClone();
            await ExpectUnboundIdAsync(NewVerifier(), layout, $"node {i} on top");
        }
    }

    [Theory]
    [InlineData("generated document")]
    [InlineData("application document")]
    [InlineData("root invocation")]
    [InlineData("P-256")]
    public async Task CapturedInvocation_CannotBeReplayedUnderANewId(string kind)
    {
        var holder = await HolderAsync(kind == "P-256" ? KeyType.P256 : KeyType.Ed25519, invokeRoot: kind == "root invocation");
        var secured = await holder.SignAsync(kind != "application document" ? null : Document(
            $$"""{"id":"urn:uuid:{{Guid.NewGuid()}}","type":"https://example.com/Transfer","referenceId":"pay 100"}"""));
        var verifier = NewVerifier();
        (await VerifyAsync(verifier, secured)).Outcome.Should().Be(VerificationOutcome.Valid);
        (await VerifyAsync(verifier, secured)).Outcome.Should().Be(VerificationOutcome.Replayed);

        for (var i = 0; i < 3; i++)
            await ExpectUnboundIdAsync(verifier, UnderNewId(secured), $"replay {i + 1}");
        await ExpectUnboundIdAsync(verifier, Rewrite(secured, (top, signed) => { top["id"] = NewId(); top["@included"] = signed; }), "one object");

        // These change what is signed, or leave no nonce. Other checks refuse them.
        async Task Expect(VerificationOutcome outcome, Action<JsonObject, JsonObject> build)
            => (await VerifyAsync(verifier, Rewrite(secured, build))).Outcome.Should().Be(outcome);
        await Expect(VerificationOutcome.InvalidSignature, (top, signed) => { top["id"] = NewId(); top["@graph"] = new JsonArray(signed); });
        await Expect(VerificationOutcome.InvalidSignature, (top, signed) => { Merge(top, signed); top["id"] = NewId(); });
        await Expect(VerificationOutcome.InvalidSignature, (top, signed) => { Merge(top, signed); top["@id"] = signed["id"]!.DeepClone(); top["id"] = NewId(); });
        await Expect(VerificationOutcome.MalformedCapability, (top, signed) => top["@included"] = new JsonArray(signed));
    }

    [Fact]
    public async Task RefusedRewrite_NeitherUsesANonceNorReachesTheHandler()
    {
        var ledger = new InMemoryEpsilonLedger();
        var bed = new CaveatTestBed(ledger);
        var leaf = (await bed.BuildChainAsync(agentBudget: 2)).Agent;
        var agent = leaf.Controller!.Values.First();
        Task<JsonObject> Sign(JsonObject? document = null) => bed.Signing.SignCapabilityInvocationAsync(
            InvocationCapability.FromCapability(leaf), "query", leaf.InvocationTarget, agent, document);
        Task<VerificationResult> Verify(JsonObject document)
            => bed.Verifier.VerifyCapabilityInvocationDetailedAsync(Wire(document), "query", leaf.InvocationTarget);

        var captured = await Sign();
        (await Verify(captured)).Outcome.Should().Be(VerificationOutcome.Valid);
        var rewrites = Enumerable.Range(0, 3).Select(_ => UnderNewId(captured)).ToArray();
        foreach (var rewrite in rewrites)
            (await Verify(rewrite)).Message.Should().Contain(SignedDocumentRoot.RequirementMessage);
        ledger.Calls.Should().Be(1, "only the genuine invocation spends the budget");

        // The holder's next request passes, even under an id that a refused rewrite presented.
        var next = await Sign(Document($$"""{"id":"{{rewrites[0]["id"]}}","type":"{{Vocabulary}}Req"}"""));
        (await Verify(next)).Outcome.Should().Be(VerificationOutcome.Valid);
        ledger.Calls.Should().Be(2);
    }

    [Theory]
    [InlineData("""{"id":"{A}","type":"P#T","P#t":"a\" <urn:x:y> .\n\u2028 <urn:z> \\ \" ."}""")]
    [InlineData("""{"id":"{A}","P#t":{"@value":"a b \"c\"","@language":"en"}}""")]
    [InlineData("""{"id":"{A}","P#t":{"@value":"a b","@type":"https://v.example/dt"}}""")]
    [InlineData("""{"id":"{A}","P#t":{"@value":"a b","@language":"ar","@direction":"rtl"}}""")]
    [InlineData("""{"id":"{A}","P#t":{"@type":"@json","@value":{"b":[1,"x\"y"],"@included":1}}}""")]
    [InlineData("""{"id":"{A}","P#t":[1,1.5,true,"x"]}""")]
    [InlineData("""{"id":"{A}","P#t":{"P#u":{"P#w":"deep"}}}""")]
    [InlineData("""{"id":"{A}","P#t":{"@id":"{B}"},"P#u":{"id":"urn:x:c","P#w":{"@id":"{B}"}}}""")]
    public async Task DocumentWithOneRoot_Verifies(string body)
    {
        var holder = await HolderAsync();
        var secured = await holder.SignAsync(Document(new Ids().Fill(body)));
        (await VerifyAsync(NewVerifier(), secured)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Fact]
    public void ASignedGraph_AdmitsAtMostOneId()
    {
        // Lays random graphs out with each node on top. The canonical bytes stay the same, so one signature
        // covers every layout, and at most one of their ids may pass.
        var canonicalizer = new RdfcDocumentCanonicalizer();
        var random = new Random(12345);
        var bound = 0;
        const int graphs = 200;
        for (var g = 0; g < graphs; g++)
        {
            var ids = Enumerable.Range(0, random.Next(1, 6)).Select(i => i > 0 && random.Next(5) == 0 ? $"_:b{i}" : $"urn:n:{i}").ToArray();
            var nodes = ids.ToDictionary(id => id, id => new JsonObject { ["id"] = id });
            foreach (var node in nodes.Values)
            {
                if (random.Next(3) > 0)
                    node["type"] = $"{Vocabulary}T{random.Next(2)}";
                if (random.Next(3) == 0)
                    node[$"{Vocabulary}text"] = $"x \" <urn:n:0> .\n{random.Next(3)}";
                for (var edge = random.Next(0, 3); edge > 0; edge--)
                    node[$"{Vocabulary}p{edge}"] = new JsonObject { ["@id"] = ids[random.Next(ids.Length)] };
            }

            byte[]? signed = null;
            var accepted = new List<string>();
            foreach (var top in ids.Where(id => id[0] != '_').Append("urn:new:1").Append($"{Vocabulary}T0"))
            {
                var layout = nodes.TryGetValue(top, out var node) ? node.DeepClone().AsObject() : new JsonObject { ["id"] = top };
                layout["@context"] = new JsonArray(ZcapSuiteCatalog.ZcapContextUrl);
                layout["@included"] = new JsonArray(ids.Where(id => id != top).Select(id => (JsonNode)nodes[id].DeepClone()).ToArray());
                var canonical = canonicalizer.Canonicalize(layout);
                signed ??= canonical;
                canonical.Should().Equal(signed, "moving the top node must not change the statements");
                if (SignedDocumentRoot.Is(top, canonical))
                    accepted.Add(top);
            }

            accepted.Count.Should().BeLessThanOrEqualTo(1, Encoding.UTF8.GetString(signed!));
            bound += accepted.Count;
        }

        bound.Should().BeInRange(1, graphs - 1, "the sample must hold graphs with a root and graphs without");
    }

    /// <summary>
    /// The limits documented on <see cref="IVerificationService"/>: the id is bound, the body's layout is not.
    /// If one of these stops verifying, correct that text and architecture.md with it.
    /// </summary>
    [Theory]
    [InlineData("hidden in @included", """{"id":"{A}","type":"P#Pay","@included":[{"id":"{A}","P#amount":"100","P#to":["x","y"],"P#leg":{"id":"{B}","P#from":"alice","P#to":"bob"}}]}""")]
    [InlineData("hidden in @nest", """{"id":"{A}","type":"P#Pay","@nest":{"P#amount":"100","P#to":["x","y"],"P#leg":{"id":"{B}","P#from":"alice","P#to":"bob"}}}""")]
    [InlineData("members without a value", """{"id":"{A}","type":"P#Pay","P#amount":"100","P#limit":null,"P#tags":[],"P#x":[null],"P#y":{"@set":[]},"P#to":["x","y"],"P#leg":{"id":"{B}","P#from":"alice","P#to":"bob"}}""")]
    [InlineData("array reordered and repeated", """{"id":"{A}","type":"P#Pay","P#amount":"100","P#to":["y","x","x"],"P#leg":{"id":"{B}","P#from":"alice","P#to":"bob"}}""")]
    [InlineData("names swapped by a nested context", """{"id":"{A}","type":"P#Pay","P#amount":"100","P#to":["x","y"],"P#leg":{"@context":{"to":"P#from","from":"P#to"},"id":"{B}","to":"alice","from":"bob"}}""")]
    public async Task BodyLayout_IsNotSigned(string limit, string rewritten)
    {
        var holder = await HolderAsync();
        var ids = new Ids();
        var secured = await holder.SignAsync(Document(ids.Fill(
            """{"id":"{A}","type":"P#Pay","P#amount":"100","P#to":["x","y"],"P#leg":{"id":"{B}","P#from":"alice","P#to":"bob"}}""")));
        var verifier = NewVerifier();

        (await VerifyAsync(verifier, Present(secured, ids.Fill(rewritten)))).Outcome.Should().Be(VerificationOutcome.Valid, limit);
        (await VerifyAsync(verifier, secured)).Outcome.Should().Be(VerificationOutcome.Replayed, "both layouts share one nonce");
    }

    [Fact]
    public async Task TopLevelMemberWithAValue_IsSigned()
    {
        var holder = await HolderAsync();
        var secured = await holder.SignAsync(Document($$"""{"id":"urn:uuid:signed","{{Vocabulary}}amount":"100"}"""));
        foreach (var (name, value) in new[] { ("amount", "\"999\""), ("limit", "\"5\""), ("limit", "{}"), ("limit", "false"), ("limit", "{\"@list\":[]}") })
        {
            var altered = secured.DeepClone().AsObject();
            altered[Vocabulary + name] = JsonNode.Parse(value);
            (await VerifyAsync(NewVerifier(), altered)).Outcome.Should().Be(VerificationOutcome.InvalidSignature, "{0}={1}", name, value);
        }

        (await VerifyAsync(NewVerifier(), secured)).Outcome.Should().Be(VerificationOutcome.Valid);
    }

    [Fact]
    public async Task EnvelopeInvocationAndRevocation_UnderAnotherId_AreRefused()
    {
        // Their documents are built from the typed model, and the profile refuses keywords in the capability.
        var holder = await HolderAsync();
        var invocation = _caps.CreateInvocation(holder.Capability, "read");
        invocation.Proof = await _signing.SignInvocationAsync(invocation, holder.Did);
        var revocation = await _signing.SignRevocationAsync(holder.Capability.Id, holder.Owner, Target);
        async Task<VerificationOutcome> Invoke(JsonObject wire)
            => (await NewVerifier().VerifyInvocationDetailedAsync(Parse(wire), holder.Capability)).Outcome;
        Task<bool> Revoke(JsonObject wire) => NewVerifier().RevokeCapabilityAsync(holder.Capability, Parse(wire));
        static Invocation Parse(JsonObject wire) => JsonSerializer.Deserialize<Invocation>(wire.ToJsonString(), ZcapJsonOptions.Default)!;
        static JsonObject ToWire(Invocation model) => JsonSerializer.SerializeToNode(model, ZcapJsonOptions.Default)!.AsObject();

        (await Invoke(ToWire(invocation))).Should().Be(VerificationOutcome.Valid);
        (await Revoke(ToWire(revocation))).Should().BeTrue();
        foreach (var (inCapability, outcome) in new (bool?, VerificationOutcome)[]
        {
            (null, VerificationOutcome.InvalidSignature),
            (false, VerificationOutcome.InvalidSignature),
            (true, VerificationOutcome.MalformedCapability),
        })
        {
            JsonObject Altered(Invocation model)
            {
                var wire = ToWire(model);
                var signed = wire.DeepClone().AsObject();
                signed.Remove("proof");
                wire["id"] = NewId();
                if (inCapability is false)
                    wire["@included"] = new JsonArray(signed);
                if (inCapability is true)
                {
                    var capability = wire["capability"] as JsonObject ?? new JsonObject { ["id"] = holder.Capability.Id };
                    capability["@included"] = new JsonArray(signed);
                    if (capability.Parent is null)
                        wire["capability"] = capability;
                }

                return wire;
            }

            (await Invoke(Altered(invocation))).Should().Be(outcome);
            (await Revoke(Altered(revocation))).Should().BeFalse();
        }
    }

    [Theory]
    [InlineData("<urn:a> <urn:p> \"x\\\" <urn:g> .\" .\n", true)]
    [InlineData("<urn:a> <urn:p> \"x\"@en--rtl .\n<urn:a> <urn:p> \"x y\"^^<urn:dt> .\n", true)]
    [InlineData("<urn:a> <urn:p> <urn:a> .\n", true)]
    [InlineData("<urn:a> <urn:p> _:c14n0 .\n_:c14n0 <urn:p> <urn:b> .\n", true)]
    [InlineData("<urn:a> <urn:p> <urn:b> .\n<urn:b> <urn:p> <urn:a> <urn:g> .\n", true)]  // the back-reference is in a named graph
    [InlineData("<urn:a> <urn:p> <urn:b> .\n<urn:c> <urn:p> \"x \\\" y\"@en _:c14n0 .\n", true)]  // so is the second root
    [InlineData("<urn:a> <urn:p> \"x\" <urn:g> .\n", false)]
    [InlineData("<urn:a> <urn:p> <urn:b> .\n<urn:b> <urn:p> <urn:a> .\n", false)]
    [InlineData("<urn:a> <urn:p> \"x\" .\n<urn:b> <urn:p> \"x\" .\n", false)]
    [InlineData("<urn:ab> <urn:p> \"x\" .\n", false)]
    [InlineData("", false)]
    public void Root_IsReadFromCanonicalStatements(string canonical, bool isRoot)
        => SignedDocumentRoot.Is("urn:a", Encoding.UTF8.GetBytes(canonical)).Should().Be(isRoot);

    private sealed class Ids
    {
        private readonly string _a = NewId();
        private readonly string _b = NewId();

        public string Fill(string body)
            => body.Replace("{A}", _a).Replace("{B}", _b).Replace("{N}", NewId()).Replace("P#", Vocabulary);
    }

    private sealed record Holder(DataIntegrityDocumentIdTests Test, string Did, string Owner, Capability Capability)
    {
        private InvocationCapability Invoked => Capability.ParentCapability is null
            ? InvocationCapability.FromId(Capability.Id)
            : InvocationCapability.FromCapability(Capability);

        public Task<JsonObject> SignAsync(JsonObject? document)
            => Test._signing.SignCapabilityInvocationAsync(Invoked, "read", Target, Did, document);

        public Task<JsonObject> SignRawAsync(JsonObject document)
            => RawProofSigner.SignDocumentAsync(Test._did, document, Invoked, "read", Target, Did);
    }

    private async Task<Holder> HolderAsync(KeyType keyType = KeyType.Ed25519, bool invokeRoot = false)
    {
        var owner = _did.GenerateDidKey(keyType);
        var root = await TestRoots.CreateAndRegisterRootAsync(_caps, _did, owner, Target);
        if (invokeRoot)
            return new Holder(this, owner, owner, root);
        var holder = _did.GenerateDidKey(keyType);
        return new Holder(this, holder, owner,
            await _caps.DelegateCapabilityAsync(root, holder, ["read"], DateTime.UtcNow.AddHours(1)));
    }

    private VerificationService NewVerifier()
        => new(_did, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore());

    private static Task<VerificationResult> VerifyAsync(VerificationService verifier, JsonObject document)
        => verifier.VerifyCapabilityInvocationDetailedAsync(Wire(document), "read", Target);

    private static async Task ExpectUnboundIdAsync(VerificationService verifier, JsonObject document, string shape)
    {
        var result = await VerifyAsync(verifier, document);
        result.Outcome.Should().Be(VerificationOutcome.MalformedCapability, shape);
        result.Message.Should().Contain(SignedDocumentRoot.RequirementMessage, shape);
    }

    private static string NewId() => $"urn:uuid:{Guid.NewGuid()}";

    private static JsonObject Wire(JsonObject document) => JsonNode.Parse(document.ToJsonString())!.AsObject();

    private static void Merge(JsonObject target, JsonObject source)
    {
        foreach (var (name, value) in source)
            target[name] = value?.DeepClone();
    }

    private static JsonObject Document(string body)
    {
        var document = new JsonObject { ["@context"] = new JsonArray(ZcapSuiteCatalog.ZcapContextUrl, ZcapSuiteCatalog.Ed25519ContextUrl) };
        Merge(document, JsonNode.Parse(body)!.AsObject());
        return document;
    }

    /// <summary>Another body under the captured document's proof.</summary>
    private static JsonObject Present(JsonObject secured, string body)
    {
        var document = Document(body);
        document["proof"] = secured["proof"]!.DeepClone();
        return document;
    }

    /// <summary>Rebuilds a captured document from its context, its signed node (without context and proof) and its proof.</summary>
    private static JsonObject Rewrite(JsonObject secured, Action<JsonObject, JsonObject> build)
    {
        var signed = secured.DeepClone().AsObject();
        signed.Remove("@context");
        signed.Remove("proof");
        var top = new JsonObject { ["@context"] = secured["@context"]!.DeepClone() };
        build(top, signed);
        top["proof"] = secured["proof"]!.DeepClone();
        return top;
    }

    private static JsonObject UnderNewId(JsonObject secured)
        => Rewrite(secured, (top, signed) => { top["id"] = NewId(); top["@included"] = new JsonArray(signed); });
}

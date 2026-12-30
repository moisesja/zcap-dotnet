using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Services;

/// <summary>
/// Limits the work of one canonicalization, for a capability or a Data Integrity invocation document, before it
/// starts. The value and depth limits of <see cref="CapabilityProfile"/> bound the size of the JSON. The work
/// also depends on what is around each value, so every value is charged for:
/// <list type="bullet">
/// <item>the entries of every array around it, which the JSON-LD processor goes through again for each value;</item>
/// <item>the text each of its statements repeats: the id of its object, its key, and inline definitions;</item>
/// <item>the contexts it names, or that a term applies to it again;</item>
/// <item>each proof that signs it.</item>
/// </list>
/// The units are an estimate of one canonicalization, not of a request, which repeats it for each link, proof
/// and walk. README.md has the measured times. Signing applies the same limit, so an issuer learns of a
/// capability the verifier would refuse.
/// </summary>
internal static class CanonicalizationBudget
{
    internal const int Units = 1_048_576;

    internal const string LimitMessage =
        "The capability or invocation document needs more canonicalization work than the limit allows. Shorten its " +
        "lists and ids, or use fewer proofs, nested objects or embedded contexts.";

    private const int Value = 64;
    private const int ChainId = 256;
    // A type can select a context of its own, and so can the terms in ScopedTerms.
    private const int Type = 512;
    private const int SuiteContext = 1_024;
    // An application document may name any context the loader serves, and these are larger.
    private const int DocumentType = 1_024;
    private const int DocumentContext = 4_096;
    // What one inline definition in effect adds to each context, and to each type, applied under it.
    private const int ContextPerTerm = 64;
    private const int TypePerTerm = 32;
    // Naming blank nodes can take the canonicalizer's own full budget, whatever the size, for each proof.
    private const int BlankNode = 2_048;
    private const int Caveat = 512;
    private const int LiteralValue = 2;
    private const int LiteralBytesPerUnit = 8;
    private const int FreeTextBytes = 256;
    private const int TextBytesPerUnit = 4;
    // Comparing two values of one node costs less than adding a value to an array.
    private const int NodeValuesPerUnit = 4;

    /// <summary>
    /// Terms of the served contexts with a context of their own, which the processor applies again for each
    /// value. CanonicalizationBudgetTests compares this list with the contexts.
    /// </summary>
    internal static readonly HashSet<string> ScopedTerms = new(StringComparer.Ordinal)
    {
        "proofPurpose", "credentialSchema", "refreshService", "verifiableCredential", "statusMessage", "cnf",
    };

    /// <summary>
    /// True when a capability, with its proofs and the chain they embed, stays within the budget. Everything
    /// outside <c>proof</c> is canonicalized, and so charged, once for each proof. Expects JSON that
    /// <see cref="CapabilityProfile"/> has accepted: known contexts, and no keywords or IRIs as keys.
    /// </summary>
    internal static bool Allows(Capability? capability) => capability is null || new Meter(null).Capability(
        JsonSerializer.SerializeToElement(capability, ZcapJsonOptions.TypeInfo<Capability>()), default, 1);

    /// <summary>
    /// True when an invocation or revocation proof stays within the budget. The capability it embeds has a budget
    /// of its own, so that every capability that verifies can also be invoked.
    /// </summary>
    internal static bool AllowsProof(Proof proof)
        => Allows(proof.Capability?.EmbeddedCapability) && new Meter(null).Proofs(OwnMembers(proof), default, 1);

    /// <summary>
    /// Returns <see langword="null"/> when an application document stays within the budget, together with the proof's
    /// own members, which are canonicalized under the document's context. <see cref="AllowsProof"/> covers the
    /// capability in the proof.
    /// </summary>
    internal static string? GetRejectionReason(JsonObject applicationDocument, Proof proof)
    {
        try
        {
            var document = JsonSerializer.SerializeToElement(applicationDocument, ZcapJsonOptions.TypeInfo<JsonObject>());
            var members = OwnMembers(proof);
            var names = new DocumentNames(document, members);

            var meter = new Meter(names);
            return meter.Any(document, Value, default, names.Expansions) && meter.Any(members, Value, default, names.Expansions)
                ? null : LimitMessage;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException or ArgumentException)
        {
            // For example a string that is not valid UTF-16. The canonicalizer cannot read it either.
            return $"The invocation document's JSON could not be inspected safely: {ex.Message}";
        }
    }

    private static JsonElement OwnMembers(Proof proof)
    {
        var members = JsonSerializer.SerializeToNode(proof, ZcapJsonOptions.TypeInfo<Proof>())!.AsObject();
        members.Remove("capability");
        return JsonSerializer.SerializeToElement(members, ZcapJsonOptions.TypeInfo<JsonObject>());
    }

    // Keywords that keep an object's values where the JSON has them. Others ("@set", "@nest", "@included") move them.
    private static bool KeepsPlaces(string key)
        => !key.StartsWith('@') || key is "@context" or "@id" or "@type" or "@value" or "@language" or "@graph" or "@list";

    private static bool HasDefinitions(JsonElement context) => context.ValueKind == JsonValueKind.Object ||
        context.ValueKind == JsonValueKind.Array && context.EnumerateArray().Any(HasDefinitions);

    /// <summary>
    /// True when values under <paramref name="value"/> can end up in one array although the JSON spreads them:
    /// it uses a keyword that moves them, or has definitions that can (a container, an alias, two terms for one IRI).
    /// </summary>
    private static bool CanMerge(JsonElement value)
        => value.EnumerateObject().Any(member =>
            !KeepsPlaces(member.Name) || member.Name == "@context" && HasDefinitions(member.Value));

    // The values in a JSON literal, or else those the processor visits: it does not look inside a literal.
    private static long Count(JsonElement value, bool literal = false) => value.ValueKind switch
    {
        JsonValueKind.Array => 1 + value.EnumerateArray().Sum(entry => Count(entry, literal)),
        JsonValueKind.Object => 1 + value.EnumerateObject().Sum(member =>
            member.Name == "@value" && !literal ? 1 : Count(member.Value, literal)),
        _ => 1,
    };

    // The entries an array ends up with: those of an array in it are added to it, and those of an object that
    // can stand for its values ("@set") may be.
    private static long Entries(JsonElement array, bool document) => array.EnumerateArray().Sum(entry => entry.ValueKind switch
    {
        JsonValueKind.Array => Entries(entry, document),
        JsonValueKind.Object when document && CanMerge(entry) => Count(entry),
        _ => 1L,
    });

    private static long Length(JsonElement text) => JsonMarshal.GetRawUtf8Value(text).Length;

    /// <summary>
    /// What is around a value: array entries, repeated text, the inline definitions in effect, and those (with the
    /// context URLs) that a term or type can apply again for it. <c>Merged</c>: Entries counts a whole object.
    /// </summary>
    private readonly record struct Scope(long Entries, long Text, long Terms, long TermsAgain, long ContextsAgain, bool Merged)
    {
        internal long Units => Entries + Math.Max(0, Text - FreeTextBytes) / TextBytesPerUnit +
                               TermsAgain * (Value + Terms / 2) + ContextsAgain * ContextUnits;

        internal long ContextUnits => DocumentContext + ContextPerTerm * Terms;

        internal long TypeUnits => DocumentType + TypePerTerm * Terms;
    }

    /// <summary>Spends the budget. <c>copies</c> is the number of times a value is canonicalized or expanded.</summary>
    private sealed class Meter(DocumentNames? names)
    {
        private readonly Dictionary<string, long> _nodeValues = new(StringComparer.Ordinal);
        private long _left = Units;

        private bool Spend(long units, Scope scope, long copies) => (_left -= (units + scope.Units) * copies) >= 0;

        // An object is charged in the scope it is in, because a statement links its parent to it, and its members in
        // a scope of their own.
        internal bool Capability(JsonElement value, Scope scope, long copies)
        {
            if (value.ValueKind != JsonValueKind.Object)
                return Any(value, ChainId, scope, copies);
            if (!Spend(Value, scope, copies))
                return false;

            var proofs = value.TryGetProperty("proof", out var proof) ? Math.Max(1, Entries(proof)) : 1;
            scope = scope with { Text = IdLength(value) };
            return value.EnumerateObject().All(member => member.Name switch
            {
                "proof" => Proofs(member.Value, scope with { Entries = scope.Entries + proofs }, copies),
                // CaveatCodec bounds each capability's caveats; an embedded chain and its proofs repeat them.
                CaveatCodec.Property => Literal(member.Value, Caveat * Entries(member.Value), scope, copies * proofs),
                _ => Member(member, scope, copies * proofs),
            });
        }

        internal bool Proofs(JsonElement value, Scope scope, long copies)
        {
            if (value.ValueKind != JsonValueKind.Object && value.ValueKind != JsonValueKind.Array)
                return Any(value, Value, scope, copies);
            if (!Spend(Value, scope, copies))
                return false;
            if (value.ValueKind == JsonValueKind.Array)
                return value.EnumerateArray().All(proof => Proofs(proof, scope, copies));

            scope = scope with { Text = IdLength(value) };
            return value.EnumerateObject().All(member => member.Name switch
            {
                "capabilityChain" when member.Value.ValueKind == JsonValueKind.Array
                    => Chain(member.Value, scope with { Entries = scope.Entries + Entries(member.Value) }, copies),
                "capability" => Capability(member.Value, scope, copies),
                // A JSON literal in the one proof that defines the term, and refused in any other.
                Proof.RevocationMetadataField => Literal(member.Value, Value, scope, copies),
                _ => Member(member, scope, copies),
            });
        }

        private bool Chain(JsonElement value, Scope scope, long copies)
            => value.EnumerateArray().All(entry => Capability(entry, scope, copies));

        // The processor copies a literal with the array it is in, but does not add its values one by one.
        private bool Literal(JsonElement value, long units, Scope scope, long copies)
            => Spend(units + Count(value, literal: true) * (LiteralValue + scope.Entries) +
                     (names is null ? Length(value) / LiteralBytesPerUnit : 0), scope, copies);

        private bool Member(JsonProperty member, Scope scope, long copies)
        {
            if (names is not null)
            {
                if (member.Name == "@context")
                    return Context(member.Value, scope, copies);
                if (member.Name == "@value")
                    return Literal(member.Value, Value, scope, copies);
                scope = scope with { Text = scope.Text + member.Name.Length };
            }

            var isType = member.Name is "type" or "@type" || names?.IsType(member.Name) == true ||
                         ScopedTerms.Contains(member.Name);
            return Any(member.Value, member.Name switch
            {
                "@context" => SuiteContext,
                "capabilityChain" => ChainId,
                _ when isType => names is null ? Type : scope.TypeUnits,
                _ => Value,
            }, scope, copies);
        }

        private bool Context(JsonElement value, Scope scope, long copies) => value.ValueKind switch
        {
            JsonValueKind.String => Spend(scope.ContextUnits, scope, copies),
            JsonValueKind.Array => Spend(Value, scope, copies) && value.EnumerateArray().All(entry => Context(entry, scope, copies)),
            JsonValueKind.Object => Spend(Value, scope, copies) && value.EnumerateObject().All(definition =>
                definition.Name is "@context" or "@import" || definition.Value.ValueKind == JsonValueKind.Object
                    ? Context(definition.Value, scope, copies)
                    : Any(definition.Value, Value, scope, copies)),
            _ => Spend(Value, scope, copies),
        };

        internal bool Any(JsonElement value, long units, Scope scope, long copies)
        {
            switch (value.ValueKind)
            {
                case JsonValueKind.Array:
                    return Spend(Value, scope, copies) &&
                           Array(value, units, scope.Merged ? scope : scope with { Entries = scope.Entries + Entries(value) }, copies);
                case JsonValueKind.Object:
                    return Object(value, units, scope, copies);
                case JsonValueKind.String:
                    // A document's own text is read once, so the application's body limit bounds it.
                    return Spend(units + (names is null ? Text(value) : 0), scope, copies);
                default:
                    return Spend(units, scope, copies);
            }
        }

        private bool Array(JsonElement value, long units, Scope scope, long copies)
            => value.EnumerateArray().All(entry => entry.ValueKind == JsonValueKind.Array
                ? Spend(Value, scope, copies) && Array(entry, units, scope, copies)
                : Any(entry, units, scope, copies));

        private bool Object(JsonElement value, long units, Scope scope, long copies)
        {
            if (!Spend(names is null ? units + BlankNode : units, scope, copies))
                return false;

            scope = names is null ? scope with { Text = IdLength(value) } : Enter(value, names, scope);
            scope = scope with { Entries = scope.Entries + EarlierValues(value, scope.Merged) / NodeValuesPerUnit };
            // A key that is an IRI and a term for it name one array, so such an object's members share their entries.
            var shared = names is not null && !scope.Merged && value.EnumerateObject().Any(member => member.Name.Contains(':'))
                ? value.EnumerateObject().Sum(member => Entries(member.Value)) : 0;
            return value.EnumerateObject().All(member => Member(member,
                shared == 0 ? scope : scope with { Entries = scope.Entries + shared - Entries(member.Value) }, copies));
        }

        // The entries a member's value puts in an array: the value itself, or those of the array it is.
        private long Entries(JsonElement value)
            => value.ValueKind == JsonValueKind.Array ? CanonicalizationBudget.Entries(value, names is not null) : 1;

        // The scope inside a document's object. Text adds up: the object can name a graph, and prefixes can build on others.
        private static Scope Enter(JsonElement value, DocumentNames names, Scope scope)
        {
            if (value.TryGetProperty("@context", out var context) && HasDefinitions(context))
            {
                var (terms, contexts) = DocumentNames.Scoped(context, inTerm: false);
                scope = scope with
                {
                    Text = scope.Text + Length(context),
                    Terms = scope.Terms + Count(context),
                    TermsAgain = scope.TermsAgain + terms,
                    ContextsAgain = scope.ContextsAgain + contexts,
                };
            }

            if (!scope.Merged && CanMerge(value))
                scope = scope with { Entries = scope.Entries + Count(value), Merged = true };
            return scope with { Text = scope.Text + names.IdLength(value) };
        }

        private static long IdLength(JsonElement value)
            => value.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String ? Length(id) : 0;

        // Objects with one id are one node, wherever they are. Inline definitions can spell an id in many ways, so
        // there every object with an id counts as the same one.
        private long EarlierValues(JsonElement value, bool merged)
        {
            var id = names is null
                ? value.TryGetProperty("id", out var member) && member.ValueKind == JsonValueKind.String ? member.GetString() : null
                : names.Id(value);
            if (id is null)
                return 0;

            var key = merged ? string.Empty : id;
            var earlier = _nodeValues.GetValueOrDefault(key);
            _nodeValues[key] = earlier + Count(value);
            return earlier;
        }

        // A capability's text is read once for each proof. "_:" starts a blank node label. The model writes "_"
        // without an escape, whatever the input did.
        private static long Text(JsonElement value)
        {
            var raw = JsonMarshal.GetRawUtf8Value(value);
            var blank = raw.StartsWith("\"_"u8);
            return Math.Max(0, raw.Length - FreeTextBytes) / TextBytesPerUnit + (blank ? BlankNode : 0);
        }
    }

    /// <summary>What a document's inline definitions call an id and a type, and how often the document is expanded.</summary>
    private sealed class DocumentNames
    {
        private readonly HashSet<string> _ids;
        private readonly HashSet<string> _types;
        private readonly List<(string Target, string Term)> _definitions = [];

        internal DocumentNames(params JsonElement[] documents)
        {
            foreach (var document in documents)
                Collect(document, inContext: false);
            // An alias can be defined through another one.
            var terms = _definitions.ToLookup(definition => definition.Target, definition => definition.Term);
            _ids = Aliases("@id", "id");
            _types = Aliases("@type", "type");

            HashSet<string> Aliases(params string[] keywords)
            {
                var names = new HashSet<string>(keywords, StringComparer.Ordinal);
                var open = new Queue<string>(keywords);
                while (open.TryDequeue(out var name))
                    foreach (var term in terms[name].Where(names.Add))
                        open.Enqueue(term);
                return names;
            }
        }

        // DataProofs expands a document again to see what "@base" or "@index" changed.
        internal long Expansions { get; private set; } = 1;

        internal bool IsType(string name) => _types.Contains(name);

        private void Collect(JsonElement value, bool inContext)
        {
            if (value.ValueKind == JsonValueKind.String && value.ValueEquals("@index"))
                Expansions = 2;
            else if (value.ValueKind == JsonValueKind.Array)
                foreach (var entry in value.EnumerateArray())
                    Collect(entry, inContext);
            else if (value.ValueKind == JsonValueKind.Object)
                foreach (var member in value.EnumerateObject())
                {
                    if (member.Name is "@index" or "@base")
                        Expansions = 2;
                    if (inContext)
                        Define(member.Name, member.Value);
                    Collect(member.Value, inContext || member.Name == "@context");
                }
        }

        private void Define(string term, JsonElement definition)
        {
            if (definition.ValueKind == JsonValueKind.Object && definition.TryGetProperty("@id", out var id))
                definition = id;
            if (definition.ValueKind == JsonValueKind.String)
                _definitions.Add((definition.GetString()!, term));
        }

        private IEnumerable<JsonElement> IdMembers(JsonElement value) => value.EnumerateObject()
            .Where(member => member.Value.ValueKind == JsonValueKind.String && _ids.Contains(member.Name))
            .Select(member => member.Value);

        internal long IdLength(JsonElement value) => IdMembers(value).Sum(Length);

        internal string? Id(JsonElement value) => IdMembers(value).Select(id => id.GetString()).FirstOrDefault();

        /// <summary>The definitions and context URLs in contexts that belong to a term or type.</summary>
        internal static (long Terms, long Contexts) Scoped(JsonElement context, bool inTerm)
        {
            long terms = 0, contexts = 0;
            if (context.ValueKind == JsonValueKind.String)
                return (0, inTerm ? 1 : 0);
            if (context.ValueKind == JsonValueKind.Array)
            {
                foreach (var entry in context.EnumerateArray())
                    Add(Scoped(entry, inTerm));
            }
            else if (context.ValueKind == JsonValueKind.Object)
            {
                foreach (var definition in context.EnumerateObject())
                {
                    terms += inTerm ? 1 : 0;
                    if (definition.Name == "@import")
                        contexts += inTerm ? 1 : 0;
                    else if (definition.Value.ValueKind == JsonValueKind.Object && definition.Value.TryGetProperty("@context", out var scoped))
                        Add(Scoped(scoped, inTerm: true));
                }
            }

            return (terms, contexts);

            void Add((long Terms, long Contexts) more)
            {
                terms += more.Terms;
                contexts += more.Contexts;
            }
        }
    }
}

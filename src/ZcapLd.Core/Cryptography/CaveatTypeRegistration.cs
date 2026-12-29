using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Cryptography;

/// <summary>
/// A registered caveat type: its CLR class, the serializer metadata it is read and written with,
/// its declared parameter names and the generated, pinned JSON-LD context that makes the type and
/// every parameter part of the signed N-Quads (#157).
/// </summary>
internal sealed class CaveatTypeRegistration
{
    // Every term defined by a context a capability may carry. A parameter with one of these names
    // would redefine a protected term (expansion fails) or read as ZCAP vocabulary, so it is refused.
    private static readonly Lazy<HashSet<string>> ReservedTerms = new(LoadReservedTerms);

    private CaveatTypeRegistration(string type, JsonTypeInfo typeInfo, IReadOnlyList<string> parameters)
    {
        Type = type;
        TypeInfo = typeInfo;
        Parameters = parameters;
        ContextUrl = CaveatTypeRegistry.GetContextUrl(type);
        ContextDocument = BuildContextDocument(type, parameters);
    }

    public string Type { get; }

    public Type ClrType => TypeInfo.Type;

    /// <summary>
    /// The strict caveat metadata (see <see cref="CaveatCodec.ResolveTypeInfo"/>) every read, write and
    /// comparison of this type goes through; from the consumer's <see cref="System.Text.Json.Serialization.JsonSerializerContext"/>
    /// or, in a reflection-enabled application, from reflection (#154).
    /// </summary>
    public JsonTypeInfo TypeInfo { get; }

    /// <summary>The declared parameter (JSON) names, ordinal order.</summary>
    public IReadOnlyList<string> Parameters { get; }

    public string ContextUrl { get; }

    public string ContextDocument { get; }

    /// <summary>
    /// Builds the registration of <paramref name="clrType"/> under <paramref name="type"/>, resolving its
    /// metadata through <paramref name="resolver"/>. The generated context depends only on the type
    /// name and the parameter names, so the same class registered through either
    /// <see cref="CaveatTypeRegistry"/> overload yields the same context and wire bytes.
    /// </summary>
    public static CaveatTypeRegistration Create(string type, Type clrType, IJsonTypeInfoResolver resolver)
    {
        if (string.IsNullOrEmpty(type) || !CaveatTypeRegistry.NamePattern.IsMatch(type))
            throw new ArgumentException(
                "A caveat type is an ASCII letter followed by up to 63 ASCII letters, digits or underscores.", nameof(type));
        if (ReservedTerms.Value.Contains(type))
            throw new ArgumentException(
                $"Caveat type '{type}' is a term of the ZCAP or signature-suite contexts.", nameof(type));
        if (clrType.IsAbstract || !typeof(Caveat).IsAssignableFrom(clrType))
            throw new ArgumentException($"{clrType.FullName} must be a concrete Caveat subclass.", nameof(clrType));

        var typeInfo = CaveatCodec.ResolveTypeInfo(clrType, resolver);
        var parameters = new List<string>();
        foreach (var property in typeInfo.Properties)
        {
            if (property.IsExtensionData)
                throw new ArgumentException(
                    $"{clrType.FullName} captures extension data; every caveat parameter must be declared.", nameof(clrType));
            var name = property.Name;
            if (!CaveatTypeRegistry.NamePattern.IsMatch(name) || name is "id" or "type" || ReservedTerms.Value.Contains(name))
                throw new ArgumentException(
                    $"Caveat parameter '{name}' of {clrType.FullName} must be an ASCII identifier that is not " +
                    "'id', 'type' or a term of the ZCAP or signature-suite contexts.", nameof(clrType));
            parameters.Add(name);
        }

        parameters.Sort(StringComparer.Ordinal);
        return new CaveatTypeRegistration(type, typeInfo, parameters);
    }

    private static string BuildContextDocument(string type, IReadOnlyList<string> parameters)
    {
        var typeIri = CaveatTypeRegistry.TypeIriPrefix + type;
        var scoped = new JsonObject { ["@protected"] = true };
        foreach (var name in parameters)
            scoped[name] = new JsonObject { ["@id"] = $"{typeIri}#{name}", ["@type"] = "@json" };

        var context = new JsonObject
        {
            ["@context"] = new JsonObject
            {
                ["@protected"] = true,
                [type] = new JsonObject { ["@id"] = typeIri, ["@context"] = scoped },
            },
        };
        return Encoding.UTF8.GetString(NetCid.JcsCanonicalizer.Canonicalize(context));
    }

    private static HashSet<string> LoadReservedTerms()
    {
        var terms = new HashSet<string>(StringComparer.Ordinal);
        // Every context zcap canonicalizes under besides caveat contexts: zcap/v1, each supported suite's
        // (#159) and the revocation context. The loader must serve all of them. A supported context it
        // cannot serve is a build defect, so this throws rather than silently reserving nothing for it.
        foreach (var url in new[] { ZcapSuiteCatalog.ZcapContextUrl }
                     .Concat(ZcapSuiteCatalog.ContextUrls)
                     .Append(RdfcContextDocumentLoader.RevocationContextUrl))
        {
            string content;
            try
            {
                content = RdfcContextDocumentLoader.Instance.Load(new Uri(url)).Content;
            }
            catch (Exception ex) when (ex is DataProofsDotnet.Rdfc.RdfCanonicalizationException or JsonException)
            {
                throw new InvalidOperationException(
                    $"The supported context '{url}' could not be loaded: the ZcapLd.Core build is missing or " +
                    "corrupting an embedded context resource, so no caveat type can be registered.", ex);
            }

            using var document = JsonDocument.Parse(content);
            Collect(document.RootElement);
        }

        return terms;

        void Collect(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                foreach (var property in element.EnumerateObject())
                {
                    if (!property.Name.StartsWith('@'))
                        terms.Add(property.Name);
                    Collect(property.Value);
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in element.EnumerateArray())
                    Collect(item);
            }
        }
    }
}

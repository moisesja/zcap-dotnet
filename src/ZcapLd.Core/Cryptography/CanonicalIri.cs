using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DataProofsDotnet.Rdfc;

namespace ZcapLd.Core.Cryptography;

/// <summary>
/// Identifies IRIs that an RDFC-1.0 signature binds exactly as written (#157). JSON-LD expansion in
/// dotNetRDF rewrites IRIs: it lowercases the scheme and host, drops a default port, decodes some
/// percent-escapes, removes dot segments (including encoded ones and trailing segments of invisible
/// characters) and trims whitespace. It drops an IRI .NET does not consider well formed (for example
/// one containing <c>[</c>, <c>]</c> or a second <c>#</c>). DataProofs 1.5.0 refuses to canonicalize
/// either case, so a signature never covers a respelled IRI. This check runs first, so a string the
/// verifier compares or keys on is refused with a specific outcome before any cryptography. Rather than
/// predict the canonicalizer, it asks it, and caches the answer per string (a long string by its hash).
/// </summary>
internal static class CanonicalIri
{
    internal const string RequirementMessage =
        "must be a well-formed absolute IRI exactly as the signature binds it (lowercase scheme and host, " +
        "no default port, dot segments, escaped unreserved or invisible characters)";

    internal const string BindableMessage =
        "must be a well-formed absolute IRI (for example, percent-encode [ and ]), because the signature " +
        "cannot bind any other value";

    internal const string TargetMessage =
        "must be a well-formed absolute IRI exactly as the signature binds it (no dot segments, encoded or " +
        "not; lowercase scheme and host; a path before any query; percent-encode [ and ])";

    private const string ProbePredicate = "urn:zcap-dotnet:iri-probe#value";
    internal const int MaxCachedAnswers = 8192;
    internal const int MaxCachedKeyLength = 128;

    private static readonly DataProofsDotnet.Rdfc.RdfcDocumentCanonicalizer Probe = new(RdfcContextDocumentLoader.Instance);
    private static readonly ConcurrentDictionary<string, bool> SignedAsWritten = new(StringComparer.Ordinal);

    /// <summary>The cached keys, for tests.</summary>
    internal static ICollection<string> CachedKeys => SignedAsWritten.Keys;

    /// <summary>True when RDFC keeps <paramref name="value"/> in the signed graph (in some form).</summary>
    internal static bool IsBindable([NotNullWhen(true)] string? value)
        => !string.IsNullOrEmpty(value)
           && Uri.IsWellFormedUriString(value, UriKind.Absolute)
           && Uri.TryCreate(value, UriKind.Absolute, out var uri)
           && uri.IsWellFormedOriginalString();

    /// <summary>
    /// True for an id (revocation, replay and budget key) the signature binds exactly as written,
    /// both as a node and as a reference to one.
    /// </summary>
    internal static bool IsCanonical([NotNullWhen(true)] string? value)
        => IsBindable(value)
           && string.Equals(new Uri(value, UriKind.Absolute).AbsoluteUri, value, StringComparison.Ordinal)
           && IsSignedAsWritten(value);

    /// <summary>
    /// True for an invocation target the signature binds as written. Unlike an id it need not equal
    /// <see cref="Uri.AbsoluteUri"/>: a bare authority (<c>https://example.com</c>) is signed as written.
    /// </summary>
    internal static bool IsSignedTarget([NotNullWhen(true)] string? value)
        => IsBindable(value) && IsSignedAsWritten(value);

    private static bool IsSignedAsWritten(string value)
    {
        // The strings come from requests, so the cache may not keep long ones. No key stands for two values:
        // a cached value is an absolute IRI and has a colon, and a hash in hex has none.
        var key = value.Length <= MaxCachedKeyLength
            ? value
            : Convert.ToHexString(SHA256.HashData(MemoryMarshal.AsBytes(value.AsSpan())));
        if (SignedAsWritten.TryGetValue(key, out var cached))
            return cached;

        var answer = string.Equals(SignedForm(value), value, StringComparison.Ordinal);
        if (SignedAsWritten.Count >= MaxCachedAnswers)
            SignedAsWritten.Clear();
        SignedAsWritten[key] = answer;
        return answer;
    }

    /// <summary>The IRI RDFC signs for <paramref name="value"/> as subject and object, or null if those differ or it is refused.</summary>
    private static string? SignedForm(string value)
    {
        try
        {
            // Through zcap's metadata rather than the serializer's reflection defaults, so the probe also
            // runs under native AOT (#154); the element's decoded strings, which are all RDFC sees, are
            // the same either way.
            var document = JsonSerializer.SerializeToElement(new Dictionary<string, object>
            {
                ["@id"] = value,
                [ProbePredicate] = new Dictionary<string, string> { ["@id"] = value },
            }, ZcapJsonOptions.TypeInfo<Dictionary<string, object>>());
            var nquads = Encoding.UTF8.GetString(Probe.CanonicalizeJsonLd(document));
            // Exactly one triple "<s> <p> <o> ." when the IRI survives in both positions.
            var middle = $"> <{ProbePredicate}> <";
            var split = nquads.IndexOf(middle, StringComparison.Ordinal);
            if (nquads.StartsWith('<') && nquads.EndsWith("> .\n", StringComparison.Ordinal) && split > 0 &&
                nquads.IndexOf('\n') == nquads.Length - 1 && !nquads.Contains('\\'))
            {
                var subject = nquads[1..split];
                var obj = nquads[(split + middle.Length)..^4];
                return string.Equals(subject, obj, StringComparison.Ordinal) ? subject : null;
            }
        }
        catch (RdfCanonicalizationException)
        {
            // Refused: no form is signed.
        }

        return null;
    }
}

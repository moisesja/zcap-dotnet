using System.Text;

namespace ZcapLd.Core.Cryptography;

/// <summary>
/// Ties a Data Integrity invocation document's top-level <c>id</c> to its signature (GHSA-g6wg-665g-gvxc).
/// An RDFC-1.0 signature covers the document's statements, not which node its JSON puts at the top: the
/// signed node can move into <c>@included</c>, or a node on a reference cycle can change places with it, and
/// the statements stay the same. The id is the replay nonce, so a captured invocation could be presented
/// again under another one.
/// <para>
/// The id is accepted only when it is the one node no other node refers to. That node follows from the
/// signed statements alone, so a signature admits a single id, whatever the JSON looks like. Reads the
/// canonical N-Quads DataProofs produces and canonicalizes nothing itself.
/// </para>
/// </summary>
internal static class SignedDocumentRoot
{
    internal const string RequirementMessage =
        "must be the only signed node that no other signed node refers to, so that the signature binds it: the " +
        "document needs a property of its own (for example, a type), no second top-level node and no reference " +
        "back to its id";

    /// <summary>
    /// True when <paramref name="id"/> is the only subject in the default graph of
    /// <paramref name="canonicalNQuads"/> that is not the object of another subject's statement.
    /// Statements in named graphs, such as an embedded credential's proof, belong to the node that
    /// names the graph and are not considered.
    /// </summary>
    internal static bool Is(string id, ReadOnlySpan<byte> canonicalNQuads)
    {
        var roots = new HashSet<string>(StringComparer.Ordinal);
        var referenced = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in Encoding.UTF8.GetString(canonicalNQuads).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            // "<s> <p> <o> ." or "<s> <p> <o> <g> .", one space apart. Only a literal contains spaces, and
            // no quote follows its closing one: escaped quotes come before it, and neither a language tag
            // nor an IRI can hold one.
            var subject = line[..line.IndexOf(' ')];
            var objectStart = line.IndexOf(' ', subject.Length + 1) + 1;
            var rest = line[objectStart..^" .".Length];
            var isLiteral = rest[0] == '"';
            if (rest.IndexOf(' ', isLiteral ? rest.LastIndexOf('"') : 0) >= 0)
                continue; // a graph name follows the object

            roots.Add(subject);
            if (!isLiteral && !string.Equals(rest, subject, StringComparison.Ordinal))
                referenced.Add(rest);
        }

        roots.ExceptWith(referenced);
        return roots.Count == 1 && roots.Contains($"<{id}>");
    }
}

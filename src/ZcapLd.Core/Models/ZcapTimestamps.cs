using System.Globalization;
using System.Text.RegularExpressions;

namespace ZcapLd.Core.Models;

/// <summary>
/// Formats and parses the ZCAP-LD timestamp strings <c>created</c> and <c>expires</c>.
/// <para>
/// The models keep each timestamp as the string on the wire, because the signature covers that exact
/// string: writing it back in another form would break the proof.
/// </para>
/// <para>
/// The contexts type these terms as <c>xsd:dateTime</c>, and <see cref="Parse"/> and
/// <see cref="ParseOrNull"/> read that form only (#185): <c>yyyy-MM-ddTHH:mm:ss</c>, an optional fraction
/// of any length, and an optional <c>Z</c> or <c>±hh:mm</c> offset of at most 14 hours. XSD also
/// allows the year 0000, years without four digits, the hour <c>24</c> and instants outside the UTC years
/// 0001 to 9999, which are not read here. Rounding to 100 ns can push the last second of 9999 out of that
/// range.
/// </para>
/// </summary>
public static partial class ZcapTimestamps
{
    /// <summary>
    /// Canonical format used when zcap-dotnet generates a fresh timestamp.
    /// 6-digit microsecond precision aligns with the broader Data Integrity ecosystem.
    /// </summary>
    public const string CanonicalFormat = "yyyy-MM-ddTHH:mm:ss.ffffffZ";

    /// <summary>Completes "The … " in the message for a value that is not read.</summary>
    internal const string RequirementMessage = "must be an xsd:dateTime such as 2027-01-31T00:00:00Z";

    /// <summary>
    /// Formats a DateTime as a canonical ISO-8601 UTC string with microsecond precision.
    /// Local-kind values are first converted to UTC.
    /// </summary>
    public static string Format(DateTime value)
    {
        var utc = value.Kind == DateTimeKind.Utc ? value : value.ToUniversalTime();
        return utc.ToString(CanonicalFormat, CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// The same instant with <see cref="DateTimeKind.Utc"/>, which comparisons of <see cref="DateTime"/> ignore. A
    /// value without a kind is taken as UTC, as every date on a revocation record is. <see cref="DateTime.MaxValue"/>
    /// stays as it is: east of UTC, a conversion to local time stops there, and the way back would end hours earlier.
    /// </summary>
    internal static DateTime AsUtc(DateTime value)
        => value.Kind == DateTimeKind.Unspecified || value == DateTime.MaxValue
            ? DateTime.SpecifyKind(value, DateTimeKind.Utc) : value.ToUniversalTime();

    /// <summary>
    /// Same as <see cref="Format"/> but returns null when the input is null.
    /// </summary>
    public static string? FormatOrNull(DateTime? value) => value.HasValue ? Format(value.Value) : null;

    /// <summary>
    /// Parses an <c>xsd:dateTime</c> into a UTC <see cref="DateTime"/>. A value with an offset is
    /// converted to UTC, and one <em>without</em> an offset is read as UTC, never in the verifier's local
    /// timezone: two verifiers in different zones would otherwise disagree on expiry and freshness by up
    /// to ~26 hours. Digits beyond 100 ns are rounded.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="value"/> is null.</exception>
    /// <exception cref="FormatException">
    /// <paramref name="value"/> is anything else, including a date alone or a time alone. Callers that must
    /// not throw use <see cref="ParseOrNull"/>.
    /// </exception>
    public static DateTime Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return ParseOrNull(value) ?? throw new FormatException($"The timestamp {RequirementMessage}.");
    }

    /// <summary>
    /// Total counterpart of <see cref="Parse"/>: returns null, and never throws, when the input is null or
    /// is not an <c>xsd:dateTime</c>. A null result for a value that is present means "unreadable", not "no
    /// limit", so a caller that enforces the timestamp must refuse it.
    /// </summary>
    public static DateTime? ParseOrNull(string? value)
    {
        // The shape is checked first because DateTimeOffset also reads informal text and completes it from
        // the current date: "23:59:59" meant today at every check, so it never expired (#185).
        if (value is null || !DateTimeShape().IsMatch(value))
            return null;

        return DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, AssumeUtcStyles, out var parsed)
            ? parsed.UtcDateTime
            : null;
    }

    /// <summary>
    /// Treat an offsetless timestamp as UTC (not local) and normalize any present offset to UTC.
    /// </summary>
    private const DateTimeStyles AssumeUtcStyles =
        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal;

    // [0-9] and \z, because \d also matches non-ASCII digits and $ also matches before a final newline. Seconds stop at
    // 59, as in XSD 1.1, so the answer for a leap second never depends on what .NET supports on a host.
    [GeneratedRegex(
        @"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})?\z",
        RegexOptions.CultureInvariant)]
    internal static partial Regex DateTimeShape();
}

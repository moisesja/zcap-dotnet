using FluentAssertions;
using Xunit;
using ZcapLd.Core.Models;

namespace ZcapLd.Core.Tests.Models;

public class ZcapTimestampsTests
{
    [Fact]
    public void Parse_OffsetlessTimestamp_IsTreatedAsUtcNotLocal()
    {
        // An offsetless ISO-8601 timestamp (legal, and emittable by cross-stack signers) must be read
        // as UTC regardless of the verifier's local timezone — otherwise two verifiers in different
        // zones disagree on expiry/freshness by up to ~26 hours.
        var parsed = ZcapTimestamps.Parse("2026-06-15T12:00:00");

        parsed.Kind.Should().Be(DateTimeKind.Utc);
        parsed.Should().Be(new DateTime(2026, 6, 15, 12, 0, 0, DateTimeKind.Utc));
    }

    [Fact]
    public void Parse_WithExplicitOffset_IsConvertedToUtc()
    {
        var parsed = ZcapTimestamps.Parse("2026-06-15T12:00:00-04:00");

        parsed.Should().Be(new DateTime(2026, 6, 15, 16, 0, 0, DateTimeKind.Utc));
    }

    [Fact]
    public void Parse_ZuluTimestamp_RoundTripsToSameInstant()
    {
        ZcapTimestamps.Parse("2026-06-15T12:00:00Z")
            .Should().Be(new DateTime(2026, 6, 15, 12, 0, 0, DateTimeKind.Utc));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-timestamp")]
    [InlineData("2026-13-99")]
    public void ParseOrNull_NullEmptyOrUnparseable_ReturnsNullWithoutThrowing(string? value)
    {
        // ParseOrNull is total: it must never throw on attacker-supplied garbage (callers that read the
        // parsed view rely on this), returning null instead.
        DateTime? result = null;
        var act = () => { result = ZcapTimestamps.ParseOrNull(value); };

        act.Should().NotThrow();
        result.Should().BeNull();
    }

    [Fact]
    public void ParseOrNull_OffsetlessTimestamp_IsTreatedAsUtc()
    {
        ZcapTimestamps.ParseOrNull("2026-06-15T12:00:00")
            .Should().Be(new DateTime(2026, 6, 15, 12, 0, 0, DateTimeKind.Utc));
    }

    // --- only xsd:dateTime is read (#185) ---

    [Theory]
    [InlineData("2099-12-31T10:20:30Z", "2099-12-31T10:20:30.0000000Z")]
    [InlineData("2099-12-31T10:20:30", "2099-12-31T10:20:30.0000000Z")]
    [InlineData("2099-12-31T10:20:30.5", "2099-12-31T10:20:30.5000000Z")]
    [InlineData("2099-12-31T10:20:30.123Z", "2099-12-31T10:20:30.1230000Z")]
    [InlineData("2099-12-31T10:20:30.123456Z", "2099-12-31T10:20:30.1234560Z")]
    [InlineData("2099-12-31T10:20:30.123456749Z", "2099-12-31T10:20:30.1234567Z")]
    [InlineData("2099-12-31T23:59:59.99999999Z", "2100-01-01T00:00:00.0000000Z")]
    [InlineData("2099-12-31T10:20:30-00:00", "2099-12-31T10:20:30.0000000Z")]
    [InlineData("2099-12-31T10:20:30+05:30", "2099-12-31T04:50:30.0000000Z")]
    [InlineData("2099-12-31T10:20:30.25+14:00", "2099-12-30T20:20:30.2500000Z")]
    [InlineData("2099-12-31T10:20:30-14:00", "2100-01-01T00:20:30.0000000Z")]
    [InlineData("2096-02-29T00:00:00Z", "2096-02-29T00:00:00.0000000Z")]
    [InlineData("0001-01-01T00:00:00Z", "0001-01-01T00:00:00.0000000Z")]
    [InlineData("9999-12-31T23:59:59.9999999Z", "9999-12-31T23:59:59.9999999Z")]
    public void Parse_XsdDateTime_IsReadAsThatInstant(string value, string expected)
    {
        ZcapTimestamps.Parse(value).ToString("O").Should().Be(expected);
        ZcapTimestamps.ParseOrNull(value)!.Value.ToString("O").Should().Be(expected);
    }

    [Theory]
    // DateTimeOffset completes these from the current date, so their meaning moved from day to day.
    [InlineData("23:59:59")]
    [InlineData("23:59:59Z")]
    [InlineData("11:59 PM")]
    [InlineData("Dec 31")]
    [InlineData("12-31")]
    // Unambiguous, but not xsd:dateTime.
    [InlineData("2099-12-31")]
    [InlineData("2099-12-31Z")]
    [InlineData("2099-12")]
    [InlineData("2099-12-31 00:00:00Z")]
    [InlineData("2099-12-31T00:00Z")]
    [InlineData("2099-12-31t00:00:00Z")]
    [InlineData("2099-12-31T00:00:00z")]
    [InlineData("2099-12-31T00:00:00,5Z")]
    [InlineData("2099-12-31T00:00:00.Z")]
    [InlineData("2099-12-31T00:00:00+0000")]
    [InlineData("2099-12-31T00:00:00+00")]
    [InlineData("2099-12-31T00:00:00+0:00")]
    [InlineData("2099-1-1T00:00:00Z")]
    [InlineData("12/31/2099")]
    [InlineData("Thursday, 31 December 2099")]
    [InlineData("Thu, 31 Dec 2099 00:00:00 GMT")]
    // Anything before or after the value.
    [InlineData(" 2099-12-31T00:00:00Z")]
    [InlineData("2099-12-31T00:00:00Z ")]
    [InlineData("2099-12-31T00:00:00 Z")]
    [InlineData("2099-12-31T00:00:00Z\n")]
    [InlineData("2099-12-31T00:00:00\n")]
    [InlineData("2099-12-31T00:00:00Z\0")]
    [InlineData("2099-12-31T00:00:00Zjunk")]
    // Digits that are not ASCII.
    [InlineData("\u0662\u0660\u0669\u0669-12-31T00:00:00Z")]
    [InlineData("\uff12099-12-31T00:00:00Z")]
    // Out of range.
    [InlineData("2099-02-29T00:00:00Z")]
    [InlineData("2099-13-01T00:00:00Z")]
    [InlineData("2099-12-31T23:60:00Z")]
    [InlineData("2099-12-31T00:00:00+14:01")]
    [InlineData("2099-12-31T00:00:00+13:60")]
    // Leap seconds, one of them real. XSD 1.1 has none.
    [InlineData("2099-12-31T00:00:60Z")]
    [InlineData("2099-12-31T00:00:61Z")]
    [InlineData("2016-12-31T23:59:60Z")]
    [InlineData("2016-12-31T23:59:60")]
    [InlineData("2016-12-31T23:59:60.5Z")]
    [InlineData("2017-01-01T00:59:60+01:00")]
    [InlineData("2016-12-31T23:59:61Z")]
    [InlineData("0001-01-01T00:00:00+14:00")]
    [InlineData("9999-12-31T23:59:59-14:00")]
    // XSD allows these; DateTime cannot hold the years, and the hour 24 has never been read.
    [InlineData("0000-01-01T00:00:00Z")]
    [InlineData("-2099-12-31T00:00:00Z")]
    [InlineData("12099-12-31T00:00:00Z")]
    [InlineData("2099-12-31T24:00:00Z")]
    [InlineData("")]
    public void Parse_AnythingElse_IsRefused(string value)
    {
        ZcapTimestamps.ParseOrNull(value).Should().BeNull();
        FluentActions.Invoking(() => ZcapTimestamps.Parse(value)).Should().Throw<FormatException>()
            .WithMessage("The timestamp must be an xsd:dateTime*");
    }

    [Theory]
    [InlineData("2016-12-31T23:59:59Z", true)]
    [InlineData("2016-12-31T23:59:60Z", false)]
    [InlineData("2016-12-31T23:59:60.5Z", false)]
    [InlineData("2016-12-31T23:59:61Z", false)]
    [InlineData("2099-12-31T00:00:99Z", false)]
    public void TheForm_HasNoLeapSecond(string value, bool expected)
        // Asked directly: where .NET refuses second 60 itself, a test of Parse passes without this rule.
        => ZcapTimestamps.DateTimeShape().IsMatch(value).Should().Be(expected);

    [Fact]
    public void Parse_Null_ThrowsArgumentNullException()
        => FluentActions.Invoking(() => ZcapTimestamps.Parse(null!)).Should().Throw<ArgumentNullException>();

    [Fact]
    public void Format_AlwaysWritesAValueThatIsRead()
    {
        foreach (var value in new[]
                 {
                     DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc),
                     DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc), DateTime.UtcNow, DateTime.Now,
                 })
            ZcapTimestamps.Parse(ZcapTimestamps.Format(value))
                .Should().BeCloseTo(value.ToUniversalTime(), TimeSpan.FromMicroseconds(1));
    }
}

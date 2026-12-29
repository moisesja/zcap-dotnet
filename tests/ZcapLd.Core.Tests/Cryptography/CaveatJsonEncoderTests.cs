using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using FluentAssertions;
using Xunit;
using ZcapLd.Core.Cryptography;

namespace ZcapLd.Core.Tests.Cryptography;

/// <summary>
/// Issue #186 — caveats are written with <see cref="CaveatJsonEncoder"/>. It must always give the bytes of the encoder it
/// wraps. While a caveat is signed it must also refuse exactly the ill-formed text, and while two caveats are compared it
/// must report enough to tell any two texts apart without throwing.
/// </summary>
public class CaveatJsonEncoderTests
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    private static byte[] Write(JavaScriptEncoder encoder, Action<Utf8JsonWriter> write)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = encoder }))
            write(writer);
        return buffer.WrittenSpan.ToArray();
    }

    private static byte[] Refuse(Action<Utf8JsonWriter> write)
        => CaveatJsonEncoder.Refusing(() => Write(CaveatJsonEncoder.Instance, write));

    private static byte[] Record(Action<Utf8JsonWriter> write, out CaveatJsonEncoder.Operation operation)
        => CaveatJsonEncoder.Recording(() => Write(CaveatJsonEncoder.Instance, write), out operation);

    private static bool SameBytes(Action<Utf8JsonWriter> write)
        => Refuse(write).AsSpan().SequenceEqual(Write(JavaScriptEncoder.UnsafeRelaxedJsonEscaping, write));

    // What a verifier gets: the bytes of the wrapped encoder for every text, in a comparison and outside of one.
    private static bool ReplacesLikeTheWrappedEncoder(Action<Utf8JsonWriter> write, bool wellFormed)
    {
        var expected = Write(JavaScriptEncoder.UnsafeRelaxedJsonEscaping, write);
        return Record(write, out var operation).AsSpan().SequenceEqual(expected) && operation.SawIllFormedText == !wellFormed
               && Write(CaveatJsonEncoder.Instance, write).AsSpan().SequenceEqual(expected);
    }

    [Fact(DisplayName = "Every Unicode scalar is written with the same bytes, as a name and a value, from UTF-16 and UTF-8")]
    public void EveryScalar_SameBytes()
    {
        const int block = 64;
        var different = new List<string>();
        for (var start = 0; start <= 0x10FFFF; start += block)
        {
            var text = new StringBuilder();
            for (var scalar = start; scalar < start + block; scalar++)
            {
                if (Rune.IsValid(scalar))
                    text.Append(new Rune(scalar).ToString());
            }

            var utf16 = text.ToString();
            var utf8 = StrictUtf8.GetBytes(utf16);
            if (!SameBytes(writer =>
                {
                    writer.WriteStartObject();
                    writer.WriteString(utf16, utf16);
                    writer.WriteString(utf8, utf8);
                    writer.WriteEndObject();
                }))
                different.Add($"U+{start:X4}");
        }

        different.Should().BeEmpty();
    }

    [Fact(DisplayName = "Random text: well-formed text keeps its bytes, ill-formed text is refused, however it is segmented")]
    public void RandomText_RefusesExactlyIllFormedText()
    {
        var random = new Random(186);
        int refused = 0, written = 0;
        for (var i = 0; i < 20_000; i++)
        {
            var text = RandomText(random, allowIllFormed: i % 2 == 0);
            var cuts = RandomCuts(random, text.Length);
            var wellFormed = IsWellFormed(text);
            foreach (var write in new Action<Utf8JsonWriter>[] { w => w.WriteStringValue(text), w => WriteName(w, text), w => WriteSegments(w, text, cuts) })
            {
                ReplacesLikeTheWrappedEncoder(write, wellFormed).Should().BeTrue("case {0}", i);
                if (wellFormed)
                {
                    SameBytes(write).Should().BeTrue("case {0} is well formed", i);
                    written++;
                }
                else
                {
                    FluentActions.Invoking(() => Refuse(write))
                        .Should().Throw<IllFormedTextException>("case {0} is ill formed", i);
                    refused++;
                }
            }
        }

        refused.Should().BeGreaterThan(5_000);
        written.Should().BeGreaterThan(5_000);
    }

    [Fact(DisplayName = "A valid character split between segments is written; part of one at the end is refused")]
    public void CharacterSplitAcrossSegments()
    {
        SameBytes(writer => WriteSegments(writer, "a\ud83d\ude00b", new[] { 2 })).Should().BeTrue();
        SameBytes(writer => WriteSegments(writer, "a\ud83d\ude00b"u8.ToArray(), new[] { 2, 3, 4 })).Should().BeTrue();

        FluentActions.Invoking(() => Refuse(writer => WriteSegments(writer, "a\ud83d", new[] { 1 })))
            .Should().Throw<IllFormedTextException>();
        FluentActions.Invoking(() => Refuse(writer => WriteSegments(writer, [(byte)'a', 0xF0, 0x9F, 0x98], new[] { 1, 2, 3 })))
            .Should().Throw<IllFormedTextException>();
    }

    [Fact(DisplayName = "Random bytes: valid UTF-8 keeps its bytes, invalid UTF-8 is refused, however it is segmented")]
    public void RandomBytes_RefusesExactlyInvalidUtf8()
    {
        var random = new Random(1862);
        int refused = 0, written = 0;
        for (var i = 0; i < 20_000; i++)
        {
            var text = RandomUtf8(random, damaged: i % 2 == 0);
            var cuts = RandomCuts(random, text.Length);
            var valid = IsValidUtf8(text);
            foreach (var write in new Action<Utf8JsonWriter>[] { w => w.WriteStringValue(text), w => WriteName(w, text), w => WriteSegments(w, text, cuts) })
            {
                ReplacesLikeTheWrappedEncoder(write, valid).Should().BeTrue("case {0}", i);
                if (valid)
                {
                    SameBytes(write).Should().BeTrue("case {0} is valid", i);
                    written++;
                }
                else
                {
                    FluentActions.Invoking(() => Refuse(write))
                        .Should().Throw<IllFormedTextException>("case {0} is invalid", i);
                    refused++;
                }
            }
        }

        refused.Should().BeGreaterThan(5_000);
        written.Should().BeGreaterThan(5_000);
    }

    [Fact(DisplayName = "The bytes and the report together identify the text, whole or in segments, from UTF-16 and UTF-8")]
    public void Recording_KeepsEveryTextApart()
    {
        // Half pairs, a real U+FFFD, a noncharacter that must be escaped, and text that needs nothing.
        string[] units = ["\ud83d", "\ud83e", "\ude00", "\ufffd", "\uffff", "a"];
        byte[][] bytes = [[0xF0], [0x9F], [0x98], [0x80], [0xED], [0xA0], [0xEF, 0xBF, 0xBD], [(byte)'a']];

        var ways = 0;
        foreach (var cuts in new int[]?[] { null, [], [1], [2], [1, 2], [1, 2, 3], [0, 1, 1, 4] })
        {
            ways++;
            AssertTellsApart(Words(units, 4).Select(word => string.Concat(word)).ToList(),
                (writer, text) => { if (cuts is null) WriteName(writer, text); else WriteSegments(writer, text, Within(cuts, text.Length)); });
            AssertTellsApart(Words(bytes, 4).Select(word => word.SelectMany(part => part).ToArray()).ToList(),
                (writer, text) => { if (cuts is null) WriteName(writer, text); else WriteSegments(writer, text, Within(cuts, text.Length)); });
        }

        ways.Should().Be(7);

        // Two values that a converter serializes on their own: the results hold a real U+FFFD, so a half pair and a U+FFFD
        // that change places give the same bytes.
        AssertTellsApart(Words(units, 2).ToList(), (writer, word) =>
        {
            writer.WriteStartArray();
            foreach (var text in word)
                writer.WriteStringValue(ReadString(Write(CaveatJsonEncoder.Instance, nested => nested.WriteStringValue(text))));
            writer.WriteEndArray();
        });

        static int[] Within(int[] cuts, int length) => cuts.Where(cut => cut <= length).ToArray();

        static IEnumerable<T[]> Words<T>(T[] alphabet, int maxLength)
            => maxLength == 0 ? [[]] : Words(alphabet, maxLength - 1).SelectMany(word => alphabet.Select(letter => (T[])[.. word, letter]));
    }

    [Fact(DisplayName = "UTF-8 is reported exactly when decoding it gives a U+FFFD")]
    public void Recording_ScansUtf8WithoutDecodingIt()
    {
        int reported = 0, clean = 0;
        void Check(ReadOnlySpan<byte> text)
        {
            var operation = new CaveatJsonEncoder.Operation(refuse: false);
            operation.OnText(text);
            var expected = Encoding.UTF8.GetString(text).Contains('\ufffd');
            var agrees = expected
                ? operation.Replaced.Count == 1 && operation.Replaced[0] == Convert.ToHexString(text)
                : operation.Replaced.Count == 0;
            if (!agrees)
                Assert.Fail($"{Convert.ToHexString(text)}: expected {expected}");
            _ = expected ? reported++ : clean++;
        }

        // Every sequence of up to two bytes, every one of three that starts like a three-byte character, and U+FFFD's
        // neighbours.
        Span<byte> bytes = stackalloc byte[3];
        Check([]);
        for (var i = 0; i < 0x10000; i++)
        {
            (bytes[0], bytes[1]) = ((byte)(i >> 8), (byte)i);
            Check(bytes[..1]);
            Check(bytes[..2]);
            for (var lead = 0xE0; lead <= 0xEF; lead++)
            {
                (bytes[0], bytes[1], bytes[2]) = ((byte)lead, (byte)(i >> 8), (byte)i);
                Check(bytes);
            }
        }

        // Longer texts, so that the vectorized paths run, with the interesting bytes anywhere.
        var random = new Random(1865);
        for (var i = 0; i < 20_000; i++)
        {
            var text = RandomUtf8(random, damaged: i % 2 == 0);
            Check(text);
            Check([.. Encoding.ASCII.GetBytes(new string('x', random.Next(100))), .. text]);
        }

        reported.Should().BeGreaterThan(50_000);
        clean.Should().BeGreaterThan(50_000);
    }

    [Fact(DisplayName = "UTF-16 is reported exactly when reading it by character gives a U+FFFD")]
    public void Recording_ScansUtf16WithoutCopyingIt()
    {
        int reported = 0, clean = 0;
        void Check(ReadOnlySpan<char> text)
        {
            var operation = new CaveatJsonEncoder.Operation(refuse: false);
            operation.OnText(text);
            var expected = false;
            foreach (var rune in text.EnumerateRunes())
                expected |= rune == Rune.ReplacementChar;
            var agrees = expected
                ? operation.Replaced.Count == 1 && operation.Replaced[0] == text.ToString()
                : operation.Replaced.Count == 0;
            if (!agrees)
                Assert.Fail($"{Convert.ToHexString(MemoryMarshal.AsBytes(text))}: expected {expected}");
            _ = expected ? reported++ : clean++;
        }

        // Every text of up to four of these: both ends of both surrogate ranges, their neighbours, and U+FFFD's.
        const string Units = "a\ud7ff\ud800\udbff\udc00\udfff\ue000\ufffc\ufffd\ufffe";
        Span<char> units = stackalloc char[4];
        Check([]);
        for (var length = 1; length <= units.Length; length++)
            for (var i = 0; i < (int)Math.Pow(Units.Length, length); i++)
            {
                for (int at = 0, rest = i; at < length; at++, rest /= Units.Length)
                    units[at] = Units[rest % Units.Length];
                Check(units[..length]);
            }

        // Longer texts, so that the vectorized paths run, with at most one of them anywhere.
        var random = new Random(1866);
        for (var i = 0; i < 20_000; i++)
        {
            var text = string.Concat(Enumerable.Repeat(i % 2 == 0 ? "x" : "😀", random.Next(1, 80))).ToCharArray();
            Check(text);
            text[random.Next(text.Length)] = Units[random.Next(Units.Length)];
            Check(text);
        }

        reported.Should().BeGreaterThan(20_000);
        clean.Should().BeGreaterThan(20_000);
    }

    private static void AssertTellsApart<T>(List<T> texts, Action<Utf8JsonWriter, T> write)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var bytes = new HashSet<string>(StringComparer.Ordinal);
        foreach (var text in texts)
        {
            var json = Convert.ToHexString(Record(writer => write(writer, text), out var operation));
            Record(writer => write(writer, text), out var again);
            again.Replaced.Should().Equal(operation.Replaced, "the same text gives the same report");
            // Hexadecimal, because a set of ill-formed strings must not depend on how they are printed or joined.
            seen.Add(json + "|" + string.Join("|", operation.Replaced.Select(item => Convert.ToHexString(MemoryMarshal.AsBytes(item.AsSpan())))));
            bytes.Add(json);
        }

        seen.Should().HaveCount(texts.Count);
        bytes.Count.Should().BeLessThan(texts.Count, "control: the bytes alone do not identify the text");
    }

    [Fact(DisplayName = "A request ends with its operation, also after a refusal, and does not reach one inside it")]
    public void Request_BelongsToItsOperation()
    {
        static byte[] IllFormed() => Write(CaveatJsonEncoder.Instance, w => w.WriteStringValue("\ud800"));
        var replaced = IllFormed();

        CaveatJsonEncoder.Refusing(() =>
        {
            CaveatJsonEncoder.Recording(IllFormed, out var inner).Should().Equal(replaced);
            inner.SawIllFormedText.Should().BeTrue();
            CaveatJsonEncoder.Outside(IllFormed).Should().Equal(replaced);
            FluentActions.Invoking(IllFormed).Should().Throw<IllFormedTextException>("the outer operation goes on");
            return true;
        });
        IllFormed().Should().Equal(replaced);

        CaveatJsonEncoder.Recording(() => CaveatJsonEncoder.Outside(IllFormed), out var outer);
        outer.SawIllFormedText.Should().BeFalse("it is not part of what is compared");
        outer.Replaced.Should().BeEmpty();

        FluentActions.Invoking(() => CaveatJsonEncoder.Refusing(IllFormed)).Should().Throw<IllFormedTextException>();
        IllFormed().Should().Equal(replaced);
    }

    [Fact(DisplayName = "A thread that outlives the operation it was started in is not bound by it")]
    public void Request_DoesNotOutliveItsOperation()
    {
        static byte[] IllFormed() => Write(CaveatJsonEncoder.Instance, w =>
        {
            w.WriteStartArray();
            w.WriteStringValue("\ud800");
            w.WriteStringValue([0x80]);
            w.WriteEndArray();
        });

        // The thread takes over the operation of the moment it starts.
        static byte[]? OnThreadStartedIn(Func<Func<bool>, bool> operation)
        {
            using var operationEnded = new ManualResetEventSlim();
            byte[]? written = null;
            var thread = new Thread(() =>
            {
                operationEnded.Wait();
                try
                {
                    written = IllFormed();
                }
                catch (IllFormedTextException)
                {
                    // Leaves null.
                }
            });
            operation(() => { thread.Start(); return true; });
            operationEnded.Set();
            thread.Join();
            return written;
        }

        OnThreadStartedIn(CaveatJsonEncoder.Refusing).Should().Equal(IllFormed());

        CaveatJsonEncoder.Operation? recorded = null;
        OnThreadStartedIn(start =>
        {
            CaveatJsonEncoder.Recording(() => { start(); return []; }, out recorded);
            return true;
        }).Should().Equal(IllFormed());
        recorded!.SawIllFormedText.Should().BeFalse();
        recorded.Replaced.Should().BeEmpty();
    }

    [Fact(DisplayName = "The members that a writer does not use give what the wrapped encoder gives")]
    public void OtherMembers_MatchTheWrappedEncoder()
    {
        var (encoder, wrapped) = (CaveatJsonEncoder.Instance, JavaScriptEncoder.UnsafeRelaxedJsonEscaping);
        encoder.MaxOutputCharactersPerInputCharacter.Should().Be(wrapped.MaxOutputCharactersPerInputCharacter);

        // A converter can call Encode(string) on the encoder of its options, which uses TryEncodeUnicodeScalar.
        encoder.Encode("q\"b\\\u00e9\uffff<\n\ud83d\ude00").Should().Be(wrapped.Encode("q\"b\\\u00e9\uffff<\n\ud83d\ude00"));
        for (var scalar = 0; scalar <= 0x10FFFF; scalar++)
        {
            if (!Rune.IsValid(scalar))
                continue;
            var text = new Rune(scalar).ToString();
            (encoder.WillEncode(scalar) == wrapped.WillEncode(scalar) && encoder.Encode(text) == wrapped.Encode(text))
                .Should().BeTrue("U+{0:X4}", scalar);
        }
    }

    private static string ReadString(byte[] json) => JsonDocument.Parse(json).RootElement.GetString()!;

    private static int[] RandomCuts(Random random, int length)
        => Enumerable.Range(0, random.Next(4)).Select(_ => random.Next(length + 1)).Order().ToArray();

    private static byte[] RandomUtf8(Random random, bool damaged)
    {
        var utf8 = StrictUtf8.GetBytes(RandomText(random, allowIllFormed: false));
        if (!damaged || utf8.Length == 0)
            return utf8;
        switch (random.Next(3))
        {
            case 0: return utf8[..random.Next(utf8.Length)];
            case 1: utf8[random.Next(utf8.Length)] = (byte)random.Next(0x80, 0x100); return utf8;
            default:
                byte[][] invalid = [[0x80], [0xC0, 0xAF], [0xE0, 0x80, 0xAF], [0xED, 0xA0, 0x80], [0xE2, 0x82], [0xF0, 0x9F, 0x98], [0xF4, 0x90, 0x80, 0x80], [0xFF]];
                var position = random.Next(utf8.Length + 1);
                return [.. utf8[..position], .. invalid[random.Next(invalid.Length)], .. utf8[position..]];
        }
    }

    private static bool IsValidUtf8(byte[] text)
    {
        try
        {
            StrictUtf8.GetCharCount(text);
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    private static void WriteName(Utf8JsonWriter writer, byte[] name)
    {
        writer.WriteStartObject();
        writer.WriteNull(name);
        writer.WriteEndObject();
    }

    private static void WriteSegments(Utf8JsonWriter writer, byte[] text, int[] cuts)
    {
        var position = 0;
        foreach (var cut in cuts)
        {
            writer.WriteStringValueSegment(text.AsSpan(position, cut - position), isFinalSegment: false);
            position = cut;
        }

        writer.WriteStringValueSegment(text.AsSpan(position), isFinalSegment: true);
    }

    private static void WriteName(Utf8JsonWriter writer, string name)
    {
        writer.WriteStartObject();
        writer.WriteNull(name);
        writer.WriteEndObject();
    }

    private static void WriteSegments(Utf8JsonWriter writer, string text, int[] cuts)
    {
        var position = 0;
        foreach (var cut in cuts)
        {
            writer.WriteStringValueSegment(text.AsSpan(position, cut - position), isFinalSegment: false);
            position = cut;
        }

        writer.WriteStringValueSegment(text.AsSpan(position), isFinalSegment: true);
    }

    // An oracle that shares no code with the encoder.
    private static bool IsWellFormed(string text)
    {
        try
        {
            StrictUtf8.GetByteCount(text);
            return true;
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }

    private static string RandomText(Random random, bool allowIllFormed)
    {
        const string special = "\"\\<>&+'\n\u2028\ufffd\u007f\uffffx80";
        var length = random.Next(5) == 0 ? random.Next(1500) : random.Next(40);
        var text = new StringBuilder();
        for (var i = 0; i < length; i++)
        {
            switch (random.Next(allowIllFormed ? 60 : 5))
            {
                case 0: text.Append(special[random.Next(special.Length)]); break;
                case 1: text.Append(char.ConvertFromUtf32(random.Next(0x10000, 0x110000))); break;
                case 2: text.Append((char)random.Next(0xD800)); break;
                case 3 when allowIllFormed: text.Append((char)random.Next(0xD800, 0xE000)); break;
                default: text.Append((char)random.Next(0x20, 0x7F)); break;
            }
        }

        return text.ToString();
    }
}

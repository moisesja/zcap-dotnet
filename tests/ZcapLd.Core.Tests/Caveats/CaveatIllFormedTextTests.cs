using System.Collections.Concurrent;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using FluentAssertions;
using Xunit;
using ZcapLd.Core.Cryptography;
using ZcapLd.Core.Exceptions;
using ZcapLd.Core.Models;
using ZcapLd.Core.Services;
using ZcapLd.Core.Tests.Helpers;

namespace ZcapLd.Core.Tests.Caveats;

/// <summary>
/// Issue #186 — text with an unpaired UTF-16 surrogate or invalid UTF-8 has no JSON form, and the serializer wrote U+FFFD
/// in its place, so a caveat was signed with a value the application never supplied. Issuing must refuse it for every
/// shape a caveat class can have. A comparison must not call two different values equal, and it must give an answer,
/// because a fault there hides a later denial. Expected wire values are compared as bytes: decoding an invalid byte
/// gives the same U+FFFD that these tests look for.
/// </summary>
public partial class CaveatIllFormedTextTests
{
    // ─── One caveat class per shape ───────────────────────────────────────────

    public sealed class Str : Caveat
    {
        public override string Type => "Str";
        [JsonPropertyName("v")] public string? V { get; init; }
    }

    public sealed class Arr : Caveat
    {
        public override string Type => "Arr";
        [JsonPropertyName("v")] public string[]? V { get; init; }
    }

    public sealed class Inner
    {
        [JsonPropertyName("s")] public List<string>? S { get; init; }
    }

    public sealed class Nest : Caveat
    {
        public override string Type => "Nest";
        [JsonPropertyName("v")] public Inner? V { get; init; }
    }

    public sealed class Dic : Caveat
    {
        public override string Type => "Dic";
        [JsonPropertyName("v")] public Dictionary<string, string>? V { get; init; }
    }

    public sealed class Chr : Caveat
    {
        public override string Type => "Chr";
        [JsonPropertyName("v")] public char V { get; init; }
    }

    public sealed class Nod : Caveat
    {
        public override string Type => "Nod";
        [JsonPropertyName("v")] public JsonNode? V { get; init; }
    }

    public sealed class Obj : Caveat
    {
        public override string Type => "Obj";
        [JsonPropertyName("v")] public object? V { get; init; }
    }

    public sealed class Link : Caveat
    {
        public override string Type => "Link";
        [JsonPropertyName("v")] public Uri? V { get; init; }
    }

    /// <summary>A member converter, which options-level converters would never see.</summary>
    public sealed class WholeStringConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) => writer.WriteStringValue(value);
    }

    /// <summary>Writes one UTF-16 unit per segment, so a valid pair is split between two calls.</summary>
    public sealed class SegmentConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        {
            for (var i = 0; i < value.Length; i++)
                writer.WriteStringValueSegment(value.AsSpan(i, 1), isFinalSegment: i == value.Length - 1);
        }
    }

    public sealed class Converted : Caveat
    {
        public override string Type => "Converted";
        [JsonPropertyName("v"), JsonConverter(typeof(WholeStringConverter))] public string? V { get; init; }
    }

    public sealed class Segmented : Caveat
    {
        public override string Type => "Segmented";
        [JsonPropertyName("v"), JsonConverter(typeof(SegmentConverter))] public string? V { get; init; }
    }

    public sealed class Elm : Caveat
    {
        public override string Type => "Elm";
        [JsonPropertyName("v")] public JsonElement V { get; init; }
    }

    /// <summary>Hands the writer UTF-8 bytes: whole, as a member name, or one byte per segment.</summary>
    public abstract class Utf8Converter : JsonConverter<byte[]>
    {
        public override byte[]? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.String)
                return Encoding.UTF8.GetBytes(reader.GetString()!);
            reader.Read();
            var name = Encoding.UTF8.GetBytes(reader.GetString()!);
            reader.Skip();
            reader.Read();
            return name;
        }
    }

    public sealed class Utf8ValueConverter : Utf8Converter
    {
        public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options) => writer.WriteStringValue(value);
    }

    public sealed class Utf8NameConverter : Utf8Converter
    {
        public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options)
        {
            writer.WriteStartObject();
            writer.WriteNumber(value, 1);
            writer.WriteEndObject();
        }
    }

    public sealed class Utf8SegmentConverter : Utf8Converter
    {
        public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options)
        {
            for (var i = 0; i < value.Length; i++)
                writer.WriteStringValueSegment(value.AsSpan(i, 1), isFinalSegment: i == value.Length - 1);
        }
    }

    public sealed class Utf8Value : Caveat
    {
        public override string Type => "Utf8Value";
        [JsonPropertyName("v"), JsonConverter(typeof(Utf8ValueConverter))] public byte[]? V { get; init; }
    }

    public sealed class Utf8Name : Caveat
    {
        public override string Type => "Utf8Name";
        [JsonPropertyName("v"), JsonConverter(typeof(Utf8NameConverter))] public byte[]? V { get; init; }
    }

    public sealed class Utf8Segments : Caveat
    {
        public override string Type => "Utf8Segments";
        [JsonPropertyName("v"), JsonConverter(typeof(Utf8SegmentConverter))] public byte[]? V { get; init; }
    }

    /// <summary>Serializes the value on its own through the options it is given, then writes the result.</summary>
    public sealed class DetourConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
            => JsonSerializer.SerializeToElement(value, options.GetTypeInfo(typeof(string))).WriteTo(writer);
    }

    public sealed class Detour : Caveat
    {
        public override string Type => "Detour";
        [JsonPropertyName("v"), JsonConverter(typeof(DetourConverter))] public string? V { get; init; }
    }

    /// <summary>Serializes the text through the options, and an element that was read back without them.</summary>
    public sealed class TwoPathsConverter : JsonConverter<object>
    {
        public override object? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => JsonElement.ParseValue(ref reader);

        public override void Write(Utf8JsonWriter writer, object value, JsonSerializerOptions options)
            => (value as JsonElement? ?? JsonSerializer.SerializeToElement(value, options.GetTypeInfo(typeof(string)))).WriteTo(writer);
    }

    public sealed class TwoPaths : Caveat
    {
        public override string Type => "TwoPaths";
        [JsonPropertyName("v"), JsonConverter(typeof(TwoPathsConverter))] public object? V { get; init; }
    }

    /// <summary>Does its work on a thread of its own. Waiting for a task could run it on the calling thread instead.</summary>
    public sealed class OtherThreadConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        {
            JsonElement element = default;
            Exception? failure = null;
            var thread = new Thread(() =>
            {
                try
                {
                    element = JsonSerializer.SerializeToElement(value, options.GetTypeInfo(typeof(string)));
                }
                catch (JsonException ex)
                {
                    failure = ex;
                }
            });
            thread.Start();
            thread.Join();
            if (failure is not null)
                ExceptionDispatchInfo.Throw(failure);
            element.WriteTo(writer);
        }
    }

    public sealed class OtherThread : Caveat
    {
        public override string Type => "OtherThread";
        [JsonPropertyName("v"), JsonConverter(typeof(OtherThreadConverter))] public string? V { get; init; }
    }

    /// <summary>The value is stored whole; the getter cuts it to three UTF-16 units, which can split a pair.</summary>
    public sealed class CutWhenWritten : Caveat
    {
        private readonly string? _v;
        public override string Type => "CutWhenWritten";
        [JsonPropertyName("v")] public string? V { get => _v is { Length: > 3 } ? _v[..3] : _v; init => _v = value; }
    }

    /// <summary>The setter cuts the value to three UTF-16 units, so valid signed text can lose half a pair when read.</summary>
    public sealed class CutWhenRead : Caveat
    {
        private readonly string? _v;
        public override string Type => "Cut";
        [JsonPropertyName("v")] public string? V { get => _v; init => _v = value is { Length: > 3 } ? value[..3] : value; }
        [JsonPropertyName("n")] public int N { get; init; }
    }

    public sealed class HalfPairReadingConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => reader.GetString()!.Replace('\ufffd', '\ud83d');

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) => writer.WriteStringValue(value);
    }

    /// <summary>Writes the text as it is and reads U+FFFD back as half a pair, which the serializer writes as U+FFFD.</summary>
    public sealed class HalfPairWhenReadBack : Caveat
    {
        public override string Type => "HalfPairWhenReadBack";
        [JsonPropertyName("v"), JsonConverter(typeof(HalfPairReadingConverter))] public string? V { get; init; }
    }

    /// <summary>Cuts the text when it reads it, and writes it through a copy of the first options it was ever given.</summary>
    public sealed class CutAndCacheOptionsConverter : JsonConverter<string>
    {
        private static JsonSerializerOptions? _cached;

        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => reader.GetString() is { Length: > 3 } text ? text[..3] : reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
            => JsonSerializer.SerializeToElement(value, (_cached ??= new JsonSerializerOptions(options)).GetTypeInfo(typeof(string))).WriteTo(writer);
    }

    public sealed class CutWithCachedOptions : Caveat
    {
        public override string Type => "Cut";
        [JsonPropertyName("v"), JsonConverter(typeof(CutAndCacheOptionsConverter))] public string? V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }
    }

    /// <summary>Cuts the text when it reads it, and serializes the result with the options it is given.</summary>
    public sealed class CutAndSerializeConverter : JsonConverter<JsonElement>
    {
        public override JsonElement Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => JsonSerializer.SerializeToElement(reader.GetString() is { Length: > 3 } text ? text[..3] : reader.GetString()!, options.GetTypeInfo(typeof(string)));

        public override void Write(Utf8JsonWriter writer, JsonElement value, JsonSerializerOptions options) => value.WriteTo(writer);
    }

    public sealed class CutIntoAnElement : Caveat
    {
        public override string Type => "Cut";
        [JsonPropertyName("v"), JsonConverter(typeof(CutAndSerializeConverter))] public JsonElement V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }
    }

    /// <summary>Reads the text into two dictionary keys that end in different half pairs.</summary>
    public sealed class CutIntoKeysConverter : JsonConverter<Dictionary<string, int>>
    {
        public override Dictionary<string, int>? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => new() { [reader.GetString()![..3]] = 1, ["eu\ud83e"] = 1 };

        public override void Write(Utf8JsonWriter writer, Dictionary<string, int> value, JsonSerializerOptions options)
        {
            writer.WriteStartObject();
            foreach (var (name, number) in value)
                writer.WriteNumber(name, number);
            writer.WriteEndObject();
        }
    }

    public sealed class CutIntoKeys : Caveat
    {
        public override string Type => "Cut";
        [JsonPropertyName("v"), JsonConverter(typeof(CutIntoKeysConverter))] public Dictionary<string, int>? V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }
    }

    /// <summary>Cuts the text when it reads it, and refuses to write more than it allows.</summary>
    public sealed class CutAndCheckConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => reader.GetString() is { Length: > 3 } text ? text[..3] : reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        {
            var element = JsonSerializer.SerializeToElement(value, options.GetTypeInfo(typeof(string)));
            if (element.GetString()!.Length > 3)
                throw new JsonException("at most 3 characters");
            element.WriteTo(writer);
        }
    }

    public sealed class CutAndChecked : Caveat
    {
        public override string Type => "Cut";
        [JsonPropertyName("v"), JsonConverter(typeof(CutAndCheckConverter))] public string? V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }
    }

    /// <summary>
    /// Cuts the text when it reads it, and serializes it on a background thread of its own. The thread starts at the first
    /// use and keeps the ExecutionContext of that moment.
    /// </summary>
    public sealed class CutOnOwnThreadConverter : JsonConverter<string>
    {
        private static readonly Lazy<BlockingCollection<Action>> Work = new(() =>
        {
            var work = new BlockingCollection<Action>();
            new Thread(() => { foreach (var action in work.GetConsumingEnumerable()) action(); }) { IsBackground = true }.Start();
            return work;
        });

        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => reader.GetString() is { Length: > 3 } text ? text[..3] : reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        {
            var result = new TaskCompletionSource<JsonElement>();
            Work.Value.Add(() =>
            {
                try
                {
                    result.SetResult(JsonSerializer.SerializeToElement(value, options.GetTypeInfo(typeof(string))));
                }
                catch (JsonException ex)
                {
                    result.SetException(ex);
                }
            });
            result.Task.GetAwaiter().GetResult().WriteTo(writer);
        }
    }

    public sealed class CutOnOwnThread : Caveat
    {
        public override string Type => "Cut";
        [JsonPropertyName("v"), JsonConverter(typeof(CutOnOwnThreadConverter))] public string? V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }
    }

    /// <summary>Cuts the text when it reads it, and keeps the options it is given for the caveat class.</summary>
    public sealed class CutAndShareOptionsConverter : JsonConverter<string>
    {
        private static JsonSerializerOptions? _shared;

        public static byte[] Serialize(string? value) => JsonSerializer.SerializeToUtf8Bytes(value, _shared!.GetTypeInfo(typeof(string)));

        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            _shared ??= options;
            return reader.GetString() is { Length: > 3 } text ? text[..3] : reader.GetString();
        }

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) => writer.WriteStringValue(value);
    }

    /// <summary>Serializes its value in <see cref="Validate"/> and in a rule of its own.</summary>
    public sealed class CutWithOwnRule : Caveat
    {
        public override string Type => "Cut";
        [JsonPropertyName("v"), JsonConverter(typeof(CutAndShareOptionsConverter))] public string? V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }

        public override void Validate()
        {
            if (CutAndShareOptionsConverter.Serialize(V).Length > 100)
                throw new ArgumentException("too large");
        }

        public override bool IsAttenuationOf(Caveat parent)
            => parent is CutWithOwnRule other && N <= other.N
               && CutAndShareOptionsConverter.Serialize(V).AsSpan().SequenceEqual(CutAndShareOptionsConverter.Serialize(other.V));
    }

    /// <summary>Its type depends on its value, which it serializes to find out.</summary>
    public sealed class CutWithComputedType : Caveat
    {
        public override string Type => CutAndShareOptionsConverter.Serialize(V).Length <= 100 ? "Cut" : "TooLarge";
        [JsonPropertyName("v"), JsonConverter(typeof(CutAndShareOptionsConverter))] public string? V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }
    }

    /// <summary>A getter that runs application code while the caveat is written or compared.</summary>
    public sealed class CallsBack : Caveat
    {
        private readonly string? _v;
        public override string Type => "CallsBack";
        [JsonIgnore] public Action? OnRead { get; init; }
        [JsonPropertyName("v")]
        public string? V
        {
            get { OnRead?.Invoke(); return _v; }
            init => _v = value;
        }
        [JsonPropertyName("w")] public string? W { get; init; }
    }

    /// <summary>The same wire shape as <see cref="CutWhenRead"/> from an issuer that allows any child value.</summary>
    public sealed class Loose : Caveat
    {
        public override string Type => "Cut";
        [JsonPropertyName("v")] public string? V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }
        public override bool IsAttenuationOf(Caveat parent) => true;
    }

    [JsonSerializable(typeof(Str))]
    [JsonSerializable(typeof(Arr))]
    [JsonSerializable(typeof(Nest))]
    [JsonSerializable(typeof(Dic))]
    [JsonSerializable(typeof(Chr))]
    [JsonSerializable(typeof(Nod))]
    [JsonSerializable(typeof(Obj))]
    [JsonSerializable(typeof(Link))]
    [JsonSerializable(typeof(Converted))]
    [JsonSerializable(typeof(Segmented))]
    [JsonSerializable(typeof(CutWhenWritten))]
    [JsonSerializable(typeof(Elm))]
    [JsonSerializable(typeof(Utf8Value))]
    [JsonSerializable(typeof(Utf8Name))]
    [JsonSerializable(typeof(Utf8Segments))]
    [JsonSerializable(typeof(Detour))]
    [JsonSerializable(typeof(TwoPaths))]
    [JsonSerializable(typeof(OtherThread))]
    internal sealed partial class ShapeContext : JsonSerializerContext
    {
    }

    private static CaveatTypeRegistry Reflection() => new CaveatTypeRegistry()
        .Register<Str>("Str").Register<Arr>("Arr").Register<Nest>("Nest").Register<Dic>("Dic").Register<Chr>("Chr")
        .Register<Nod>("Nod").Register<Obj>("Obj").Register<Link>("Link").Register<Converted>("Converted")
        .Register<Segmented>("Segmented").Register<CutWhenWritten>("CutWhenWritten").Register<Elm>("Elm")
        .Register<Utf8Value>("Utf8Value").Register<Utf8Name>("Utf8Name").Register<Utf8Segments>("Utf8Segments")
        .Register<Detour>("Detour").Register<TwoPaths>("TwoPaths").Register<OtherThread>("OtherThread");

    private static CaveatTypeRegistry Generated() => new CaveatTypeRegistry()
        .Register("Str", ShapeContext.Default.Str).Register("Arr", ShapeContext.Default.Arr)
        .Register("Nest", ShapeContext.Default.Nest).Register("Dic", ShapeContext.Default.Dic)
        .Register("Chr", ShapeContext.Default.Chr).Register("Nod", ShapeContext.Default.Nod)
        .Register("Obj", ShapeContext.Default.Obj).Register("Link", ShapeContext.Default.Link)
        .Register("Converted", ShapeContext.Default.Converted).Register("Segmented", ShapeContext.Default.Segmented)
        .Register("CutWhenWritten", ShapeContext.Default.CutWhenWritten).Register("Elm", ShapeContext.Default.Elm)
        .Register("Utf8Value", ShapeContext.Default.Utf8Value).Register("Utf8Name", ShapeContext.Default.Utf8Name)
        .Register("Utf8Segments", ShapeContext.Default.Utf8Segments).Register("Detour", ShapeContext.Default.Detour)
        .Register("TwoPaths", ShapeContext.Default.TwoPaths).Register("OtherThread", ShapeContext.Default.OtherThread);

    /// <summary>Puts a text where each shape carries one. <c>Chr</c> takes its last UTF-16 unit.</summary>
    private static readonly Dictionary<string, Func<string, Caveat>> Shapes = new()
    {
        ["string"] = text => new Str { V = text },
        ["long string with escapes"] = text => new Str { V = "\"<&>+'\\" + new string('x', 600) + text + new string('y', 600) },
        ["string array"] = text => new Arr { V = new[] { "ok", text } },
        ["list in a nested object"] = text => new Nest { V = new Inner { S = new List<string> { text } } },
        ["dictionary value"] = text => new Dic { V = new Dictionary<string, string> { ["k"] = text } },
        ["dictionary key"] = text => new Dic { V = new Dictionary<string, string> { [text] = "v" } },
        ["char"] = text => new Chr { V = text[^1] },
        ["JsonNode value"] = text => new Nod { V = JsonValue.Create(text) },
        ["JsonNode key"] = text => new Nod { V = new JsonObject { [text] = 1 } },
        ["object"] = text => new Obj { V = text },
        ["Uri"] = text => new Link { V = new Uri(text, UriKind.Relative) },
        ["member converter"] = text => new Converted { V = text },
        ["segment converter"] = text => new Segmented { V = text },
        ["converter that uses the options"] = text => new Detour { V = text },
        ["converter with two paths"] = text => new TwoPaths { V = text },
        ["converter on another thread"] = text => new OtherThread { V = text },
    };

    private static byte[] Value(byte[] text) => [.. "\""u8, .. text, .. "\""u8];

    private static byte[] Name(byte[] text) => [.. "{\""u8, .. text, .. "\":1}"u8];

    private static JsonElement Element(byte[] json) => JsonDocument.Parse(json).RootElement;

    /// <summary>Puts UTF-8 bytes where a caveat can carry them. The parser does not check the bytes inside a string.</summary>
    private static readonly Dictionary<string, Func<byte[], Caveat>> Utf8Shapes = new()
    {
        ["JsonElement value"] = text => new Elm { V = Element(Value(text)) },
        ["JsonElement name"] = text => new Elm { V = Element(Name(text)) },
        ["JsonNode value"] = text => new Nod { V = JsonNode.Parse(Value(text)) },
        ["JsonNode name"] = text => new Nod { V = JsonNode.Parse(Name(text)) },
        ["object value"] = text => new Obj { V = Element(Value(text)) },
        ["object name"] = text => new Obj { V = Element(Name(text)) },
        ["converter value"] = text => new Utf8Value { V = text },
        ["converter name"] = text => new Utf8Name { V = text },
        ["converter segments"] = text => new Utf8Segments { V = text },
    };

    // Named rather than passed as data: the runner cannot display or serialize an ill-formed string.
    private static readonly Dictionary<string, string> IllFormed = new()
    {
        ["high"] = "eu\ud800",
        ["low"] = "eu\udc00",
        ["reversed pair"] = "eu\udc00\ud800",
    };

    private static readonly Dictionary<string, byte[]> InvalidUtf8 = new()
    {
        ["lone continuation byte"] = [(byte)'e', 0x80],
        ["overlong form"] = [(byte)'e', 0xC0, 0xAF],
        ["encoded surrogate"] = [(byte)'e', 0xED, 0xA0, 0x80],
        ["truncated at the end"] = [(byte)'e', 0xE2, 0x82],
        ["truncated in the middle"] = [(byte)'e', 0xF0, 0x9F, 0x98, (byte)'u'],
        ["above U+10FFFF"] = [(byte)'e', 0xF4, 0x90, 0x80, 0x80],
    };

    public static TheoryData<string, string, bool> IllFormedCases()
    {
        var data = new TheoryData<string, string, bool>();
        foreach (var shape in Shapes.Keys)
        foreach (var text in IllFormed.Keys)
        foreach (var generated in new[] { false, true })
            data.Add(shape, text, generated);
        return data;
    }

    public static TheoryData<string, string, bool> InvalidUtf8Cases()
    {
        var data = new TheoryData<string, string, bool>();
        foreach (var shape in Utf8Shapes.Keys)
        foreach (var text in InvalidUtf8.Keys)
        foreach (var generated in new[] { false, true })
            data.Add(shape, text, generated);
        return data;
    }

    private sealed class CountingSigner(IDidSigner inner) : IDidSigner
    {
        public int Calls { get; private set; }

        public Task<SignatureResult> SignAsync(string did, byte[] data)
        {
            Calls++;
            return inner.SignAsync(did, data);
        }
    }

    private sealed class Issuer
    {
        private readonly InMemoryDidProvider _keys;

        public Issuer(CaveatTypeRegistry registry, InMemoryDidProvider? keys = null)
        {
            _keys = keys ?? new InMemoryDidProvider();
            Signer = new CountingSigner(_keys);
            Registry = registry;
            Signing = new SigningService(Signer, _keys, registry);
            Capabilities = new CapabilityService(Signing, registry);
        }

        public CountingSigner Signer { get; }

        public CaveatTypeRegistry Registry { get; }

        public SigningService Signing { get; }

        public CapabilityService Capabilities { get; }

        public Task<Capability> RootAsync()
            => TestRoots.CreateAndRegisterRootAsync(Capabilities, _keys, _keys.GenerateDidKey(), $"https://surrogate.example/{Guid.NewGuid()}");

        public Task<Capability> DelegateAsync(Capability parent, params Caveat[] caveats)
            => Capabilities.DelegateCapabilityAsync(parent, _keys.GenerateDidKey(), new[] { "read" },
                parent.ExpiresAt?.AddMinutes(-1) ?? DateTime.UtcNow.AddHours(1), caveats: caveats);
    }

    // ─── Issuing ──────────────────────────────────────────────────────────────

    [Theory(DisplayName = "Issuing a caveat with an unpaired surrogate throws and signs nothing")]
    [MemberData(nameof(IllFormedCases))]
    public async Task Issue_UnpairedSurrogate_ThrowsAndSignsNothing(string shape, string text, bool generated)
    {
        var issuer = new Issuer(generated ? Generated() : Reflection());
        var root = await issuer.RootAsync();
        var caveat = Shapes[shape](IllFormed[text]);

        var act = () => issuer.DelegateAsync(root, caveat);

        var thrown = (await act.Should().ThrowAsync<CapabilityValidationException>()).Which;
        // The path uses the C# names. A converter that serializes the text on its own loses it, but not the refusal.
        var path = caveat switch { Detour or TwoPaths or OtherThread => "$", Nest => "$.V.S", _ => "$.V" };
        thrown.Message.Should().Be($"Caveat '{caveat.Type}' at {path}: strings may not contain unpaired surrogates.");
        new UTF8Encoding(false, throwOnInvalidBytes: true).Invoking(utf8 => utf8.GetByteCount(thrown.Message))
            .Should().NotThrow("the message must not repeat the ill-formed value");
        issuer.Signer.Calls.Should().Be(0);

        // Positive control: the same shape with the character the serializer used to substitute.
        var control = await issuer.DelegateAsync(root, Shapes[shape]("eu\ufffd"));
        control.GetCaveats(issuer.Registry).Should().ContainSingle();
        issuer.Signer.Calls.Should().Be(1);
    }

    [Theory(DisplayName = "Issuing a caveat with invalid UTF-8 throws and signs nothing")]
    [MemberData(nameof(InvalidUtf8Cases))]
    public async Task Issue_InvalidUtf8_ThrowsAndSignsNothing(string shape, string text, bool generated)
    {
        var issuer = new Issuer(generated ? Generated() : Reflection());
        var root = await issuer.RootAsync();
        var caveat = Utf8Shapes[shape](InvalidUtf8[text]);

        var act = () => issuer.DelegateAsync(root, caveat);

        (await act.Should().ThrowAsync<CapabilityValidationException>()).Which
            .Message.Should().Be($"Caveat '{caveat.Type}' at $.V: strings may not contain invalid UTF-8.");
        issuer.Signer.Calls.Should().Be(0);

        // Positive control: the same shape with the character the serializer used to substitute.
        await issuer.DelegateAsync(root, Utf8Shapes[shape]([(byte)'e', .. "\ufffd"u8]));
        issuer.Signer.Calls.Should().Be(1);
    }

    [Theory(DisplayName = "A getter that splits a surrogate pair is refused, because its result is what would be signed")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Issue_GetterSplitsAPair_Throws(bool generated)
    {
        var issuer = new Issuer(generated ? Generated() : Reflection());
        var root = await issuer.RootAsync();

        await FluentActions.Awaiting(() => issuer.DelegateAsync(root, new CutWhenWritten { V = "eu\ud83d\ude00" }))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("Caveat 'CutWhenWritten' at $.V: *unpaired surrogates*");
        issuer.Signer.Calls.Should().Be(0);

        await issuer.DelegateAsync(root, new CutWhenWritten { V = "e\ud83d\ude00u" });
        issuer.Signer.Calls.Should().Be(1);
    }

    [Fact(DisplayName = "A text that reads back with half a pair is refused, although both are written as U+FFFD")]
    public async Task Issue_TextReadsBackWithHalfAPair_Throws()
    {
        var issuer = new Issuer(new CaveatTypeRegistry().Register<HalfPairWhenReadBack>("HalfPairWhenReadBack"));
        var root = await issuer.RootAsync();

        await FluentActions.Awaiting(() => issuer.DelegateAsync(root, new HalfPairWhenReadBack { V = "eu\ufffd" }))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("*does not read back identically*");
        issuer.Signer.Calls.Should().Be(0);

        await issuer.DelegateAsync(root, new HalfPairWhenReadBack { V = "eu\ud83d\ude00" });
        issuer.Signer.Calls.Should().Be(1);
    }

    // Written by the code at c53954e, before the strict encoder.
    [Theory(DisplayName = "U+FFFD supplied on purpose and valid pairs keep the bytes they had before #186")]
    [InlineData("string", "{\"type\":\"Str\",\"v\":\"TEXT\"}")]
    [InlineData("string array", "{\"type\":\"Arr\",\"v\":[\"ok\",\"TEXT\"]}")]
    [InlineData("list in a nested object", "{\"type\":\"Nest\",\"v\":{\"s\":[\"TEXT\"]}}")]
    [InlineData("dictionary value", "{\"type\":\"Dic\",\"v\":{\"k\":\"TEXT\"}}")]
    [InlineData("dictionary key", "{\"type\":\"Dic\",\"v\":{\"TEXT\":\"v\"}}")]
    [InlineData("JsonNode value", "{\"type\":\"Nod\",\"v\":\"TEXT\"}")]
    [InlineData("JsonNode key", "{\"type\":\"Nod\",\"v\":{\"TEXT\":1}}")]
    [InlineData("object", "{\"type\":\"Obj\",\"v\":\"TEXT\"}")]
    [InlineData("member converter", "{\"type\":\"Converted\",\"v\":\"TEXT\"}")]
    [InlineData("segment converter", "{\"type\":\"Segmented\",\"v\":\"TEXT\"}")]
    [InlineData("converter that uses the options", "{\"type\":\"Detour\",\"v\":\"TEXT\"}")]
    [InlineData("converter with two paths", "{\"type\":\"TwoPaths\",\"v\":\"TEXT\"}")]
    [InlineData("converter on another thread", "{\"type\":\"OtherThread\",\"v\":\"TEXT\"}")]
    [InlineData("UTF-8: JsonElement value", "{\"type\":\"Elm\",\"v\":\"TEXT\"}")]
    [InlineData("UTF-8: JsonElement name", "{\"type\":\"Elm\",\"v\":{\"TEXT\":1}}")]
    [InlineData("UTF-8: JsonNode value", "{\"type\":\"Nod\",\"v\":\"TEXT\"}")]
    [InlineData("UTF-8: JsonNode name", "{\"type\":\"Nod\",\"v\":{\"TEXT\":1}}")]
    [InlineData("UTF-8: object value", "{\"type\":\"Obj\",\"v\":\"TEXT\"}")]
    [InlineData("UTF-8: object name", "{\"type\":\"Obj\",\"v\":{\"TEXT\":1}}")]
    [InlineData("UTF-8: converter value", "{\"type\":\"Utf8Value\",\"v\":\"TEXT\"}")]
    [InlineData("UTF-8: converter name", "{\"type\":\"Utf8Name\",\"v\":{\"TEXT\":1}}")]
    [InlineData("UTF-8: converter segments", "{\"type\":\"Utf8Segments\",\"v\":\"TEXT\"}")]
    public void Issue_WellFormedText_KeepsItsBytes(string shape, string expected)
    {
        var strict = new UTF8Encoding(false, throwOnInvalidBytes: true);
        const string prefix = "UTF-8: ";
        foreach (var text in new[] { "eu\ufffd", "eu\ud83d\ude00", "\ud83d\ude00", "é☃日本語<&>+'", "\uffff" })
        foreach (var registry in new[] { Reflection(), Generated() })
        {
            var caveat = shape.StartsWith(prefix, StringComparison.Ordinal)
                ? Utf8Shapes[shape[prefix.Length..]](strict.GetBytes(text))
                : Shapes[shape](text);
            JsonMarshal.GetRawUtf8Value(CaveatCodec.Write(caveat, registry)).ToArray()
                .Should().Equal(strict.GetBytes(expected.Replace("TEXT", text)));
        }
    }

    [Fact(DisplayName = "A long string that mixes escapes, a pair and U+FFFD keeps the digest it had before #186")]
    public void Issue_LongWellFormedText_KeepsItsDigest()
    {
        var caveat = Shapes["long string with escapes"]("\ud83d\ude00\ufffd");

        foreach (var registry in new[] { Reflection(), Generated() })
            Convert.ToHexStringLower(SHA256.HashData(JsonMarshal.GetRawUtf8Value(CaveatCodec.Write(caveat, registry))))
                .Should().Be("d28527fb1a9f55f54a32a668c615d1e201ceccd8a61a9913188efbf8693b2969");
    }

    [Fact(DisplayName = "Registration does not change the consumer's context or the shared options")]
    public void Registration_LeavesConsumerOptionsUnchanged()
    {
        Generated();

        ShapeContext.Default.Options.Encoder.Should().BeNull();
        ZcapJsonOptions.Default.Encoder.Should().BeSameAs(System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping);
        JsonSerializer.Serialize("\ud800", ZcapJsonOptions.Default).Should().NotBeEmpty("an application's own use of the options is unaffected");
    }

    [Fact(DisplayName = "The issuer refuses a surrogate variant of the parent's value, which used to compare equal")]
    public async Task Restate_SurrogateVariantOfParentValue_Throws()
    {
        var issuer = new Issuer(Reflection());
        var parent = await issuer.DelegateAsync(await issuer.RootAsync(), new Str { V = "eu\ufffd" });

        await FluentActions.Awaiting(() => issuer.DelegateAsync(parent, new Str { V = "eu\ud800" }))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("Caveat 'Str' at $.V: *unpaired surrogates*");
        issuer.Signer.Calls.Should().Be(1, "only the parent was signed");

        await issuer.DelegateAsync(parent, new Str { V = "eu\ufffd" });
        issuer.Signer.Calls.Should().Be(2);
    }

    // ─── Comparing ────────────────────────────────────────────────────────────

    /// <summary>Never registered, so its metadata is resolved by reflection when first compared.</summary>
    private sealed class Unregistered : Caveat
    {
        public override string Type => "Unregistered";
        public string? V { get; init; }
    }

    [Fact(DisplayName = "The default rule compares text exactly, well formed or not, and always answers")]
    public void IsAttenuationOf_IsExactForEveryText()
    {
        // The last four are noncharacters, alone and before hexadecimal digits: an earlier version of #186 wrote ill-formed
        // text that way and confused the two.
        string[] texts =
        [
            "eu\ud800", "eu\ufffd", "eu\ud801", "eu\udc00", "eu\udc00\ud800", "eu\ud800\ud800", "eu\ud83d\ude00", "eu\ud83d", "eu", "",
            "eu\uffff", "eu\uffffD800", "eu\uffffx80", "eu\uffffFFFFD800",
        ];
        Func<string, Caveat>[] shapes =
        [
            text => new Unregistered { V = text }, Shapes["string"], Shapes["dictionary value"], Shapes["dictionary key"],
            Shapes["JsonNode value"], Shapes["JsonNode key"], Shapes["object"], Shapes["member converter"],
            Shapes["converter that uses the options"], Shapes["converter with two paths"], Shapes["converter on another thread"],
            text => new Segmented { V = text + "." },
        ];

        foreach (var (shape, index) in shapes.Select((shape, index) => (shape, index)))
        for (var i = 0; i < texts.Length; i++)
        for (var j = 0; j < texts.Length; j++)
            shape(texts[i]).IsAttenuationOf(shape(texts[j])).Should().Be(i == j, "shape {0}, texts {1} and {2}", index, i, j);
    }

    [Fact(DisplayName = "The default rule compares invalid UTF-8 exactly, and always answers")]
    public void IsAttenuationOf_IsExactForInvalidUtf8()
    {
        var texts = InvalidUtf8.Values
            .Concat([[(byte)'e', .. "\ufffd"u8], [(byte)'e', 0x81], [(byte)'e', 0xED, 0xA0, 0x81], [(byte)'e', .. "\uffffx80"u8], [(byte)'e', .. "\uffff"u8]])
            .ToArray();

        foreach (var (name, shape) in Utf8Shapes)
        for (var i = 0; i < texts.Length; i++)
        for (var j = 0; j < texts.Length; j++)
            shape(texts[i]).IsAttenuationOf(shape(texts[j])).Should().Be(i == j, "{0}, texts {1} and {2}", name, i, j);
    }

    [Fact(DisplayName = "Dictionary entries may come in another order, but not when a text is ill-formed")]
    public void IsAttenuationOf_EntriesInAnotherOrder()
    {
        static Dic Of(params (string Key, string Value)[] entries) => new() { V = entries.ToDictionary(entry => entry.Key, entry => entry.Value) };

        Of(("b", "2"), ("a", "1")).IsAttenuationOf(Of(("a", "1"), ("b", "2"))).Should().BeTrue();

        // Ill-formed text is matched by its position, so an equal value in another order is refused. Ignoring the position
        // would accept the next two, where the same two half pairs stand under other names.
        Of(("b", "2"), ("a", "\ud800")).IsAttenuationOf(Of(("a", "\ud800"), ("b", "2"))).Should().BeFalse();
        Of(("b", "\ud800"), ("a", "\ud801")).IsAttenuationOf(Of(("a", "\ud800"), ("b", "\ud801"))).Should().BeFalse();
        Of(("a", "\ud801"), ("b", "\ud800")).IsAttenuationOf(Of(("a", "\ud800"), ("b", "\ud801"))).Should().BeFalse();
        Of(("a", "\ufffd"), ("b", "\ud800")).IsAttenuationOf(Of(("a", "\ud800"), ("b", "\ufffd"))).Should().BeFalse();
        Of(("a", "\ud800"), ("b", "\ufffd")).IsAttenuationOf(Of(("a", "\ud800"), ("b", "\ufffd"))).Should().BeTrue();
    }

    [Fact(DisplayName = "Dictionary keys that become the same when they are replaced stay two keys")]
    public void IsAttenuationOf_IllFormedKeysThatCollide_IsExact()
    {
        static Dic Of(params string[] keys) => new() { V = keys.ToDictionary(key => key, _ => "v") };

        Of("eu\ud83d", "eu\ud83e").IsAttenuationOf(Of("eu\ud83d", "eu\ud83e")).Should().BeTrue();
        Of("eu\ud83d", "eu\ufffd").IsAttenuationOf(Of("eu\ud83e", "eu\ufffd")).Should().BeFalse();
        Of("eu\ud83d", "eu\ud83e").IsAttenuationOf(Of("eu\ud83d", "eu\ud83f")).Should().BeFalse();
    }

    /// <summary>Writes its text as JSON without a check.</summary>
    public sealed class RawConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) => writer.WriteRawValue(value, skipInputValidation: true);
    }

    private sealed class Raw : Caveat
    {
        private readonly string? _json;
        public override string Type => "Raw";
        [JsonIgnore] public Action? OnRead { get; init; }
        [JsonConverter(typeof(RawConverter))]
        public string? Json
        {
            get { OnRead?.Invoke(); return _json; }
            init => _json = value;
        }
        public string? V { get; init; }
    }

    [Theory(DisplayName = "The caveat itself is serialized and parsed before the other one is touched")]
    [InlineData("1", "1", "first second")]
    [InlineData("1", "[1", "first second")]
    [InlineData("[1", "1", "first")]
    public void IsAttenuationOf_FinishesTheFirstCaveatFirst(string first, string second, string expected)
    {
        var order = new List<string>();
        Raw Create(string name, string json) => new() { Json = json, OnRead = () => order.Add(name) };
        var compare = () => Create("first", first).IsAttenuationOf(Create("second", second));

        if (first == second)
            compare().Should().BeTrue();
        else
            compare.Should().Throw<JsonException>();
        order.Should().Equal(expected.Split(' '));
    }

    [Fact(DisplayName = "Broken output of a converter stays a fault, also next to ill-formed text")]
    public void IsAttenuationOf_ConverterWritesBrokenJson_Throws()
    {
        static Func<bool> Compare(string json, string text)
            => () => new Raw { Json = json, V = text }.IsAttenuationOf(new Raw { Json = json, V = text });

        foreach (var text in new[] { "abc", "eu\ud83d" })
        {
            Compare("{\"a\":1}", text).Should().NotThrow().Which.Should().BeTrue();
            Compare("[1", text).Should().Throw<JsonException>();
            FluentActions.Invoking(() => new Raw { Json = "[1]", V = text }.IsAttenuationOf(new Raw { Json = "[1", V = text }))
                .Should().Throw<JsonException>("either side can be broken");
        }

        // Two ill-formed names can become the same U+FFFD, so only next to ill-formed text is a repeated name no fault.
        Compare("{\"a\":1,\"a\":1}", "abc").Should().Throw<JsonException>();
        Compare("{\"a\":1,\"a\":1}", "eu\ud83d").Should().NotThrow().Which.Should().BeTrue();
    }

    [Fact(DisplayName = "Without ill-formed text the comparison answers and throws as the plain one, for any converter output")]
    public void IsAttenuationOf_AnyConverterOutput_MatchesThePlainComparison()
    {
        var typeInfo = CaveatCodec.ResolveTypeInfo(typeof(Raw), new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver());
        static string Outcome(Func<bool> compare)
        {
            try
            {
                return compare().ToString();
            }
            catch (Exception ex)
            {
                return ex is JsonException ? nameof(JsonException) : ex.GetType().Name;
            }
        }

        string Deep(int depth) => new string('[', depth) + new string(']', depth);
        string[] outputs =
        [
            "1", "1.0", "1e0", "10e-1", "-0", "0", "1 ", "1,", "1 2", "[1,]", "[1", "/*c*/1", "1//c", "tru", "null", "\"a\"", "\"\\u0061\"",
            "{\"a\":1,\"b\":2}", "{\"b\":2,\"a\":1}", "{\"a\":1,}", "{\"a\":1,\"a\":1}", "{\"a\":1}{", "1,\"Json\":2", "1,\"extra\":2",
            "\"\\ud800\"", "\"\\ufffd\"", "\"\ufffd\"", Deep(62), Deep(63), Deep(64), Deep(65), "\u00a01",
        ];

        var answers = new HashSet<string>();
        foreach (var one in outputs)
        foreach (var two in outputs)
        foreach (var text in new[] { "abc", "ab\ufffd" }) // a real U+FFFD is recorded, and is not ill formed
        {
            var (first, second) = (new Raw { Json = one, V = text }, new Raw { Json = two, V = text });
            var expected = Outcome(() => JsonElement.DeepEquals(
                JsonSerializer.SerializeToElement(first, typeInfo), JsonSerializer.SerializeToElement(second, typeInfo)));
            Outcome(() => first.IsAttenuationOf(second)).Should().Be(expected, "{0} and {1}, next to {2}", one, two, text);
            answers.Add(expected);
        }

        answers.Should().Contain(["True", "False", nameof(JsonException)]);
    }

    [Theory(DisplayName = "Comparing well-formed values allocates about as much as the plain comparison")]
    [InlineData("JsonElement")]
    [InlineData("strings")]
    public void IsAttenuationOf_WellFormedValues_DoesNotCopyThem(string shape)
    {
        var texts = Enumerable.Range(0, 15).Select(i => new string((char)('a' + i), 4000)).ToArray();
        Caveat Create() => shape == "strings" ? new Arr { V = texts } : new Elm { V = JsonSerializer.SerializeToElement(texts) };
        var (first, second) = (Create(), Create());
        var typeInfo = CaveatCodec.ResolveTypeInfo(first.GetType(), new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver());

        static long PerCall(Func<bool> compare)
        {
            for (var i = 0; i < 50; i++)
                compare().Should().BeTrue();
            var before = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < 200; i++)
                compare();
            return (GC.GetAllocatedBytesForCurrentThread() - before) / 200;
        }

        var plain = PerCall(() => JsonElement.DeepEquals(
            JsonSerializer.SerializeToElement(first, typeInfo), JsonSerializer.SerializeToElement(second, typeInfo)));
        PerCall(() => first.IsAttenuationOf(second)).Should().BeLessThan(plain * 5 / 4);
    }

    [Fact(DisplayName = "A value of the greatest depth can still be issued")]
    public async Task Issue_DeepestValue_IsSigned()
    {
        var issuer = new Issuer(Reflection());
        var root = await issuer.RootAsync();

        await issuer.DelegateAsync(root, new Nod { V = JsonNode.Parse("[[[[[[[[]]]]]]]]") });
        issuer.Signer.Calls.Should().Be(1);
        await FluentActions.Awaiting(() => issuer.DelegateAsync(root, new Nod { V = JsonNode.Parse("[[[[[[[[[]]]]]]]]]") }))
            .Should().ThrowAsync<CapabilityValidationException>().WithMessage("*nesting exceeds depth*");
    }

    public sealed class ThrowingConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) => throw new JsonException("no JSON form");
    }

    private sealed class Throwing : Caveat
    {
        public override string Type => "Throwing";
        [JsonConverter(typeof(ThrowingConverter))] public string? V { get; init; }
    }

    [Fact(DisplayName = "A converter's own fault stays a fault and never means equal")]
    public void IsAttenuationOf_ConverterThrows_Throws()
        => FluentActions.Invoking(() => new Throwing { V = "a" }.IsAttenuationOf(new Throwing { V = "b" }))
            .Should().Throw<JsonException>().WithMessage("no JSON form*");

    [Fact(DisplayName = "Values that take different paths through a converter compare as the values they are")]
    public void IsAttenuationOf_ConverterBranchesOnTheValue_IsExact()
    {
        // The text goes through the encoder twice on the first path and once on the second.
        static TwoPaths Twice(string text) => new() { V = text };
        static TwoPaths Once(string text) => new() { V = JsonSerializer.SerializeToElement(text) };

        Once("a\uffff").IsAttenuationOf(Twice("a\uffff")).Should().BeTrue();
        Once("a\uffffFFFF").IsAttenuationOf(Twice("a\uffff")).Should().BeFalse();
        Once("a\uffffD800").IsAttenuationOf(Twice("a\ud800")).Should().BeFalse();
    }

    [Fact(DisplayName = "A caveat read during another comparison keeps its value, and can be issued from there")]
    public async Task IsAttenuationOf_GetterReadsAndIssues_IsUnaffected()
    {
        var issuer = new Issuer(Reflection());
        var signed = await issuer.DelegateAsync(await issuer.RootAsync(), new Str { V = "a\uffff" });
        var results = new List<string?>();
        CallsBack Create() => new()
        {
            V = "x",
            W = "\ud800",
            OnRead = () =>
            {
                results.Add(((Str)signed.GetCaveats(issuer.Registry)[0]).V);
                results.Add(CaveatCodec.Write(new Str { V = "a\uffff" }, issuer.Registry).GetProperty("v").GetString());
            },
        };

        Create().IsAttenuationOf(Create()).Should().BeTrue();

        results.Should().HaveCountGreaterThanOrEqualTo(4).And.OnlyContain(text => string.Equals(text, "a\uffff", StringComparison.Ordinal));
    }

    // ─── Verifying with a class that cuts a pair in half ──────────────────────

    // Each class reads "eu\ud83d\ude00" as "eu" and half a pair. Two of them issue first, which fills the converter's
    // cache and starts the converter's thread.
    private static readonly Dictionary<string, Func<CaveatTypeRegistry>> CuttingClasses = new()
    {
        ["in a setter"] = () => new CaveatTypeRegistry().Register<CutWhenRead>("Cut"),
        ["in a converter that keeps its options"] = () =>
        {
            var registry = new CaveatTypeRegistry().Register<CutWithCachedOptions>("Cut");
            CaveatCodec.Write(new CutWithCachedOptions { V = "abc" }, registry);
            return registry;
        },
        ["in a converter that serializes while it reads"] = () => new CaveatTypeRegistry().Register<CutIntoAnElement>("Cut"),
        ["into two dictionary keys"] = () => new CaveatTypeRegistry().Register<CutIntoKeys>("Cut"),
        ["in a converter that checks what it wrote"] = () => new CaveatTypeRegistry().Register<CutAndChecked>("Cut"),
        ["in a class that serializes its value itself"] = () => new CaveatTypeRegistry().Register<CutWithOwnRule>("Cut"),
        ["in a converter with its own thread"] = () =>
        {
            var registry = new CaveatTypeRegistry().Register<CutOnOwnThread>("Cut");
            CaveatCodec.Write(new CutOnOwnThread { V = "abc" }, registry);
            return registry;
        },
    };

    /// <summary>The issuer keeps the text; the verifier's class cuts it when it reads it. Both are called "Cut".</summary>
    private sealed class CutBed
    {
        private readonly InMemoryDidProvider _keys = new();
        private readonly VerificationService _verifier;

        public CutBed(string cuttingClass = "in a setter")
        {
            Issuer = new Issuer(new CaveatTypeRegistry().Register<Loose>("Cut"), _keys);
            _verifier = new VerificationService(_keys, new RevocationService(new InMemoryRevocationStore()), new InMemoryNonceStore(),
                relationshipResolver: _keys, rootResolver: _keys, caveats: CuttingClasses[cuttingClass](),
                caveatHandlers: new ICaveatHandler[] { new ScriptedCaveatHandler("Cut", _ => CaveatDecision.Satisfied) });
        }

        public Issuer Issuer { get; }

        /// <summary>The outcomes of the chain, standalone proof, envelope invocation and Data Integrity invocation.</summary>
        public async Task<VerificationOutcome[]> VerifyAsync(Capability capability)
        {
            var wire = CaveatTestBed.RoundTrip(capability);
            var holder = capability.Controller.Primary;
            var envelope = Issuer.Capabilities.CreateInvocation(capability, "read");
            envelope.Proof = await Issuer.Signing.SignInvocationAsync(envelope, holder);
            var document = await Issuer.Signing.SignCapabilityInvocationAsync(
                InvocationCapability.FromCapability(capability), "read", capability.InvocationTarget, holder);
            return
            [
                (await _verifier.VerifyCapabilityChainDetailedAsync(wire)).Outcome,
                (await _verifier.VerifyCapabilityProofDetailedAsync(wire)).Outcome,
                (await _verifier.VerifyInvocationDetailedAsync(CaveatTestBed.RoundTrip(envelope), wire)).Outcome,
                (await _verifier.VerifyCapabilityInvocationDetailedAsync(document, "read", capability.InvocationTarget)).Outcome,
            ];
        }

        /// <summary>A signed revocation by the delegator of <paramref name="capability"/>.</summary>
        public async Task<bool> RevokeAsync(Capability capability, Capability parent)
            => await _verifier.RevokeCapabilityAsync(CaveatTestBed.RoundTrip(capability),
                await Issuer.Signing.SignRevocationAsync(capability.Id, parent.Controller.Primary, capability.InvocationTarget));
    }

    private static readonly VerificationOutcome[] Accepted =
    [
        VerificationOutcome.CaveatEnforcementRequired, VerificationOutcome.CaveatEnforcementRequired,
        VerificationOutcome.Valid, VerificationOutcome.Valid,
    ];

    private static VerificationOutcome[] Every(VerificationOutcome outcome) => [outcome, outcome, outcome, outcome];

    [Theory(DisplayName = "A verifier whose class splits a pair compares what it read: a different value is a violation, never a fault")]
    // Both values are cut to "eu" and half a pair.
    [InlineData("eu\U0001F600", 1, "eu\U0001F600", 1, true)]
    [InlineData("eu\U0001F600", 1, "eu\U0001F920", 1, false)]
    [InlineData("eu\U0001F600", 1, "ab\U0001F600", 1, false)]
    // The text is the same and another parameter is widened.
    [InlineData("eu\U0001F600", 1, "eu\U0001F600", 2, false)]
    // Only one value is split.
    [InlineData("eu\U0001F600", 1, "abc", 1, false)]
    [InlineData("abc", 1, "eu\U0001F600", 1, false)]
    [InlineData("eu\U0001F600", 1, "eu\ufffd", 1, false)]
    [InlineData("eu\ufffd", 1, "eu\U0001F600", 1, false)]
    // Controls: nothing is split.
    [InlineData("abc", 1, "abd", 1, false)]
    [InlineData("abc", 1, "abc", 1, true)]
    [InlineData("e\U0001F600", 1, "e\U0001F600", 1, true)]
    public async Task Verify_ClassSplitsAPairWhenRead(string parentValue, int parentN, string childValue, int childN, bool accepted)
    {
        var bed = new CutBed();
        var parent = await bed.Issuer.DelegateAsync(await bed.Issuer.RootAsync(), new Loose { V = parentValue, N = parentN });
        var child = await bed.Issuer.DelegateAsync(parent, new Loose { V = childValue, N = childN });

        (await bed.VerifyAsync(child)).Should().Equal(accepted ? Accepted : Every(VerificationOutcome.AttenuationViolation));
    }

    [Theory(DisplayName = "A revoked capability stays Revoked on every path when the verifier's class splits a pair")]
    [InlineData("in a setter", false)]
    [InlineData("in a setter", true)]
    [InlineData("in a converter that keeps its options", false)]
    [InlineData("in a converter that keeps its options", true)]
    [InlineData("in a converter that serializes while it reads", false)]
    [InlineData("in a converter that serializes while it reads", true)]
    [InlineData("into two dictionary keys", false)]
    [InlineData("into two dictionary keys", true)]
    [InlineData("in a converter that checks what it wrote", false)]
    [InlineData("in a converter that checks what it wrote", true)]
    [InlineData("in a converter with its own thread", false)]
    [InlineData("in a converter with its own thread", true)]
    [InlineData("in a class that serializes its value itself", false)]
    [InlineData("in a class that serializes its value itself", true)]
    public async Task Verify_RevokedChain_ClassSplitsAPair_StaysRevoked(string cuttingClass, bool revokeTheLeaf)
    {
        var bed = new CutBed(cuttingClass);
        var root = await bed.Issuer.RootAsync();
        var parent = await bed.Issuer.DelegateAsync(root, new Loose { V = "eu\U0001F600" });
        var child = await bed.Issuer.DelegateAsync(parent, new Loose { V = "eu\U0001F600" });
        (await bed.VerifyAsync(child)).Should().Equal(Accepted);

        (await (revokeTheLeaf ? bed.RevokeAsync(child, parent) : bed.RevokeAsync(parent, root))).Should().BeTrue();

        (await bed.VerifyAsync(child)).Should().Equal(Every(VerificationOutcome.Revoked));
    }

    [Theory(DisplayName = "A holder cannot hide a revocation by adding a caveat that the verifier's class splits")]
    [InlineData("in a setter")]
    [InlineData("in a converter that keeps its options")]
    [InlineData("in a converter that serializes while it reads")]
    [InlineData("into two dictionary keys")]
    [InlineData("in a converter that checks what it wrote")]
    [InlineData("in a converter with its own thread")]
    public async Task Verify_HolderAddsSplitCaveatBelowARevokedCapability_StaysRevoked(string cuttingClass)
    {
        var bed = new CutBed(cuttingClass);
        var root = await bed.Issuer.RootAsync();
        var granted = await bed.Issuer.DelegateAsync(root); // no caveat
        var added = await bed.Issuer.DelegateAsync(granted, new Loose { V = "eu\U0001F600" });
        var restated = await bed.Issuer.DelegateAsync(added, new Loose { V = "eu\U0001F600" });
        (await bed.VerifyAsync(restated)).Should().Equal(Accepted);

        (await bed.RevokeAsync(granted, root)).Should().BeTrue();

        (await bed.VerifyAsync(restated)).Should().Equal(Every(VerificationOutcome.Revoked));
    }

    /// <summary>Reports another type for one of its values.</summary>
    public sealed class ChangesType : Caveat
    {
        public override string Type => V == "other" ? "Other" : "Cut";
        [JsonPropertyName("v")] public string? V { get; init; }
        [JsonPropertyName("n")] public int N { get; init; }
    }

    [Fact(DisplayName = "A caveat that reads back as another type is malformed")]
    public async Task Read_CaveatOfAnotherType_IsMalformed()
    {
        var issuer = new Issuer(new CaveatTypeRegistry().Register<Loose>("Cut"));
        var root = await issuer.RootAsync();
        var registry = new CaveatTypeRegistry().Register<ChangesType>("Cut");

        (await issuer.DelegateAsync(root, new Loose { V = "same" })).GetCaveats(registry).Should().ContainSingle();
        var other = await issuer.DelegateAsync(root, new Loose { V = "other" });
        FluentActions.Invoking(() => other.GetCaveats(registry))
            .Should().Throw<CapabilityValidationException>().WithMessage("*does not deserialize to a matching*");
    }

    [Theory(DisplayName = "A verification that a getter starts while its caveat is issued gives the usual outcome")]
    [InlineData("in a converter that serializes while it reads", false)]
    [InlineData("in a converter that serializes while it reads", true)]
    [InlineData("in a class that serializes its value itself", false)]
    [InlineData("in a class that serializes its value itself", true)]
    public async Task Verify_InsideIssuing_IsUnaffected(string cuttingClass, bool revoked)
    {
        var bed = new CutBed(cuttingClass);
        var root = await bed.Issuer.RootAsync();
        var parent = await bed.Issuer.DelegateAsync(root, new Loose { V = "eu\U0001F600" });
        var child = await bed.Issuer.DelegateAsync(parent, new Loose { V = "eu\U0001F600" });
        if (revoked)
            (await bed.RevokeAsync(parent, root)).Should().BeTrue();
        VerificationOutcome[]? inside = null;

        CaveatCodec.Write(
            new CallsBack { V = "x", W = "y", OnRead = () => inside ??= bed.VerifyAsync(child).GetAwaiter().GetResult() },
            new CaveatTypeRegistry().Register<CallsBack>("CallsBack"));

        inside.Should().Equal(revoked ? Every(VerificationOutcome.Revoked) : Accepted);
    }

    [Fact(DisplayName = "A caveat whose type depends on its value can be read while another caveat is issued")]
    public async Task Read_InsideIssuing_ComputedType_IsUnaffected()
    {
        var bed = new CutBed();
        var capability = CaveatTestBed.RoundTrip(
            await bed.Issuer.DelegateAsync(await bed.Issuer.RootAsync(), new Loose { V = "eu\U0001F600" }));
        var registry = new CaveatTypeRegistry().Register<CutWithComputedType>("Cut");
        string? Read() => ((CutWithComputedType)capability.GetCaveats(registry).Should().ContainSingle().Which).V;
        string.Equals(Read(), "eu\ud83d", StringComparison.Ordinal).Should().BeTrue("control: alone, it is read");
        string? inside = null;

        var written = CaveatCodec.Write(new CallsBack { V = "x", W = "y", OnRead = () => inside = Read() },
            new CaveatTypeRegistry().Register<CallsBack>("CallsBack"));

        string.Equals(inside, "eu\ud83d", StringComparison.Ordinal).Should().BeTrue();
        written.GetProperty("v").GetString().Should().Be("x");
    }
}

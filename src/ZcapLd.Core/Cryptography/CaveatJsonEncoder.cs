using System.Buffers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;

namespace ZcapLd.Core.Cryptography;

/// <summary>
/// Text handed to the serializer is not well formed. It is a <see cref="JsonException"/> so that the serializer fills in
/// <see cref="JsonException.Path"/>, which names the parameter.
/// </summary>
internal sealed class IllFormedTextException(string problem) : JsonException($"strings may not contain {problem}.");

/// <summary>
/// The encoder for caveats. It writes what <see cref="JavaScriptEncoder.UnsafeRelaxedJsonEscaping"/> writes, which puts
/// U+FFFD in place of text that is not well formed (an unpaired UTF-16 surrogate or invalid UTF-8). Two different values
/// would then be signed alike or compare equal (#186), so an operation can ask it to refuse such text
/// (<see cref="Refusing{T}"/>) or to report what stood behind each U+FFFD (<see cref="Recording"/>).
/// <para>
/// The encoder is the place for this because the serializer passes it the text of every shape a caveat class can have:
/// strings, <see cref="char"/>s, dictionary keys, <see cref="System.Text.Json.Nodes.JsonNode"/> and
/// <see cref="JsonElement"/> values, and strings that a converter gives to the writer. It cannot see text that a
/// converter has already encoded.
/// </para>
/// <para>
/// The request belongs to the operation and not to the serializer options, because a converter may keep the options it is
/// given (analyzer CA1869 suggests it). Options that always refuse would then throw while a verifier compares.
/// </para>
/// </summary>
internal sealed class CaveatJsonEncoder : JavaScriptEncoder
{
    internal static readonly CaveatJsonEncoder Instance = new();

    private static readonly JavaScriptEncoder Inner = UnsafeRelaxedJsonEscaping;

    // AsyncLocal rather than ThreadStatic, so that it also reaches a converter that works on another thread.
    private static readonly AsyncLocal<Operation?> Current = new();

    private CaveatJsonEncoder()
    {
    }

    /// <summary>What one operation asks for, and what it met.</summary>
    internal sealed class Operation(bool refuse)
    {
        private readonly List<string> _replaced = new();
        private volatile bool _ended;

        /// <summary>Whether ill-formed text was written.</summary>
        public bool SawIllFormedText { get; private set; }

        /// <summary>
        /// Every text written with a U+FFFD, in the order the serializer got them: UTF-16 as it is, UTF-8 in hexadecimal.
        /// Real ones are included. A converter that serializes a text on its own and writes the result hands on a real
        /// U+FFFD, and without its place in the list it could change places with another one unseen. A valid character
        /// that is split between two segments is in the list as well.
        /// </summary>
        public IReadOnlyList<string> Replaced => _replaced;

        // A thread that a caveat class starts keeps the operation of that moment, and can outlive it.
        public void End() => _ended = true;

        public void OnIllFormedText(string problem)
        {
            if (_ended)
                return;
            if (refuse)
                throw new IllFormedTextException(problem);
            SawIllFormedText = true;
        }

        public void OnText(ReadOnlySpan<char> text)
        {
            if (refuse || _ended)
                return;
            foreach (var rune in text.EnumerateRunes()) // gives U+FFFD for an unpaired surrogate
            {
                if (rune != Rune.ReplacementChar)
                    continue;
                Add(text.ToString());
                return;
            }
        }

        public void OnText(ReadOnlySpan<byte> utf8Text)
        {
            // Invalid UTF-8 is written as U+FFFD too. Decoding the text to find out would copy every value.
            if (!refuse && !_ended && (utf8Text.IndexOf("\ufffd"u8) >= 0 || !Utf8.IsValid(utf8Text)))
                Add(Convert.ToHexString(utf8Text));
        }

        private void Add(string text)
        {
            lock (_replaced)
                _replaced.Add(text);
        }
    }

    /// <summary>Runs <paramref name="write"/>, which throws at ill-formed text. For what is signed.</summary>
    /// <exception cref="IllFormedTextException">Text with an unpaired surrogate or invalid UTF-8 was written.</exception>
    internal static T Refusing<T>(Func<T> write) => During(new Operation(refuse: true), write);

    /// <summary>Runs <paramref name="write"/> and reports the ill-formed text it wrote as U+FFFD. For comparing.</summary>
    internal static byte[] Recording(Func<byte[]> write, out Operation operation)
        => During(operation = new Operation(refuse: false), write);

    /// <summary>
    /// Runs <paramref name="action"/> outside of any operation, up to its last continuation if it is asynchronous. A caveat
    /// class may register, issue, read or verify in a getter while its own caveat is written or compared. So whenever the
    /// library calls caveat or handler code, it does so in here. The one exception is the serialization that an operation
    /// is for.
    /// </summary>
    internal static T Outside<T>(Func<T> action) => During(null, action);

    private static T During<T>(Operation? operation, Func<T> action)
    {
        var outer = Current.Value;
        Current.Value = operation;
        try
        {
            return action();
        }
        finally
        {
            Current.Value = outer;
            operation?.End();
        }
    }

    /// <inheritdoc />
    public override int MaxOutputCharactersPerInputCharacter => Inner.MaxOutputCharactersPerInputCharacter;

    // TextEncoder declares the next two members abstract with pointer parameters, so overriding them needs an unsafe
    // context. They only hand on the pointer with its length, and they are the only unsafe code in the project.
    /// <inheritdoc />
    public override unsafe int FindFirstCharacterToEncode(char* text, int textLength)
    {
        Current.Value?.OnText(new ReadOnlySpan<char>(text, textLength));
        return Inner.FindFirstCharacterToEncode(text, textLength);
    }

    /// <inheritdoc />
    public override unsafe bool TryEncodeUnicodeScalar(int unicodeScalar, char* buffer, int bufferLength, out int numberOfCharactersWritten)
        => Inner.TryEncodeUnicodeScalar(unicodeScalar, buffer, bufferLength, out numberOfCharactersWritten);

    /// <inheritdoc />
    public override int FindFirstCharacterToEncodeUtf8(ReadOnlySpan<byte> utf8Text)
    {
        Current.Value?.OnText(utf8Text);
        return Inner.FindFirstCharacterToEncodeUtf8(utf8Text);
    }

    /// <inheritdoc />
    public override bool WillEncode(int unicodeScalar) => Inner.WillEncode(unicodeScalar);

    // The writer passes every text to one of the two Find methods above. The inner encoder reports ill-formed text there
    // as text to encode, so it always reaches one of the two methods below. Only these can tell that it is ill formed: a
    // converter may split a valid character between two WriteStringValueSegment calls, and isFinalBlock says whether
    // more follows.
    /// <inheritdoc />
    /// <exception cref="IllFormedTextException"><paramref name="source"/> holds an unpaired surrogate, and the current
    /// operation refuses it.</exception>
    public override OperationStatus Encode(
        ReadOnlySpan<char> source, Span<char> destination, out int charsConsumed, out int charsWritten, bool isFinalBlock = true)
    {
        if (Current.Value is { } operation && !IsWellFormed(source, isFinalBlock))
            operation.OnIllFormedText("unpaired surrogates");
        return Inner.Encode(source, destination, out charsConsumed, out charsWritten, isFinalBlock);
    }

    /// <inheritdoc />
    /// <exception cref="IllFormedTextException"><paramref name="utf8Source"/> is not valid UTF-8, and the current operation
    /// refuses it.</exception>
    public override OperationStatus EncodeUtf8(
        ReadOnlySpan<byte> utf8Source, Span<byte> utf8Destination, out int bytesConsumed, out int bytesWritten, bool isFinalBlock = true)
    {
        if (Current.Value is { } operation && !IsWellFormed(utf8Source, isFinalBlock))
            operation.OnIllFormedText("invalid UTF-8");
        return Inner.EncodeUtf8(utf8Source, utf8Destination, out bytesConsumed, out bytesWritten, isFinalBlock);
    }

    private static bool IsWellFormed(ReadOnlySpan<char> text, bool isFinalBlock)
    {
        while (!text.IsEmpty)
        {
            var status = Rune.DecodeFromUtf16(text, out _, out var length);
            if (status != OperationStatus.Done)
                return status == OperationStatus.NeedMoreData && !isFinalBlock;
            text = text[length..];
        }

        return true;
    }

    private static bool IsWellFormed(ReadOnlySpan<byte> utf8Text, bool isFinalBlock)
    {
        while (!utf8Text.IsEmpty)
        {
            var status = Rune.DecodeFromUtf8(utf8Text, out _, out var length);
            if (status != OperationStatus.Done)
                return status == OperationStatus.NeedMoreData && !isFinalBlock;
            utf8Text = utf8Text[length..];
        }

        return true;
    }
}

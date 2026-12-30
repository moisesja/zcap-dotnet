namespace ZcapLd.Core.Tests.Helpers;

/// <summary>The system clock, moved ahead or stopped at one instant.</summary>
internal sealed class AdjustableTimeProvider : TimeProvider
{
    public TimeSpan Ahead { get; set; }

    public DateTime? Fixed { get; set; }

    public override DateTimeOffset GetUtcNow() => Fixed is { } instant ? new(instant) : System.GetUtcNow() + Ahead;
}

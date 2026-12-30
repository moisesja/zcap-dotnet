using Xunit;

namespace ZcapLd.Core.Tests.Helpers;

/// <summary>
/// Gives the process a local time zone until it is disposed, so that a test about <see cref="DateTimeKind.Local"/>
/// proves something on a machine that runs in UTC, as CI does. The zone belongs to the whole process, so use it only in
/// <see cref="Collection"/>, which runs after the parallel tests. Windows ignores <c>TZ</c>; there the zone stays as it is.
/// </summary>
internal sealed class LocalTimeZone : IDisposable
{
    public const string Collection = "Changes the local time zone";

    private readonly string? _before = Environment.GetEnvironmentVariable("TZ");

    public LocalTimeZone(string id, int hoursFromUtcInWinter)
    {
        Set(id);
        var actual = TimeZoneInfo.Local.BaseUtcOffset;
        if (OperatingSystem.IsWindows() || actual == TimeSpan.FromHours(hoursFromUtcInWinter))
            return;
        Dispose();
        Assert.Fail($"The time zone '{id}' was not applied: the local zone is {actual} from UTC.");
    }

    public void Dispose() => Set(_before);

    private static void Set(string? id)
    {
        Environment.SetEnvironmentVariable("TZ", id);
        TimeZoneInfo.ClearCachedData();
    }
}

[CollectionDefinition(LocalTimeZone.Collection, DisableParallelization = true)]
public sealed class LocalTimeZoneCollection;

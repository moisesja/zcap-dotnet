using ZcapLd.Core.Services;

namespace ZcapLd.RevocationEndpointsDemo;

/// <summary>
/// Removes lapsed revocation records once an hour. The library ignores them but never deletes one (#195). The margin
/// is for a verifier that shares the database and whose clock is slow: it still counts a record that has lapsed here.
/// </summary>
public sealed class LapsedRevocationCleanup(IRevocationStore store, ILogger<LapsedRevocationCleanup> logger) : BackgroundService
{
    private static readonly TimeSpan Margin = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (store is not SqliteRevocationStore sqlite)
        {
            return;
        }

        using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
        do
        {
            try
            {
                var removed = await sqlite.DeleteLapsedAsync(DateTime.UtcNow - Margin, stoppingToken);
                logger.LogDebug("Removed {Count} lapsed revocation records", removed);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Lapsed revocation records could not be removed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}

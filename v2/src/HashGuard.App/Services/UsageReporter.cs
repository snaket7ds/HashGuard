using HashGuard.Core;

namespace HashGuard.App.Services;

/// <summary>
/// Anonymous usage reporting ("Send anonymous usage data" in Settings), the same events v1 sends:
/// install (once), start, a heartbeat every 5 minutes with firewall counts, scan totals and firewall
/// actions. Counts only: never file or program names, paths, hashes or addresses. Nothing is sent
/// while the setting is off, and switching it on starts reporting straight away.
/// </summary>
public sealed class UsageReporter
{
    private static readonly TimeSpan HeartbeatInterval = TimeSpan.FromMinutes(5);

    private readonly AppServices services;
    private readonly Lock gate = new();
    private CancellationTokenSource? heartbeat;

    public UsageReporter(AppServices services)
    {
        this.services = services;
        services.Scans.Completed += outcome =>
        {
            // Scans you start and the daily scan, like v1; background checks of single files would flood it.
            if (outcome.Kind is ScanKind.RunningApps or ScanKind.Files)
            {
                Send("scan_complete", HashGuardLogic.BuildScanCompleteTelemetry(
                    outcome.Results.Count, outcome.NeedsDecision.Count, outcome.Threats, outcome.Unknown, outcome.Errors));
            }
        };
        services.Network.FirewallActionTaken += (kind, count) =>
        {
            if (HashGuardLogic.BuildFirewallActionTelemetry(kind, count) is { } data)
            {
                Send("firewall_block", data);
            }
        };
    }

    /// <summary>Starts or stops reporting to match the setting. Call at start-up and when the setting changes.</summary>
    public void Apply()
    {
        lock (gate)
        {
            if (!Enabled)
            {
                heartbeat?.Cancel();
                heartbeat = null;
                return;
            }

            if (heartbeat is not null)
            {
                return;
            }

            heartbeat = new CancellationTokenSource();
            _ = RunAsync(heartbeat.Token);
        }
    }

    private bool Enabled => services.Settings.TelemetryEnabled && !string.IsNullOrWhiteSpace(AppConstants.TelemetryEndpointUrl);

    private async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (!services.Settings.AppInstallReported && await SendAsync("app_install", null, cancellationToken))
            {
                services.UpdateSettings(s => s.AppInstallReported = true);
            }

            await SendAsync("app_start", null, cancellationToken);
            using var timer = new PeriodicTimer(HeartbeatInterval);
            while (await timer.WaitForNextTickAsync(cancellationToken))
            {
                await SendAsync("app_ping", FirewallSnapshot(), cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Switched off.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            App.WriteCrashLog(ex);
        }
    }

    /// <summary>The Firewall page's numbers: monitoring on, programs online and not blocked, HashGuard's blocks.</summary>
    private Dictionary<string, object> FirewallSnapshot()
    {
        var network = services.Network;
        var online = network.Snapshot().Count(view => view.Online && !view.Blocked);
        return HashGuardLogic.BuildFirewallSnapshotTelemetry(services.Settings.NetworkMonitorEnabled, online, network.BlockedPaths().Count);
    }

    private void Send(string eventType, Dictionary<string, object> data) => _ = Task.Run(() => SendAsync(eventType, data, CancellationToken.None));

    private async Task<bool> SendAsync(string eventType, Dictionary<string, object>? data, CancellationToken cancellationToken)
    {
        if (!Enabled)
        {
            return false;
        }

        var installId = services.Settings.AnonymousInstallId;
        if (string.IsNullOrWhiteSpace(installId))
        {
            installId = Guid.NewGuid().ToString("N");
            var id = installId;
            services.UpdateSettings(s => s.AnonymousInstallId = string.IsNullOrWhiteSpace(s.AnonymousInstallId) ? id : s.AnonymousInstallId);
            installId = services.Settings.AnonymousInstallId;
        }

        return await TelemetryClient.SendAsync(AppConstants.TelemetryEndpointUrl, eventType, installId, services.Version.ToString(), data, cancellationToken);
    }
}

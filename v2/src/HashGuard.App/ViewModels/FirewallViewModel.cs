using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using HashGuard.App.Services;
using HashGuard.Core;

namespace HashGuard.App.ViewModels;

/// <summary>One program on the Firewall page; updated in place on every poll so the list doesn't flicker.</summary>
public sealed partial class FirewallAppViewModel(string path) : ObservableObject
{
    public string Path { get; } = path;

    public FirewallAppViewModel Self => this;

    [ObservableProperty] public partial NetworkAppView View { get; set; } = null!;

    public string Name => View.Name;

    public string Verdict => View.Verdict.Label;

    public string Signer => View.Signer;

    /// <summary>A valid signature: its publisher can be added to (or taken off) the trusted publishers list.</summary>
    public bool CanTrustSignature => View.Signed;

    public string TrustLabel => View.TrustedPublisher ? "Remove trust" : "Trust signature";

    public string TrustHint => !View.Signed
        ? View.Signer == "Not signed"
            ? "Not signed, so there's no publisher to trust. Whitelist it instead to keep it allowed."
            : "Its signature can't be verified, so its publisher can't be trusted. Whitelist it instead to keep it allowed."
        : View.TrustedPublisher
            ? $"Take {View.Signer} off your trusted publishers"
            : $"Add {View.Signer} to your trusted publishers: its signed files are treated as trusted and never blocked automatically";

    public bool Blocked => View.Blocked;

    public bool Online => View.Online;

    /// <summary>Blocking changes Windows Firewall rules, which needs administrator rights.</summary>
    public bool IsElevated => AppServices.Instance.Network.IsElevated;

    /// <summary>On your whitelist: always allowed, even when flagged.</summary>
    public bool AllowedByYou => View.AllowedByYou;

    /// <summary>Flagged and unblocked for now: blocked again when it closes.</summary>
    public bool UnblockedUntilClosed => View.UnblockedUntilClosed && !View.Blocked;

    /// <summary>Flagged malicious or suspicious: unblocking it asks whether to whitelist it.</summary>
    public bool Flagged => View.Verdict.Kind is NetworkVerdictKind.Malicious or NetworkVerdictKind.Suspicious;

    public string BlockLabel => View.Blocked ? "Unblock" : "Block";

    /// <summary>
    /// Whitelist is offered for a flagged program that isn't whitelisted yet, blocked or unblocked
    /// until it closes: it's the way to keep it allowed for good.
    /// </summary>
    public bool CanWhitelist => Flagged && !View.AllowedByYou;

    public string BlockHint => !IsElevated
        ? "Run HashGuard as administrator to block or unblock programs"
        : View.Blocked ? "Remove HashGuard's Windows Firewall rule for this program"
        : AllowedByYou ? "Take it off your whitelist and block it"
        : "Stop this program connecting, with a Windows Firewall rule";

    /// <summary>"Online", "Blocked", "Allowed by you · Online", "Idle · 5 min ago"…</summary>
    public string Status => View.Blocked
        ? View.Online ? "Blocked · connection still open" : "Blocked"
        : (AllowedByYou ? "Whitelisted · " : UnblockedUntilClosed ? "Unblocked until it closes · " : "") + (View.Online ? View.CurrentConnections == 1 ? "Online · 1 connection" : $"Online · {View.CurrentConnections} connections"
            : View.LastSeenUtc is { } seen ? $"Idle · {Age(DateTimeOffset.UtcNow - seen)}" : "Idle");

    /// <summary>The row's tag: what HashGuard does with it ("Blocked", "Whitelisted", "Unblocked until it closes"), or empty.</summary>
    public string StateTag => View.Blocked ? "Blocked" : AllowedByYou ? "Whitelisted" : UnblockedUntilClosed ? "Unblocked until it closes" : "";

    public bool HasStateTag => StateTag.Length > 0;

    /// <summary>Tag colour: neutral for blocked, green for whitelisted, amber for unblocked for now.</summary>
    public ActivityKind StateTone => View.Blocked ? ActivityKind.Firewall : AllowedByYou ? ActivityKind.Clean : ActivityKind.Suspicious;

    /// <summary>The row's plain status beside the tag: "Online · 1 connection", "Idle · 5 min ago"…</summary>
    public string Connection => View.Online
        ? View.CurrentConnections == 1 ? "Online · 1 connection" : $"Online · {View.CurrentConnections} connections"
        : View.Blocked ? "No connection"
        : View.LastSeenUtc is { } seen ? $"Idle · {Age(DateTimeOffset.UtcNow - seen)}" : "Idle";
    public string ConnectedTo => View.Endpoints.Count == 0
        ? "No connections seen this session"
        : View.Endpoints[0].Display + (View.Endpoints.Count > 1 ? $" and {View.Endpoints.Count - 1} more" : "");

    /// <summary>The tone of the row's tile: danger for flagged or blocked, attention for untrusted, good otherwise.</summary>
    public ActivityKind Tone => View.Verdict.Kind is NetworkVerdictKind.Malicious ? ActivityKind.Threat
        : View.Blocked ? ActivityKind.Firewall
        : View.Verdict.Kind is NetworkVerdictKind.Suspicious || View.Untrusted ? ActivityKind.Suspicious
        : ActivityKind.Clean;

    public string Glyph => View.Blocked ? "" : View.Online ? "" : "";

    public IReadOnlyList<EndpointRow> Endpoints => [.. View.Endpoints.Select(e => new EndpointRow(
        e.Host.Length > 0 ? e.Host : e.Address,
        NetworkEndpoint.FormatEndpoint(e.Address, e.Port),
        e.Scope == RemoteScope.Lan ? "Local network" : "Internet",
        e.LastSeenUtc.LocalDateTime.ToString("T", CultureInfo.CurrentCulture)))];

    partial void OnViewChanged(NetworkAppView value)
    {
        OnPropertyChanged(nameof(Name));
        OnPropertyChanged(nameof(Verdict));
        OnPropertyChanged(nameof(Signer));
        OnPropertyChanged(nameof(CanTrustSignature));
        OnPropertyChanged(nameof(TrustLabel));
        OnPropertyChanged(nameof(TrustHint));
        OnPropertyChanged(nameof(Blocked));
        OnPropertyChanged(nameof(AllowedByYou));
        OnPropertyChanged(nameof(Flagged));
        OnPropertyChanged(nameof(UnblockedUntilClosed));
        OnPropertyChanged(nameof(CanWhitelist));
        OnPropertyChanged(nameof(Online));
        OnPropertyChanged(nameof(BlockLabel));
        OnPropertyChanged(nameof(BlockHint));
        OnPropertyChanged(nameof(Status));
        OnPropertyChanged(nameof(StateTag));
        OnPropertyChanged(nameof(HasStateTag));
        OnPropertyChanged(nameof(StateTone));
        OnPropertyChanged(nameof(Connection));
        OnPropertyChanged(nameof(ConnectedTo));
        OnPropertyChanged(nameof(Tone));
        OnPropertyChanged(nameof(Glyph));
        OnPropertyChanged(nameof(Endpoints));
    }

    private static string Age(TimeSpan age) =>
        age.TotalSeconds < 60 ? "just now"
        : age.TotalMinutes < 60 ? $"{(int)age.TotalMinutes} min ago"
        : age.TotalHours < 24 ? $"{(int)age.TotalHours} h ago"
        : $"{(int)age.TotalDays} d ago";
}

public sealed record EndpointRow(string Host, string Address, string Network, string LastSeen);

/// <summary>
/// The Firewall page: programs using the network, newest picture every second while the page is
/// open, with Block and Unblock. Filtering and the snapshot happen off the UI thread.
/// </summary>
public sealed partial class FirewallViewModel : ObservableObject
{
    private readonly Dictionary<string, FirewallAppViewModel> byPath = new(StringComparer.OrdinalIgnoreCase);
    private bool refreshing;

    public ObservableCollection<FirewallAppViewModel> Apps { get; } = [];

    [ObservableProperty] public partial FirewallAppViewModel? Selected { get; set; }
    [ObservableProperty] public partial string Search { get; set; } = "";
    [ObservableProperty] public partial bool HideTrusted { get; set; }
    /// <summary>
    /// The list shows what's ticked: Show idle (ran this session, now closed), Blocked, Whitelisted
    /// (running or not), together. With none of them ticked, the programs running now.
    /// Hide trusted publishers applies on top of any of them.
    /// </summary>
    [ObservableProperty] public partial bool ShowIdle { get; set; }

    [ObservableProperty] public partial bool ShowBlocked { get; set; }

    [ObservableProperty] public partial bool ShowWhitelisted { get; set; }
    [ObservableProperty] public partial string Summary { get; set; } = "";
    [ObservableProperty] public partial string EmptyText { get; set; } = "Watching for connections…";
    [ObservableProperty] public partial bool IsEmpty { get; set; } = true;
    [ObservableProperty] public partial string? FirewallWarning { get; set; }

    public bool HasSelection => Selected is not null;

    public bool IsElevated => AppServices.Instance.Network.IsElevated;

    public bool MonitorOff => !AppServices.Instance.Settings.NetworkMonitorEnabled;

    partial void OnSelectedChanged(FirewallAppViewModel? value) => OnPropertyChanged(nameof(HasSelection));

    partial void OnSearchChanged(string value) => _ = RefreshAsync();

    partial void OnHideTrustedChanged(bool value) => _ = RefreshAsync();

    partial void OnShowIdleChanged(bool value) => _ = RefreshAsync();

    partial void OnShowBlockedChanged(bool value) => _ = RefreshAsync();

    partial void OnShowWhitelistedChanged(bool value) => _ = RefreshAsync();

    public async Task LoadAsync()
    {
        OnPropertyChanged(nameof(IsElevated));
        OnPropertyChanged(nameof(MonitorOff));
        var state = await Task.Run(AppServices.Instance.Network.ProfileState);
        FirewallWarning = state.AllActiveProfilesEnabled ? null : state.Description;
        await RefreshAsync();
    }

    /// <summary>Brings the list up to date, keeping the selection and the order of untouched rows where possible.</summary>
    public async Task RefreshAsync()
    {
        if (refreshing)
        {
            return;
        }

        refreshing = true;
        try
        {
            var search = Search.Trim();
            var hideTrusted = HideTrusted;
            var showIdle = ShowIdle;
            var showBlocked = ShowBlocked;
            var showWhitelisted = ShowWhitelisted;
            var (views, total, online) = await Task.Run(() =>
            {
                var all = AppServices.Instance.Network.Snapshot();
                var runningPaths = ProcessCollector.RunningPaths();
                var anyCategory = showIdle || showBlocked || showWhitelisted;
                bool Running(NetworkAppView view) => view.Online || runningPaths.Contains(view.Path);
                // Idle: it ran this session (it was seen) and it's closed now.
                bool Idle(NetworkAppView view) => view.LastSeenUtc is not null && !Running(view);
                var self = Environment.ProcessPath;
                var shown = all.Where(view =>
                        // HashGuard itself (its own reputation lookups) isn't something to review here.
                        !FirewallRules.PathsEqual(view.Path, self) &&
                        (anyCategory
                            ? (showIdle && Idle(view)) || (showBlocked && view.Blocked) || (showWhitelisted && view.AllowedByYou)
                            : Running(view))
                        && !(hideTrusted && view.TrustedPublisher && !view.Blocked && view.Verdict.Kind is not (NetworkVerdictKind.Malicious or NetworkVerdictKind.Suspicious))
                        && (search.Length == 0
                            || view.Path.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || view.Signer.Contains(search, StringComparison.OrdinalIgnoreCase)
                            || view.Endpoints.Any(e => e.Display.Contains(search, StringComparison.OrdinalIgnoreCase))))
                    .ToList();
                return (shown, all.Count, all.Count(v => v.Online));
            });

            Apply(views);
            Summary = total == 0 ? "" : $"{online.ToString("N0", CultureInfo.CurrentCulture)} online now · {total.ToString("N0", CultureInfo.CurrentCulture)} seen this session";
            IsEmpty = Apps.Count == 0;
            EmptyText = total == 0
                ? MonitorOff ? "Network watching is off. Turn it on in Settings, or keep this page open to watch for now." : "Watching for connections… programs appear here as soon as they go online."
                : "No program matches this filter.";
        }
        finally
        {
            refreshing = false;
        }
    }

    private void Apply(List<NetworkAppView> views)
    {
        // Moving a row makes the list drop its selection (and write null back here), so put it back after.
        var selected = Selected;
        ApplyRows(views);
        if (selected is not null && byPath.ContainsKey(selected.Path) && !ReferenceEquals(Selected, selected))
        {
            Selected = selected;
        }
    }

    private void ApplyRows(List<NetworkAppView> views)
    {
        var wanted = new HashSet<string>(views.Select(v => v.Path), StringComparer.OrdinalIgnoreCase);
        for (var i = Apps.Count - 1; i >= 0; i--)
        {
            if (!wanted.Contains(Apps[i].Path))
            {
                byPath.Remove(Apps[i].Path);
                Apps.RemoveAt(i);
            }
        }

        for (var i = 0; i < views.Count; i++)
        {
            if (!byPath.TryGetValue(views[i].Path, out var item))
            {
                item = new FirewallAppViewModel(views[i].Path);
                byPath[item.Path] = item;
            }

            if (!ReferenceEquals(item.View, views[i]))
            {
                item.View = views[i];
            }

            var at = Apps.IndexOf(item);
            if (at == -1)
            {
                Apps.Insert(i, item);
            }
            else if (at != i)
            {
                Apps.Move(at, i);
            }
        }

        if (Selected is not null && !byPath.ContainsKey(Selected.Path))
        {
            Selected = null;
        }
    }

    /// <summary>Blocks the program; returns an error message, or null when it worked.</summary>
    public async Task<string?> BlockAsync(FirewallAppViewModel app, bool alsoInbound)
    {
        try
        {
            await Task.Run(() => AppServices.Instance.Network.Block(app.Path, alsoInbound));
            await RefreshAsync();
            return null;
        }
        catch (Exception ex)
        {
            return ex is System.Runtime.InteropServices.COMException ? $"Windows Firewall refused the rule: {ex.Message}" : ex.Message;
        }
    }

    /// <summary>Unblocks the program; returns an error message, or null when it worked.</summary>
    public async Task<string?> UnblockAsync(FirewallAppViewModel app, bool whitelist = false)
    {
        try
        {
            var removed = await Task.Run(() => AppServices.Instance.Network.Unblock(app.Path, whitelist));
            await RefreshAsync();
            return removed == 0 ? "HashGuard found no rule of its own for this program. It may have been removed in Windows Firewall already." : null;
        }
        catch (Exception ex)
        {
            return ex is System.Runtime.InteropServices.COMException ? $"Windows Firewall refused the change: {ex.Message}" : ex.Message;
        }
    }

    /// <summary>Adds the program's signer to the trusted publishers list, or takes it off.</summary>
    public async Task ToggleTrustedSignerAsync(FirewallAppViewModel app)
    {
        var signer = app.View.Signer;
        var services = AppServices.Instance;
        var trusted = app.View.TrustedPublisher;
        await Task.Run(() =>
        {
            services.UpdateSettings(settings =>
            {
                if (trusted)
                {
                    settings.TrustedPublishers.RemoveAll(publisher => HashGuardLogic.PublisherEquals(publisher, signer));
                }
                else if (!settings.TrustedPublishers.Any(publisher => HashGuardLogic.PublisherEquals(publisher, signer)))
                {
                    settings.TrustedPublishers.Add(signer);
                }
            });
            services.Network.ForgetAssessments();
        });
        await RefreshAsync();
    }
    /// <summary>Puts the program on the whitelist (always allowed); returns a message to show, or null.</summary>
    public async Task<string?> WhitelistAsync(string path)
    {
        try
        {
            var message = await Task.Run(() => AppServices.Instance.Network.Whitelist(path));
            await RefreshAsync();
            return message;
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
    }

    /// <summary>Takes the program off the whitelist; it's blocked straight away if it's still flagged malicious.</summary>
    public async Task<AutoBlockOutcome> RemoveFromWhitelistAsync(string path)
    {
        var outcome = await Task.Run(() => AppServices.Instance.Network.StopAllowing(path));
        await RefreshAsync();
        return outcome;
    }

    /// <summary>Removes every HashGuard rule; returns a message to show.</summary>
    public async Task<string> RemoveAllAsync()
    {
        try
        {
            var removed = await Task.Run(AppServices.Instance.Network.RemoveAllRules);
            await RefreshAsync();
            return removed == 0 ? "HashGuard has no Windows Firewall rules right now." : removed == 1 ? "Removed 1 rule." : $"Removed {removed} rules.";
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
    }
}

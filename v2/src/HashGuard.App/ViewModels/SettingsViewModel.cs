using System.Collections.ObjectModel;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using HashGuard.App.Services;
using HashGuard.Core;

namespace HashGuard.App.ViewModels;

/// <summary>
/// Settings: every change is saved straight away (keys and numbers after a short pause, from the
/// page). Only settings v2 acts on are shown; the rest stay untouched in settings.json.
/// </summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private bool loading;

    [ObservableProperty] public partial bool VirusTotalEnabled { get; set; }
    [ObservableProperty] public partial bool MetaDefenderEnabled { get; set; }
    [ObservableProperty] public partial bool CymruEnabled { get; set; }
    [ObservableProperty] public partial bool FreeApiLimits { get; set; }
    [ObservableProperty] public partial bool UploadUnknown { get; set; }
    [ObservableProperty] public partial double DelaySeconds { get; set; }
    [ObservableProperty] public partial double TimeoutSeconds { get; set; }
    [ObservableProperty] public partial bool HashCacheEnabled { get; set; }
    [ObservableProperty] public partial bool DeltaScanEnabled { get; set; }
    [ObservableProperty] public partial int ThemeIndex { get; set; }
    [ObservableProperty] public partial bool AutoProcessScan { get; set; }
    [ObservableProperty] public partial bool ScanAllFiles { get; set; }

    /// <summary>The user accepted the file-watching explanation (v1's ScanAllFilesAcknowledged).</summary>
    public bool ScanAllFilesAcknowledged { get; private set; }

    [ObservableProperty] public partial bool NetworkMonitorEnabled { get; set; }
    [ObservableProperty] public partial int NotifyModeIndex { get; set; }
    [ObservableProperty] public partial bool AutoBlockMalicious { get; set; }

    public bool IsElevated => AppServices.Instance.Network.IsElevated;

    [ObservableProperty] public partial bool AutoUpdateChecks { get; set; }
    [ObservableProperty] public partial string UpdateStatus { get; set; } = "";
    [ObservableProperty] public partial bool UpdateBusy { get; set; }
    [ObservableProperty] public partial UpdateOffer? Offer { get; set; }

    public string VersionText => $"HashGuard {AppServices.Instance.Version}";

    public bool HasOffer => Offer is not null;

    public bool CanCheck => !UpdateBusy;

    partial void OnOfferChanged(UpdateOffer? value) => OnPropertyChanged(nameof(HasOffer));

    partial void OnUpdateBusyChanged(bool value) => OnPropertyChanged(nameof(CanCheck));

    partial void OnAutoUpdateChecksChanged(bool value) => Save();

    /// <summary>"Send anonymous usage data": counts only, never names, paths or hashes.</summary>
    [ObservableProperty] public partial bool TelemetryEnabled { get; set; }

    partial void OnTelemetryEnabledChanged(bool value)
    {
        Save();
        if (!loading)
        {
            AppServices.Instance.Usage.Apply();
        }
    }

    /// <summary>0 = stable (full releases only), 1 = beta (previews too).</summary>
    [ObservableProperty] public partial int UpdateChannelIndex { get; set; }

    /// <summary>The saved choice; empty until you pick one, so the channel follows this build.</summary>
    private string updateChannel = "";

    partial void OnUpdateChannelIndexChanged(int value)
    {
        if (loading || value < 0)
        {
            return;
        }

        updateChannel = value == 1 ? UpdateChannels.Beta : UpdateChannels.Stable;
        Save();

        // An offer from the other channel may not apply any more.
        AppServices.Instance.ForgetUpdate();
        Offer = null;
        UpdateStatus = value == 1
            ? "Beta channel: you'll be offered previews and full releases. Check now to look."
            : "Stable channel: you'll be offered full releases only. Check now to look.";
    }

    public async Task CheckForUpdateAsync()
    {
        UpdateBusy = true;
        UpdateStatus = "Checking…";
        try
        {
            Offer = await AppServices.Instance.CheckForUpdateAsync();
            UpdateStatus = Offer is null ? $"Up to date, as of {DateTime.Now:HH:mm}." : $"HashGuard {Offer.Version} is available.";
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException or System.Text.Json.JsonException)
        {
            UpdateStatus = $"Couldn't check: {ex.Message}";
        }
        finally
        {
            UpdateBusy = false;
        }
    }

    /// <summary>Downloads, checks and starts installing the update; returns true when HashGuard should now exit.</summary>
    public async Task<bool> InstallUpdateAsync()
    {
        if (Offer is not { } offer)
        {
            return false;
        }

        UpdateBusy = true;
        try
        {
            var started = await AppServices.Instance.DownloadAndInstallAsync(offer, new Progress<string>(text => UpdateStatus = text));
            UpdateStatus = started ? "Installing… HashGuard restarts in a moment." : "Installing needs administrator permission, which was declined.";
            return started;
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or IOException or UnauthorizedAccessException or TaskCanceledException)
        {
            UpdateStatus = ex.Message;
            return false;
        }
        finally
        {
            UpdateBusy = false;
        }
    }

    // Windows integration: read from Windows itself, applied by the page when switched.
    [ObservableProperty] public partial bool StartWithWindows { get; set; }
    [ObservableProperty] public partial bool StartMinimized { get; set; }
    [ObservableProperty] public partial bool RunElevated { get; set; }
    [ObservableProperty] public partial bool DailyScan { get; set; }
    [ObservableProperty] public partial double DailyScanHour { get; set; } = 12;
    [ObservableProperty] public partial bool RightClickMenu { get; set; }
    [ObservableProperty] public partial string? StartupOwner { get; set; }
    [ObservableProperty] public partial string? DailyScanOwner { get; set; }
    [ObservableProperty] public partial string? RightClickOwner { get; set; }
    [ObservableProperty] public partial bool IntegrationReady { get; set; }

    public bool CanChangeStartup => IntegrationReady && StartupOwner is null;

    public bool CanChangeDailyScan => IntegrationReady && DailyScanOwner is null;

    public bool CanChangeRightClick => IntegrationReady && RightClickOwner is null;

    partial void OnIntegrationReadyChanged(bool value) => RaiseCanChange();

    partial void OnStartupOwnerChanged(string? value) => RaiseCanChange();

    partial void OnDailyScanOwnerChanged(string? value) => RaiseCanChange();

    partial void OnRightClickOwnerChanged(string? value) => RaiseCanChange();

    private void RaiseCanChange()
    {
        OnPropertyChanged(nameof(CanChangeStartup));
        OnPropertyChanged(nameof(CanChangeDailyScan));
        OnPropertyChanged(nameof(CanChangeRightClick));
    }

    partial void OnStartMinimizedChanged(bool value) => Save();

    /// <summary>Reads what is registered with Windows (Task Scheduler is slow, so off the UI thread).</summary>
    public async Task LoadIntegrationAsync()
    {
        IntegrationReady = false;
        var status = await Task.Run(AppServices.Instance.Integration.Read);
        StartWithWindows = status.StartWithWindows;
        DailyScan = status.DailyScan;
        RightClickMenu = status.RightClickMenu;
        StartupOwner = status.StartupOwner;
        DailyScanOwner = status.DailyScanOwner;
        RightClickOwner = status.RightClickOwner;
        IntegrationReady = true;
    }

    /// <summary>Applies one Windows setting; returns a message for an error, or null.</summary>
    public async Task<string?> ApplyIntegrationAsync(Func<WindowsIntegration, string?> apply)
    {
        try
        {
            await Task.Run(() => apply(AppServices.Instance.Integration));
            Save();
            return null;
        }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            return ex.Message;
        }
        finally
        {
            await LoadIntegrationAsync();
        }
    }
    [ObservableProperty] public partial string VirusTotalKey { get; set; } = "";
    [ObservableProperty] public partial string MetaDefenderKey { get; set; } = "";
    [ObservableProperty] public partial string SavedText { get; set; } = "";
    [ObservableProperty] public partial string NewPublisher { get; set; } = "";

    public ObservableCollection<string> TrustedPublishers { get; } = [];

    public ObservableCollection<string> IgnoredHashes { get; } = [];

    public ObservableCollection<string> IgnoredPaths { get; } = [];

    public bool HasIgnored => IgnoredHashes.Count + IgnoredPaths.Count > 0;

    /// <summary>Programs you unblocked or ignored, which auto-block leaves alone until the file changes.</summary>
    public ObservableCollection<AllowedProgramView> AllowedPrograms { get; } = [];

    [ObservableProperty] public partial string AllowedStatus { get; set; } = "";

    /// <summary>Re-reads the allowed programs from the saved settings (one row per program).</summary>
    public void LoadAllowedPrograms()
    {
        AllowedPrograms.Clear();
        foreach (var path in AppServices.Instance.Settings.AutoBlockExceptions
            .Select(HashGuardLogic.AutoBlockExceptionPath)
            .OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase))
        {
            AllowedPrograms.Add(AllowedProgramView.For(path));
        }
    }

    /// <summary>Forgets that you allowed it, and blocks it now if it's still flagged malicious.</summary>
    public async Task BlockAgainAsync(AllowedProgramView program)
    {
        var services = AppServices.Instance;
        var outcome = await Task.Run(() => services.Network.StopAllowing(program.Path));
        LoadAllowedPrograms();
        var name = program.Name;
        AllowedStatus = outcome switch
        {
            AutoBlockOutcome.Blocked => $"{name} is blocked from the internet again.",
            AutoBlockOutcome.AlreadyBlocked => $"{name} is no longer allowed, and it's already blocked in Windows Firewall.",
            AutoBlockOutcome.NotAdministrator => $"{name} is no longer allowed. HashGuard isn't running as administrator, so it can't block it yet; it will once it is.",
            AutoBlockOutcome.AutoBlockOff => $"{name} is no longer allowed. Automatic blocking is off (Firewall tab), so block it on the Firewall page.",
            AutoBlockOutcome.NotScanned => $"{name} is no longer allowed, but HashGuard has no scan result for it now, so it wasn't blocked. Scan it, or block it on the Firewall page.",
            AutoBlockOutcome.NotMalicious => $"{name} is no longer allowed. Its latest scan doesn't flag it malicious, so it wasn't blocked; it will be if a scan does.",
            AutoBlockOutcome.TrustedSigner => $"{name} is no longer allowed. It's signed by a publisher on your trusted list, so it isn't blocked automatically; block it on the Firewall page if you want.",
            AutoBlockOutcome.FileMissing => $"{name} is no longer allowed. Its file isn't there any more, so there's nothing to block.",
            AutoBlockOutcome.Failed => $"{name} is no longer allowed, but Windows Firewall refused the block. See the firewall log, or block it on the Firewall page.",
            _ => $"{name} is no longer allowed.",
        };
    }

    public string VirusTotalKeyStatus => KeyStatus(VirusTotalEnabled, VirusTotalKey);

    public string MetaDefenderKeyStatus => KeyStatus(MetaDefenderEnabled, MetaDefenderKey);

    public void Load()
    {
        loading = true;
        try
        {
            var services = AppServices.Instance;
            var s = services.Settings;
            var k = services.Keys;
            VirusTotalEnabled = s.VirusTotalEnabled;
            MetaDefenderEnabled = s.MetaDefenderEnabled;
            CymruEnabled = s.MhrEnabled;
            FreeApiLimits = s.FreeApiLimits;
            UploadUnknown = s.UploadUnknown;
            DelaySeconds = s.DelaySeconds;
            TimeoutSeconds = s.TimeoutSeconds;
            HashCacheEnabled = s.HashCacheEnabled;
            DeltaScanEnabled = s.DeltaScanEnabled;
            ThemeIndex = ThemeIndexOf(s);
            AutoUpdateChecks = s.AutoUpdateChecks;
            TelemetryEnabled = s.TelemetryEnabled;
            updateChannel = s.UpdateChannel;
            UpdateChannelIndex = UpdateChannels.Effective(s.UpdateChannel, AppServices.Instance.Version) == UpdateChannels.Beta ? 1 : 0;
            Offer = AppServices.Instance.AvailableUpdate;
            StartMinimized = s.StartMinimized;
            RunElevated = s.RunElevated;
            DailyScanHour = s.ScheduledScanHour;
            AutoProcessScan = s.AutoProcessScan;
            ScanAllFilesAcknowledged = s.ScanAllFilesAcknowledged;
            ScanAllFiles = s.ScanAllFiles;
            NetworkMonitorEnabled = s.NetworkMonitorEnabled;
            NotifyModeIndex = NetworkNotifyModes.Normalize(s.NetworkNotifyMode) switch
            {
                NetworkNotifyModes.NewApps => 1,
                NetworkNotifyModes.Never => 2,
                _ => 0,
            };
            AutoBlockMalicious = s.AutoBlockMalicious;
            VirusTotalKey = k.VirusTotal;
            MetaDefenderKey = k.MetaDefender;
            Reset(TrustedPublishers, s.TrustedPublishers.OrderBy(p => p, StringComparer.OrdinalIgnoreCase));
            Reset(IgnoredHashes, services.IgnoreList.Hashes.Order(StringComparer.OrdinalIgnoreCase));
            Reset(IgnoredPaths, services.IgnoreList.Paths.Order(StringComparer.OrdinalIgnoreCase));
            LoadAllowedPrograms();
            OnPropertyChanged(nameof(HasIgnored));
            SavedText = "";
        }
        finally
        {
            loading = false;
        }
    }

    // Toggles save at once.
    partial void OnVirusTotalEnabledChanged(bool value) => SaveAndRefreshKeyStatus();
    partial void OnMetaDefenderEnabledChanged(bool value) => SaveAndRefreshKeyStatus();
    partial void OnCymruEnabledChanged(bool value) => Save();
    partial void OnFreeApiLimitsChanged(bool value) => Save();
    partial void OnUploadUnknownChanged(bool value) => Save();
    partial void OnHashCacheEnabledChanged(bool value) => Save();
    partial void OnDeltaScanEnabledChanged(bool value) => Save();
    partial void OnAutoProcessScanChanged(bool value) => Save();

    // Turning file watching on waits for the page's explanation to be accepted (AcceptFileWatching).
    partial void OnScanAllFilesChanged(bool value)
    {
        if (!value || ScanAllFilesAcknowledged)
        {
            Save();
        }
    }

    /// <summary>The user accepted the explanation: remember it and switch file watching on.</summary>
    public void AcceptFileWatching()
    {
        ScanAllFilesAcknowledged = true;
        ScanAllFiles = true;
        Save();
    }

    partial void OnNetworkMonitorEnabledChanged(bool value) => Save();
    partial void OnNotifyModeIndexChanged(int value) => Save();
    partial void OnAutoBlockMaliciousChanged(bool value) => Save();

    partial void OnThemeIndexChanged(int value)
    {
        App.MainWindow?.ApplyTheme(ThemeName(value));
        Save();
    }

    partial void OnVirusTotalKeyChanged(string value) => OnPropertyChanged(nameof(VirusTotalKeyStatus));

    partial void OnMetaDefenderKeyChanged(string value) => OnPropertyChanged(nameof(MetaDefenderKeyStatus));

    /// <summary>Saves everything on the page; the page calls this for keys and numbers after typing pauses.</summary>
    public void Save()
    {
        if (loading)
        {
            return;
        }

        var services = AppServices.Instance;
        var settings = Clone(services.Settings);
        settings.VirusTotalEnabled = VirusTotalEnabled;
        settings.MetaDefenderEnabled = MetaDefenderEnabled;
        settings.MhrEnabled = CymruEnabled;
        settings.FreeApiLimits = FreeApiLimits;
        settings.UploadUnknown = UploadUnknown;
        settings.DelaySeconds = (int)Math.Clamp(double.IsNaN(DelaySeconds) ? 16 : DelaySeconds, 0, 600);
        settings.TimeoutSeconds = (int)Math.Clamp(double.IsNaN(TimeoutSeconds) ? 60 : TimeoutSeconds, 5, 600);
        settings.HashCacheEnabled = HashCacheEnabled;
        settings.DeltaScanEnabled = DeltaScanEnabled;
        settings.UseSystemDefaultColors = ThemeIndex == 0;
        settings.ColorMode = ThemeName(ThemeIndex);
        settings.TrustedPublishers = [.. TrustedPublishers];
        settings.AutoUpdateChecks = AutoUpdateChecks;
        settings.TelemetryEnabled = TelemetryEnabled;
        settings.UpdateChannel = updateChannel;
        settings.StartMinimized = StartMinimized;
        settings.RunElevated = RunElevated;
        settings.ScheduledDailyScan = IntegrationReady ? DailyScan : settings.ScheduledDailyScan;
        settings.ScheduledScanHour = (int)Math.Clamp(double.IsNaN(DailyScanHour) ? 12 : DailyScanHour, 0, 23);
        settings.AutoProcessScan = AutoProcessScan;
        settings.ScanAllFilesAcknowledged = ScanAllFilesAcknowledged;
        settings.ScanAllFiles = ScanAllFiles && ScanAllFilesAcknowledged;
        settings.NetworkMonitorEnabled = NetworkMonitorEnabled;
        settings.NetworkNotifyMode = NotifyModeIndex switch
        {
            1 => NetworkNotifyModes.NewApps,
            2 => NetworkNotifyModes.Never,
            _ => NetworkNotifyModes.Untrusted,
        };
        settings.AutoBlockMalicious = AutoBlockMalicious;
        try
        {
            services.Save(settings, new ApiKeys(VirusTotalKey.Trim(), MetaDefenderKey.Trim()));
            services.NotifyFindingsChanged();
            SavedText = $"Saved {DateTime.Now:HH:mm:ss}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SavedText = $"Couldn't save: {ex.Message}";
        }
    }

    public void AddPublisher()
    {
        var name = HashGuardLogic.NormalizePublisher(NewPublisher);
        if (name.Length == 0 || TrustedPublishers.Any(p => HashGuardLogic.PublisherEquals(p, name)))
        {
            NewPublisher = "";
            return;
        }

        var index = TrustedPublishers.TakeWhile(p => string.Compare(p, name, StringComparison.OrdinalIgnoreCase) < 0).Count();
        TrustedPublishers.Insert(index, name);
        NewPublisher = "";
        Save();
    }

    public void RemovePublisher(string name)
    {
        TrustedPublishers.Remove(name);
        Save();
    }

    public void RemoveIgnoredHash(string hash)
    {
        AppServices.Instance.IgnoreList.RemoveHash(hash);
        IgnoredHashes.Remove(hash);
        OnPropertyChanged(nameof(HasIgnored));
        SavedText = $"Saved {DateTime.Now:HH:mm:ss}";
    }

    public void RemoveIgnoredPath(string path)
    {
        AppServices.Instance.IgnoreList.RemovePath(path);
        IgnoredPaths.Remove(path);
        OnPropertyChanged(nameof(HasIgnored));
        SavedText = $"Saved {DateTime.Now:HH:mm:ss}";
    }

    /// <summary>The theme in settings.json terms: v1's "use system colours" flag, else light or dark.</summary>
    public static string ThemeOf(AppSettings settings) => ThemeName(ThemeIndexOf(settings));

    private static int ThemeIndexOf(AppSettings settings) =>
        settings.UseSystemDefaultColors || settings.ColorMode == AppConstants.ColorModeSystem ? 0
        : settings.ColorMode == AppConstants.ColorModeDark ? 2
        : 1;

    private static string ThemeName(int index) => index switch
    {
        1 => AppConstants.ColorModeLight,
        2 => AppConstants.ColorModeDark,
        _ => AppConstants.ColorModeSystem,
    };

    private void SaveAndRefreshKeyStatus()
    {
        OnPropertyChanged(nameof(VirusTotalKeyStatus));
        OnPropertyChanged(nameof(MetaDefenderKeyStatus));
        Save();
    }

    private static string KeyStatus(bool enabled, string key) =>
        key.Trim().Length > 0 ? "Key saved, encrypted for your Windows account."
        : enabled ? "No key yet: this source is skipped until you add one."
        : "No key.";

    private static AppSettings Clone(AppSettings settings) =>
        JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(settings)) ?? new AppSettings();

    private static void Reset(ObservableCollection<string> target, IEnumerable<string> items)
    {
        target.Clear();
        foreach (var item in items)
        {
            target.Add(item);
        }
    }
}

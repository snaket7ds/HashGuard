using HashGuard.App.ViewModels;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;

namespace HashGuard.App.Pages;

public sealed partial class SettingsPage : Page
{
    private readonly DispatcherQueueTimer saveTimer;
    private bool loading;

    public SettingsViewModel ViewModel { get; } = new();

    public SettingsPage()
    {
        InitializeComponent();

        // Keys and numbers save once typing pauses, not on every keystroke.
        saveTimer = DispatcherQueue.CreateTimer();
        saveTimer.Interval = TimeSpan.FromMilliseconds(700);
        saveTimer.IsRepeating = false;
        saveTimer.Tick += (_, _) => ViewModel.Save();
        Unloaded += (_, _) =>
        {
            if (saveTimer.IsRunning)
            {
                saveTimer.Stop();
                ViewModel.Save();
            }
        };
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        loading = true;
        ViewModel.Load();
        VirusTotalKeyBox.Password = ViewModel.VirusTotalKey;
        MetaDefenderKeyBox.Password = ViewModel.MetaDefenderKey;
        loading = false;
        _ = ViewModel.LoadIntegrationAsync();
    }

    private bool applying;

    /// <summary>Applies a Windows setting the user switched; a failure is explained and the switches re-read.</summary>
    private async Task ApplyAsync(Func<HashGuard.Core.WindowsIntegration, string?> apply)
    {
        if (!ViewModel.IntegrationReady || applying)
        {
            return; // A value loaded from Windows, or a change already being applied.
        }

        applying = true;
        try
        {
            if (await ViewModel.ApplyIntegrationAsync(apply) is { } error)
            {
                await new ContentDialog { XamlRoot = XamlRoot, Title = "Windows didn't take the change", Content = error, CloseButtonText = "OK" }.ShowAsync();
            }
        }
        finally
        {
            applying = false;
        }
    }

    private async void StartWithWindows_Toggled(object sender, RoutedEventArgs e)
    {
        var on = StartWithWindowsSwitch.IsOn;
        var elevated = ViewModel.RunElevated;
        await ApplyAsync(integration => integration.SetStartWithWindows(on, elevated));
    }

    private async void RunElevated_Toggled(object sender, RoutedEventArgs e)
    {
        if (loading || applying)
        {
            return;
        }

        ViewModel.Save();
        // Start at sign-in follows: the elevated task when on (and allowed), the Run key when off.
        if (ViewModel.StartWithWindows && ViewModel.CanChangeStartup)
        {
            var elevated = RunElevatedSwitch.IsOn;
            await ApplyAsync(integration => integration.SetStartWithWindows(true, elevated));
        }
    }

    private async void DailyScan_Toggled(object sender, RoutedEventArgs e)
    {
        var on = DailyScanSwitch.IsOn;
        var hour = (int)(double.IsNaN(ViewModel.DailyScanHour) ? 12 : ViewModel.DailyScanHour);
        var elevated = ViewModel.RunElevated;
        await ApplyAsync(integration =>
        {
            integration.SetDailyScan(on, hour, elevated);
            return null;
        });
    }

    /// <summary>The 24 whole hours from midnight to 11 PM, in the Windows time format (12- or 24-hour).</summary>
    public static IReadOnlyList<string> DailyScanTimes { get; } = Enumerable.Range(0, 24)
        .Select(hour =>
        {
            var time = DateTime.Today.AddHours(hour).ToString("t", System.Globalization.CultureInfo.CurrentCulture);
            return hour switch
            {
                0 => $"{time} (midnight)",
                12 => $"{time} (noon)",
                _ => time,
            };
        })
        .ToArray();

    public static int HourIndex(double hour) => double.IsNaN(hour) ? 12 : Math.Clamp((int)hour, 0, 23);

    private async void DailyHour_Changed(object sender, SelectionChangedEventArgs args)
    {
        var hour = DailyHourBox.SelectedIndex;
        if (loading || hour < 0 || hour == HourIndex(ViewModel.DailyScanHour))
        {
            return; // Set from the saved value, not by you.
        }

        ViewModel.DailyScanHour = hour;
        ViewModel.Save();
        if (!ViewModel.DailyScan)
        {
            return;
        }

        var elevated = ViewModel.RunElevated;
        await ApplyAsync(integration =>
        {
            integration.SetDailyScan(true, hour, elevated);
            return null;
        });
    }

    private async void RightClick_Toggled(object sender, RoutedEventArgs e)
    {
        var on = RightClickSwitch.IsOn;
        await ApplyAsync(integration =>
        {
            integration.SetRightClickMenu(on);
            return null;
        });
    }

    public static Visibility VisibleWhenNone(int count) => count == 0 ? Visibility.Visible : Visibility.Collapsed;

    /// <summary>The cache viewer: every cached result, with search, Delete and Delete all.</summary>
    private async void ViewCache_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Cached results",
            Content = new CacheViewer(),
            CloseButtonText = "Close",
        };
        dialog.Resources["ContentDialogMaxWidth"] = 800.0;
        await dialog.ShowAsync();
    }

    private async void BlockAgain_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: HashGuard.App.ViewModels.AllowedProgramView program } button)
        {
            button.IsEnabled = false;
            try
            {
                await ViewModel.BlockAgainAsync(program);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                App.WriteCrashLog(ex);
                ViewModel.AllowedStatus = $"Couldn't block {program.Name}: {ex.Message}";
                button.IsEnabled = true;
            }
        }
    }

    /// <summary>Shows the chosen tab's settings and scrolls back to the top.</summary>
    private void Sections_SelectionChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        ShowSection(sender.SelectedItem?.Tag as string);
    }

    /// <summary>"Scanning", "Firewall", "Exceptions" or "General".</summary>
    public void ShowSection(string? section)
    {
        if (ScanningPanel is null || SettingsScroller is null)
        {
            return; // The tab bar's first selection arrives while the page is still being built.
        }

        ScanningPanel.Visibility = section is null or "Scanning" ? Visibility.Visible : Visibility.Collapsed;
        FirewallPanel.Visibility = section == "Firewall" ? Visibility.Visible : Visibility.Collapsed;
        ExceptionsPanel.Visibility = section == "Exceptions" ? Visibility.Visible : Visibility.Collapsed;
        GeneralPanel.Visibility = section == "General" ? Visibility.Visible : Visibility.Collapsed;
        SettingsScroller.ChangeView(null, 0, null, disableAnimation: true);
        foreach (var item in Sections.Items)
        {
            if (item.Tag as string == (section ?? "Scanning") && !item.IsSelected)
            {
                item.IsSelected = true;
            }
        }
    }


    private void ShowBackupStatus(string text)
    {
        BackupStatus.Text = text;
        BackupStatus.Visibility = Visibility.Visible;
    }

    private async void BackupSettings_Click(object sender, RoutedEventArgs e)
    {
        if (App.MainWindow is not { } window)
        {
            return;
        }

        ViewModel.Save(); // Anything typed a moment ago goes into the backup too.
        var picker = new Microsoft.Windows.Storage.Pickers.FileSavePicker(window.AppWindow.Id)
        {
            SuggestedFileName = $"HashGuard settings {DateTime.Now:yyyy-MM-dd}",
        };
        picker.FileTypeChoices.Add("HashGuard settings backup", [".zip"]);
        var result = await picker.PickSaveFileAsync();
        if (result is null)
        {
            return;
        }

        try
        {
            var version = HashGuard.App.Services.AppServices.Instance.Version.ToString();
            await Task.Run(() => HashGuard.Core.SettingsBackup.Create(result.Path, HashGuard.Core.AppPaths.GetConfigDirectory(), version, DateTimeOffset.Now));
            ShowBackupStatus($"Backed up to {result.Path}.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ShowBackupStatus($"Couldn't save the backup: {ex.Message}");
        }
    }

    private async void ImportSettings_Click(object sender, RoutedEventArgs e)
    {
        if (App.MainWindow is not { } window)
        {
            return;
        }

        var picker = new Microsoft.Windows.Storage.Pickers.FileOpenPicker(window.AppWindow.Id);
        picker.FileTypeFilter.Add(".zip");
        var file = await picker.PickSingleFileAsync();
        if (file is null)
        {
            return;
        }

        var confirm = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Import these settings?",
            Content = "Your current settings, API keys and ignored files and locations are replaced by the backup's. A copy of the current ones is kept in HashGuard's config folder, in a \"before-import\" folder.",
            PrimaryButtonText = "Import",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        if (await confirm.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        saveTimer.Stop(); // A pending save of the old values must not overwrite the import.
        try
        {
            var imported = await Task.Run(() => HashGuard.Core.SettingsBackup.Import(file.Path, HashGuard.Core.AppPaths.GetConfigDirectory(), DateTimeOffset.Now));
            HashGuard.App.Services.AppServices.Instance.ReloadFromDisk();
            loading = true;
            ViewModel.Load();
            VirusTotalKeyBox.Password = ViewModel.VirusTotalKey;
            MetaDefenderKeyBox.Password = ViewModel.MetaDefenderKey;
            VirusTotalKeyText.Text = ViewModel.VirusTotalKey;
            MetaDefenderKeyText.Text = ViewModel.MetaDefenderKey;
            loading = false;
            App.MainWindow?.ApplyTheme(HashGuard.App.ViewModels.SettingsViewModel.ThemeOf(HashGuard.App.Services.AppServices.Instance.Settings));
            ShowBackupStatus($"Imported the backup from {imported.BackedUpAt.LocalDateTime:g}: {imported.IgnoredFiles} ignored files, {imported.IgnoredLocations} ignored locations."
                + (imported.KeysReadable ? "" : " Its API keys were saved on another PC or Windows account, so paste them again above."));
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            ShowBackupStatus($"Nothing was imported: {ex.Message}");
        }
    }

    /// <summary>
    /// "Show" swaps the hidden key box for a plain text box with the key in it, where Ctrl+C,
    /// right-click Copy and editing work (a PasswordBox never allows copying, and Windows hides its
    /// eye for a key the app filled in). The PasswordBox stays the one that saves.
    /// </summary>
    private void ShowKey_Changed(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox { Tag: TextBox { Tag: PasswordBox box } text } show)
        {
            return;
        }

        if (show.IsChecked == true)
        {
            text.Text = box.Password;
            box.Visibility = Visibility.Collapsed;
            text.Visibility = Visibility.Visible;
        }
        else
        {
            text.Visibility = Visibility.Collapsed;
            box.Visibility = Visibility.Visible;
        }
    }

    /// <summary>Typing or pasting in the shown key goes to the key box, which saves it.</summary>
    private void KeyText_Changed(object sender, TextChangedEventArgs e)
    {
        if (sender is TextBox { Visibility: Visibility.Visible, Tag: PasswordBox box } text && box.Password != text.Text)
        {
            box.Password = text.Text;
        }
    }

    private void VirusTotalKey_Changed(object sender, RoutedEventArgs e)
    {
        ViewModel.VirusTotalKey = VirusTotalKeyBox.Password;
        SaveSoon();
    }

    private void MetaDefenderKey_Changed(object sender, RoutedEventArgs e)
    {
        ViewModel.MetaDefenderKey = MetaDefenderKeyBox.Password;
        SaveSoon();
    }

    private void Number_Changed(NumberBox sender, NumberBoxValueChangedEventArgs args)
    {
        // The first value comes from the binding when the page opens; that's not a change.
        if (!double.IsNaN(args.OldValue))
        {
            SaveSoon();
        }
    }

    private void SaveSoon()
    {
        if (loading)
        {
            return;
        }

        saveTimer.Stop();
        saveTimer.Start();
    }

    private async void CheckUpdates_Click(object sender, RoutedEventArgs e) => await ViewModel.CheckForUpdateAsync();

    private async void InstallUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Offer is not { } offer)
        {
            return;
        }

        var notes = string.IsNullOrWhiteSpace(offer.Notes) ? "" : $"\n\n{offer.Notes.Trim()}";
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = $"Install HashGuard {offer.Version}?",
            Content = new ScrollViewer
            {
                MaxHeight = 360,
                Content = new TextBlock { Text = $"HashGuard closes, updates and starts again.{notes}", TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true },
            },
            PrimaryButtonText = "Install",
            CloseButtonText = "Not now",
            DefaultButton = ContentDialogButton.Primary,
        };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary && await ViewModel.InstallUpdateAsync())
        {
            (Application.Current as App)?.ExitApp();
        }
    }

    private bool askingAboutFiles;

    /// <summary>The first time file watching is switched on, explain what it watches (as v1 did).</summary>
    private async void ScanAllFiles_Toggled(object sender, RoutedEventArgs e)
    {
        if (loading || askingAboutFiles || !ScanAllFilesSwitch.IsOn || ViewModel.ScanAllFilesAcknowledged)
        {
            return;
        }

        askingAboutFiles = true;
        try
        {
            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = "Turn on real-time scan?",
                Content = "HashGuard watches the files Windows lists as recently opened, and every 15 seconds the file selected in each File Explorer window. It checks them by hash only, when no other scan is running, and never uploads them. Pictures, video, audio and camera raw files are skipped.",
                PrimaryButtonText = "Turn on",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
            };
            if (await dialog.ShowAsync() == ContentDialogResult.Primary)
            {
                ViewModel.AcceptFileWatching();
            }
            else
            {
                ViewModel.ScanAllFiles = false;
            }
        }
        finally
        {
            askingAboutFiles = false;
        }
    }

    private void AddPublisher_Click(object sender, RoutedEventArgs e) => ViewModel.AddPublisher();

    private void NewPublisher_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == Windows.System.VirtualKey.Enter)
        {
            ViewModel.NewPublisher = ((TextBox)sender).Text;
            ViewModel.AddPublisher();
            e.Handled = true;
        }
    }

    private void RemovePublisher_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is string name)
        {
            ViewModel.RemovePublisher(name);
        }
    }

    private void RemoveIgnoredPath_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is string path)
        {
            ViewModel.RemoveIgnoredPath(path);
        }
    }

    private void RemoveIgnoredHash_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is string hash)
        {
            ViewModel.RemoveIgnoredHash(hash);
        }
    }

    // x:Bind helpers.
    public static Visibility VisibleWhenNot(bool value) => value ? Visibility.Collapsed : Visibility.Visible;

    public static Visibility VisibleWhenAny(int count) => count > 0 ? Visibility.Visible : Visibility.Collapsed;

    public static Visibility VisibleWhenText(string? value) => string.IsNullOrEmpty(value) ? Visibility.Collapsed : Visibility.Visible;

    public static string OwnerText(string? owner) => owner is null ? "" : $"Managed by another copy of HashGuard: {owner}";

    public static Visibility RestartNote(bool runElevated, bool isElevated) => runElevated != isElevated ? Visibility.Visible : Visibility.Collapsed;
}

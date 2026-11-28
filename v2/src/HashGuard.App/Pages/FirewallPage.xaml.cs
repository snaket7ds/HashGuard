using HashGuard.App.Services;
using HashGuard.App.ViewModels;
using HashGuard.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;

namespace HashGuard.App.Pages;

public sealed partial class FirewallPage : Page
{
    private readonly DispatcherQueueTimer searchTimer;
    private string pendingSearch = "";

    public FirewallViewModel ViewModel { get; } = new();

    public FirewallPage()
    {
        InitializeComponent();
        searchTimer = DispatcherQueue.CreateTimer();
        searchTimer.Interval = TimeSpan.FromMilliseconds(200);
        searchTimer.IsRepeating = false;
        searchTimer.Tick += (_, _) => ViewModel.Search = pendingSearch;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        var monitor = AppServices.Instance.Network;
        monitor.PageOpen = true;
        monitor.Polled += OnPolled;
        if (e.Parameter is string path)
        {
            SelectWhenListed(path);
        }

        await ViewModel.LoadAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        var monitor = AppServices.Instance.Network;
        monitor.PageOpen = false;
        monitor.Polled -= OnPolled;
    }

    private string? pendingSelection;

    /// <summary>Selects a program (from an alert) once it appears in the list.</summary>
    public void SelectWhenListed(string path) => pendingSelection = path;

    private void OnPolled() => DispatcherQueue.TryEnqueue(async () =>
    {
        await ViewModel.RefreshAsync();
        if (pendingSelection is { } path && ViewModel.Apps.FirstOrDefault(a => FirewallRules.PathsEqual(a.Path, path)) is { } app)
        {
            ViewModel.Selected = app;
            pendingSelection = null;
        }
    });

    private void Search_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        pendingSearch = sender.Text;
        searchTimer.Stop();
        searchTimer.Start();
    }

    /// <summary>
    /// The row's Blocked box. Ticked: block it (a sensitive program asks first), which also takes it
    /// off the whitelist. Unticked: unblock it; a flagged program is blocked again once it closes.
    /// </summary>
    private async void BlockedBox_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox { Tag: FirewallAppViewModel app } box)
        {
            return;
        }

        ViewModel.Selected = app;
        box.IsEnabled = false;
        try
        {
            if (box.IsChecked == true)
            {
                if (AppServices.Instance.Network.IsSensitive(app.Path) && !await ConfirmSensitiveAsync(app))
                {
                    return;
                }

                if (await ViewModel.BlockAsync(app, alsoInbound: false) is { } error)
                {
                    await Tell("Couldn't block the program", error);
                }
            }
            else if (await ViewModel.UnblockAsync(app) is { } error)
            {
                await Tell("Couldn't unblock the program", error);
            }
        }
        finally
        {
            box.IsChecked = app.Blocked; // What Windows Firewall has now, whatever happened.
            box.IsEnabled = app.IsElevated;
        }
    }

    /// <summary>
    /// The row's Whitelisted box. Ticked: always allowed online (unblocked if it was blocked).
    /// Unticked: off the whitelist, and blocked straight away if it's flagged malicious.
    /// </summary>
    private async void WhitelistBox_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox { Tag: FirewallAppViewModel app } box)
        {
            return;
        }

        ViewModel.Selected = app;
        box.IsEnabled = false;
        try
        {
            if (box.IsChecked == true)
            {
                if (await ViewModel.WhitelistAsync(app.Path) is { } message)
                {
                    await Tell("Whitelisted", message);
                }
            }
            else
            {
                await ViewModel.RemoveFromWhitelistAsync(app.Path);
            }
        }
        finally
        {
            box.IsChecked = app.AllowedByYou;
            box.IsEnabled = app.IsElevated;
        }
    }

    /// <summary>Blocking part of Windows or HashGuard itself can break things, so it's asked first.</summary>
    private async Task<bool> ConfirmSensitiveAsync(FirewallAppViewModel app)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = $"Block {app.Name}?",
            Content = new TextBlock
            {
                Text = "It's part of Windows or HashGuard. Blocking it can break Windows Update, DNS, sign-in or HashGuard's own lookups.",
                TextWrapping = TextWrapping.WrapWholeWords,
            },
            PrimaryButtonText = "Block anyway",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }


    /// <summary>The whitelist: every program you always allow, with Remove.</summary>
    private async void ShowWhitelist_Click(object sender, RoutedEventArgs e)
    {
        var list = new StackPanel { Spacing = 8, MinWidth = 420 };
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Whitelist",
            CloseButtonText = "Close",
            Content = new ScrollViewer { Content = list, MaxHeight = 420 },
        };

        void Fill()
        {
            list.Children.Clear();
            list.Children.Add(new TextBlock
            {
                Text = "Always allowed online, even when flagged malicious. Each entry covers that exact file; if the file changes, it's checked again. Programs flagged malicious that aren't here are blocked.",
                TextWrapping = TextWrapping.WrapWholeWords,
                Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
            });
            var paths = AppServices.Instance.Settings.AutoBlockExceptions
                .Select(HashGuardLogic.AutoBlockExceptionPath).OfType<string>()
                .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
            if (paths.Count == 0)
            {
                list.Children.Add(new TextBlock { Text = "Nothing is whitelisted." });
            }

            foreach (var path in paths)
            {
                var program = HashGuard.App.ViewModels.AllowedProgramView.For(path);
                var row = new Grid { ColumnSpacing = 8 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var text = new StackPanel();
                text.Children.Add(new TextBlock { Text = program.Name, TextTrimming = TextTrimming.CharacterEllipsis });
                text.Children.Add(new TextBlock { Text = program.Path, TextTrimming = TextTrimming.CharacterEllipsis, Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"] });
                var remove = new Button { Content = "Remove", VerticalAlignment = VerticalAlignment.Center };
                remove.Click += async (_, _) =>
                {
                    remove.IsEnabled = false;
                    await ViewModel.RemoveFromWhitelistAsync(path);
                    Fill();
                };
                Grid.SetColumn(remove, 1);
                row.Children.Add(text);
                row.Children.Add(remove);
                list.Children.Add(row);
            }
        }

        Fill();
        await dialog.ShowAsync();
    }

    private void Scan_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Selected is { } app && File.Exists(app.Path))
        {
            App.MainWindow?.QueueScanFile(app.Path);
        }
    }

    private void ShowFile_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Selected is { } app && File.Exists(app.Path))
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe") { ArgumentList = { $"/select,{app.Path}" } });
        }
    }

    private async void RemoveAll_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Remove all HashGuard rules?",
            Content = "Every program HashGuard blocked can connect again. Only rules HashGuard added are removed; your own Windows Firewall rules aren't touched.",
            PrimaryButtonText = "Remove all",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            await Tell("HashGuard rules", await ViewModel.RemoveAllAsync());
        }
    }

    private void OpenLog_Click(object sender, RoutedEventArgs e)
    {
        var log = AppPaths.GetNetworkActionLogPath();
        var target = File.Exists(log) ? $"/select,{log}" : AppPaths.GetLogDirectory();
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe") { ArgumentList = { target } });
    }

    private async Task Tell(string title, string message) =>
        await new ContentDialog { XamlRoot = XamlRoot, Title = title, Content = message, CloseButtonText = "OK" }.ShowAsync();

    // x:Bind helpers.
    public static bool Not(bool value) => !value;

    public static bool HasText(string? value) => !string.IsNullOrWhiteSpace(value);

    public static Visibility VisibleWhenNot(bool value) => value ? Visibility.Collapsed : Visibility.Visible;


    public static Brush ToneTint(ActivityKind kind) => Resource(kind switch
    {
        ActivityKind.Threat => "DangerTintBrush",
        ActivityKind.Suspicious => "AttentionTintBrush",
        ActivityKind.Clean => "GoodTintBrush",
        _ => "NeutralTintBrush",
    });

    public static Brush ToneText(ActivityKind kind) => Resource(kind switch
    {
        ActivityKind.Threat => "DangerTextBrush",
        ActivityKind.Suspicious => "AttentionTextBrush",
        ActivityKind.Clean => "GoodTextBrush",
        _ => "NeutralTextBrush",
    });

    private static Brush Resource(string key) => (Brush)Application.Current.Resources[key];
}
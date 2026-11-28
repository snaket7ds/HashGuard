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

        ViewModel.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(ViewModel.HasSelection))
            {
                UpdateDetailColumn();
            }
        };

        // Which program was selected when the mouse went down: the list refreshes every second and
        // re-selects after moving rows, so this is what tells "clicked the selected one" apart.
        AppsList.AddHandler(PointerPressedEvent, new Microsoft.UI.Xaml.Input.PointerEventHandler((_, _) => selectedAtPress = ViewModel.Selected), handledEventsToo: true);
        Loaded += (_, _) => UpdateDetailColumn();
        LayoutRoot.SizeChanged += (_, _) => UpdateListHeight();
        DetailPane.SizeChanged += (_, _) => UpdateListHeight();
    }

    private FirewallAppViewModel? selectedAtPress;

    /// <summary>Clicking the selected program again closes its details.</summary>
    private void Apps_ItemClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is FirewallAppViewModel clicked && ReferenceEquals(clicked, selectedAtPress))
        {
            // After the list has finished handling this click, which would otherwise keep it selected.
            DispatcherQueue.TryEnqueue(() =>
            {
                ViewModel.Selected = null;
                AppsList.SelectedItem = null;
            });
        }

        selectedAtPress = null;
    }

    private void LayoutStates_CurrentStateChanged(object sender, VisualStateChangedEventArgs e) => UpdateDetailColumn();

    /// <summary>
    /// The details column beside the list exists only in the wide layout and only while a program
    /// is selected; narrow windows show the details under the list instead.
    /// </summary>
    private void UpdateDetailColumn()
    {
        var wide = IsWide();
        DetailColumn.Width = new GridLength(wide && ViewModel.HasSelection ? 380 : 0);
        UpdateListHeight();
    }

    private bool IsWide() => LayoutStates.CurrentState is { } state ? state.Name == "Wide" : (XamlRoot?.Size.Width ?? 0) >= 1200;

    /// <summary>
    /// Narrow windows with a program selected: the list takes the height it needs, up to 45% of
    /// the space (scrolling beyond that), and the details fill the rest right under it, scrolling
    /// on their own. Otherwise the list fills the height and the details sit beside it.
    /// </summary>
    private void UpdateListHeight()
    {
        if (IsWide() || !ViewModel.HasSelection)
        {
            ListRow.Height = new GridLength(1, GridUnitType.Star);
            DetailRow.Height = GridLength.Auto;
            AppsList.MaxHeight = double.PositiveInfinity;
            return;
        }

        var rows = LayoutRoot.RowDefinitions;
        var space = LayoutRoot.ActualHeight - LayoutRoot.Padding.Top - LayoutRoot.Padding.Bottom
            - rows[0].ActualHeight - rows[1].ActualHeight - rows[2].ActualHeight - LayoutRoot.RowSpacing * 4;
        ListRow.Height = GridLength.Auto;
        DetailRow.Height = new GridLength(1, GridUnitType.Star);
        AppsList.MaxHeight = Math.Max(140, space * 0.45);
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
    /// The row's Block / Unblock button. Unblocking a flagged program lasts until it closes;
    /// blocking part of Windows or HashGuard asks first.
    /// </summary>
    private async void RowBlock_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not FirewallAppViewModel app)
        {
            return;
        }

        ViewModel.Selected = app;
        if (app.Blocked)
        {
            if (await ViewModel.UnblockAsync(app) is { } error)
            {
                await Tell("Couldn't unblock the program", error);
            }

            return;
        }

        if (AppServices.Instance.Network.IsSensitive(app.Path) && !await ConfirmSensitiveAsync(app))
        {
            return;
        }

        if (await ViewModel.BlockAsync(app, alsoInbound: false) is { } blockError)
        {
            await Tell("Couldn't block the program", blockError);
        }
    }

    /// <summary>Whitelist: offered for a program HashGuard blocked by default; always allowed from now on.</summary>
    private async void RowWhitelist_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not FirewallAppViewModel app)
        {
            return;
        }

        ViewModel.Selected = app;
        if (await ViewModel.WhitelistAsync(app.Path) is { } message)
        {
            await Tell("Whitelisted", message);
        }
    }

    /// <summary>Starts HashGuard as administrator (Windows asks); that copy takes over from this one.</summary>
    private async void RestartElevated_Click(object sender, RoutedEventArgs e)
    {
        if (!Program.RestartAsAdministrator())
        {
            await Tell("Still not running as administrator", "Windows didn't start HashGuard as administrator (the permission prompt was declined). Block and Unblock stay unavailable.");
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


    private void Scan_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Selected is { } app && File.Exists(app.Path))
        {
            App.MainWindow?.QueueScanFile(app.Path);
        }
    }

    /// <summary>Trust signature / Remove trust for the selected program's publisher.</summary>
    private async void TrustSignature_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Selected is { CanTrustSignature: true } app && sender is Button button)
        {
            button.IsEnabled = false;
            try
            {
                await ViewModel.ToggleTrustedSignerAsync(app);
            }
            finally
            {
                button.IsEnabled = true;
            }
        }
    }

    private void ShowFile_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.Selected is { } app && File.Exists(app.Path))
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe") { ArgumentList = { $"/select,{app.Path}" } });
        }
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

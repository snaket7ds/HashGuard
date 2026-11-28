using HashGuard.App.ViewModels;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace HashGuard.App.Pages;

/// <summary>The cached results list shown from Settings: search, Delete one, Delete all.</summary>
public sealed partial class CacheViewer : UserControl
{
    private readonly DispatcherQueueTimer searchTimer;
    private string pendingSearch = "";

    public CacheViewerViewModel ViewModel { get; } = new();

    public CacheViewer()
    {
        InitializeComponent();
        searchTimer = DispatcherQueue.CreateTimer();
        searchTimer.Interval = TimeSpan.FromMilliseconds(250);
        searchTimer.IsRepeating = false;
        searchTimer.Tick += (_, _) => ViewModel.Search = pendingSearch;
        Loaded += async (_, _) => await ViewModel.LoadAsync();
    }

    public static bool HasAny(int count) => count > 0;

    private void Search_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        pendingSearch = sender.Text;
        searchTimer.Stop();
        searchTimer.Start();
    }

    private async void Delete_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: CachedResultRow row } button)
        {
            button.IsEnabled = false;
            await ViewModel.DeleteAsync(row);
        }
    }

    /// <summary>Delete all asks first, in place, since the dialog this sits in can't open another.</summary>
    private async void DeleteAll_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button)
        {
            return;
        }

        var confirm = new Button { Content = $"Delete all {ViewModel.Total:N0}", Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        var flyout = new Flyout
        {
            Content = new StackPanel
            {
                Spacing = 12,
                MaxWidth = 320,
                Children =
                {
                    new TextBlock
                    {
                        Text = "Every file is checked again on the next scan, which uses more lookups. The scan history isn't affected.",
                        TextWrapping = TextWrapping.WrapWholeWords,
                    },
                    confirm,
                },
            },
        };
        confirm.Click += async (_, _) =>
        {
            flyout.Hide();
            button.IsEnabled = false;
            await ViewModel.DeleteAllAsync();
        };
        flyout.ShowAt(button);
    }
}

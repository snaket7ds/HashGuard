using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using HashGuard.App.Services;
using HashGuard.Core;

namespace HashGuard.App.ViewModels;

/// <summary>One cached result: a file hash and what the reputation sources said about it.</summary>
public sealed record CachedResultRow(string Sha256, string Name, string Path, string Verdict, string Checked, ActivityKind Tone)
{
    /// <summary>The path as shown: Store apps by name, everything else in full.</summary>
    public string DisplayPath => ActivityText.ShortPath(Path);

    public string ShortHash => Sha256.Length > 16 ? $"{Sha256[..16]}…" : Sha256;

    public static CachedResultRow From(HashCache.StoredHash stored)
    {
        var entry = stored.Entry;
        var path = stored.Path ?? "";
        var name = path.Length > 0 ? NetworkActivityTracker.DisplayName(path) : "File not seen on this PC";
        var (verdict, tone) = entry.Malicious > 0 ? ($"Malicious ({entry.Malicious})", ActivityKind.Threat)
            : entry.Suspicious > 0 ? ($"Suspicious ({entry.Suspicious})", ActivityKind.Suspicious)
            : HashCache.IsCleanEntry(entry) ? ("Clean", ActivityKind.Clean)
            : (string.IsNullOrWhiteSpace(entry.Status) ? "Unknown" : CultureInfo.CurrentCulture.TextInfo.ToTitleCase(entry.Status), ActivityKind.Unknown);
        var checkedAt = entry.CheckedAtUtc == default ? "" : entry.CheckedAtUtc.LocalDateTime.ToString("g", CultureInfo.CurrentCulture);
        return new CachedResultRow(stored.Sha256, name, path, verdict, checkedAt, tone);
    }
}

/// <summary>
/// The cache viewer (Settings > Scanning > Speed): every cached result, searchable, with Delete
/// for one and Delete all. Deleting only means the file is checked again on the next scan.
/// </summary>
public sealed partial class CacheViewerViewModel : ObservableObject
{
    private List<CachedResultRow> all = [];

    /// <summary>Replaced in one go on each search (thousands of rows), not filled row by row.</summary>
    [ObservableProperty] public partial ObservableCollection<CachedResultRow> Rows { get; set; } = [];

    [ObservableProperty] public partial string Search { get; set; } = "";

    [ObservableProperty] public partial string Summary { get; set; } = "Loading…";

    [ObservableProperty] public partial bool IsEmpty { get; set; }

    partial void OnSearchChanged(string value) => Filter();

    public async Task LoadAsync()
    {
        var cache = AppServices.Instance.HashCache;
        all = await Task.Run(async () =>
        {
            await cache.EnsureLoadedAsync();
            return cache.Snapshot().Select(CachedResultRow.From).ToList();
        });
        Filter();
    }

    /// <summary>Deletes one cached result; the file is checked again next time.</summary>
    public async Task DeleteAsync(CachedResultRow row)
    {
        var cache = AppServices.Instance.HashCache;
        await Task.Run(async () =>
        {
            cache.Remove(row.Sha256);
            await cache.SaveAsync();
        });
        all.Remove(row);
        Rows.Remove(row);
        UpdateSummary();
    }

    /// <summary>Deletes every cached result; every file is checked again on the next scan.</summary>
    public async Task DeleteAllAsync()
    {
        var cache = AppServices.Instance.HashCache;
        await Task.Run(async () =>
        {
            cache.Clear();
            await cache.SaveAsync();
        });
        all.Clear();
        Rows = [];
        UpdateSummary();
    }

    public int Total => all.Count;

    private void Filter()
    {
        var query = Search.Trim();
        Rows = new ObservableCollection<CachedResultRow>(query.Length == 0 ? all : all.Where(row =>
            row.Name.Contains(query, StringComparison.OrdinalIgnoreCase)
            || row.Path.Contains(query, StringComparison.OrdinalIgnoreCase)
            || row.Sha256.Contains(query, StringComparison.OrdinalIgnoreCase)
            || row.Verdict.Contains(query, StringComparison.OrdinalIgnoreCase)));
        UpdateSummary();
    }

    private void UpdateSummary()
    {
        var total = all.Count.ToString("N0", CultureInfo.CurrentCulture);
        Summary = all.Count == 0 ? "Nothing is cached."
            : Rows.Count == all.Count ? $"{total} cached results, newest first."
            : $"{Rows.Count.ToString("N0", CultureInfo.CurrentCulture)} of {total} cached results match.";
        IsEmpty = Rows.Count == 0;
        OnPropertyChanged(nameof(Total));
    }
}

using System.IO.Compression;
using System.Text;
using System.Text.Json;

namespace HashGuard.Core;

/// <summary>What an import brought in.</summary>
public sealed record SettingsImportResult(DateTimeOffset BackedUpAt, string FromVersion, int IgnoredFiles, int IgnoredLocations, bool KeysReadable, string PreviousSettingsFolder);

/// <summary>
/// Backs up and restores <c>settings.json</c> (with the API keys, still encrypted) and the two
/// ignore lists as one .zip. The keys are encrypted for the Windows account that saved them, so a
/// backup brings them back on the same account; on another PC or account they read as missing.
/// </summary>
public static class SettingsBackup
{
    public const string ManifestName = "hashguard-backup.json";
    private const int Format = 1;
    private const long MaxEntryBytes = 5 * 1024 * 1024;

    private static readonly string[] Files = [AppPaths.AppSettingsFileName, AppPaths.IgnoredHashesFileName, AppPaths.IgnoredPathsFileName];

    private sealed record Manifest(int Format, string Version, DateTimeOffset CreatedAt);

    /// <summary>Writes the backup to <paramref name="zipPath"/> (replacing it).</summary>
    public static void Create(string zipPath, string configDirectory, string appVersion, DateTimeOffset now)
    {
        var temp = zipPath + ".tmp";
        File.Delete(temp);
        using (var zip = ZipFile.Open(temp, ZipArchiveMode.Create))
        {
            foreach (var name in Files)
            {
                var source = Path.Combine(configDirectory, name);
                if (File.Exists(source))
                {
                    zip.CreateEntryFromFile(source, name);
                }
            }

            var manifest = zip.CreateEntry(ManifestName);
            using var stream = manifest.Open();
            JsonSerializer.Serialize(stream, new Manifest(Format, appVersion, now));
        }

        File.Move(temp, zipPath, overwrite: true);
    }

    /// <summary>
    /// Replaces the settings and ignore lists with the backup's. Everything is read and checked
    /// first; a file that isn't a HashGuard backup, or has a damaged part, changes nothing. The
    /// current files are kept in a "before-import" folder next to them.
    /// </summary>
    public static SettingsImportResult Import(string zipPath, string configDirectory, DateTimeOffset now)
    {
        Manifest manifest;
        var contents = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        using (var zip = ZipFile.OpenRead(zipPath))
        {
            manifest = JsonSerializer.Deserialize<Manifest>(ReadEntry(zip, ManifestName)
                ?? throw new InvalidDataException("This isn't a HashGuard settings backup."))
                ?? throw new InvalidDataException("This isn't a HashGuard settings backup.");
            if (manifest.Format != Format)
            {
                throw new InvalidDataException("This backup was made by a newer HashGuard. Update HashGuard, then import it.");
            }

            foreach (var name in Files)
            {
                if (ReadEntry(zip, name) is { } bytes)
                {
                    contents[name] = bytes;
                }
            }
        }

        if (!contents.TryGetValue(AppPaths.AppSettingsFileName, out var settingsBytes))
        {
            throw new InvalidDataException("The backup has no settings in it.");
        }

        AppSettings settings;
        List<string> hashes, paths;
        try
        {
            settings = JsonSerializer.Deserialize<AppSettings>(WithoutBom(settingsBytes)) ?? throw new InvalidDataException("The backup's settings are empty.");
            hashes = ReadList(contents, AppPaths.IgnoredHashesFileName);
            paths = ReadList(contents, AppPaths.IgnoredPathsFileName);
        }
        catch (JsonException)
        {
            throw new InvalidDataException("Part of the backup is damaged, so nothing was imported.");
        }

        // Keep what's there now, then write the backup's files.
        Directory.CreateDirectory(configDirectory);
        var previous = Path.Combine(configDirectory, $"before-import-{now:yyyyMMdd-HHmmss}");
        Directory.CreateDirectory(previous);
        foreach (var name in Files)
        {
            var current = Path.Combine(configDirectory, name);
            if (File.Exists(current))
            {
                File.Copy(current, Path.Combine(previous, name), overwrite: true);
            }
        }

        foreach (var name in Files)
        {
            var target = Path.Combine(configDirectory, name);
            if (contents.TryGetValue(name, out var bytes))
            {
                var temp = target + ".tmp";
                File.WriteAllBytes(temp, bytes);
                File.Move(temp, target, overwrite: true);
            }
            else if (name != AppPaths.AppSettingsFileName)
            {
                File.WriteAllText(target, "[]", Encoding.UTF8); // The backup had no such list: nothing ignored.
            }
        }

        var keys = SettingsStore.ReadKeys(settings);
        var keysSaved = !string.IsNullOrWhiteSpace(settings.ApiKeyEncrypted) || !string.IsNullOrWhiteSpace(settings.MetaDefenderApiKeyEncrypted);
        var keysReadable = !keysSaved || keys.VirusTotal.Length > 0 || keys.MetaDefender.Length > 0;
        return new SettingsImportResult(manifest.CreatedAt, manifest.Version, hashes.Count, paths.Count, keysReadable, previous);
    }

    private static List<string> ReadList(Dictionary<string, byte[]> contents, string name) =>
        contents.TryGetValue(name, out var bytes) ? JsonSerializer.Deserialize<List<string>>(WithoutBom(bytes)) ?? [] : [];

    /// <summary>HashGuard (like v1) writes its JSON with a UTF-8 byte order mark, which the byte parser rejects.</summary>
    private static ReadOnlySpan<byte> WithoutBom(byte[] bytes) =>
        bytes.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]) ? bytes.AsSpan(3) : bytes;

    private static byte[]? ReadEntry(ZipArchive zip, string name)
    {
        var entry = zip.GetEntry(name);
        if (entry is null)
        {
            return null;
        }

        if (entry.Length > MaxEntryBytes)
        {
            throw new InvalidDataException($"{name} in the backup is too large to be HashGuard's.");
        }

        using var stream = entry.Open();
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }
}

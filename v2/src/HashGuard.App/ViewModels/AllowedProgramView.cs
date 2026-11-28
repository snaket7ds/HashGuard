using HashGuard.Core;

namespace HashGuard.App.ViewModels;

/// <summary>A program you allowed online despite a malicious verdict (Settings > Exceptions).</summary>
public sealed record AllowedProgramView(string Name, string Path)
{
    /// <summary>The program's own name (its file description) when it can be read, else the file name.</summary>
    public static AllowedProgramView For(string path)
    {
        var name = NetworkActivityTracker.DisplayName(path);
        try
        {
            if (File.Exists(path) && System.Diagnostics.FileVersionInfo.GetVersionInfo(path).FileDescription is { Length: > 0 } description)
            {
                name = description;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Keep the file name.
        }

        return new AllowedProgramView(name, path);
    }
}

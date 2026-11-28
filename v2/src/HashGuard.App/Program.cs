using HashGuard.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace HashGuard.App;

/// <summary>
/// Entry point. Before any window opens, checks whether HashGuard is already running for this
/// user; if so, hands this launch to it (show the window, scan a file, run the daily scan) and exits.
/// </summary>
public static partial class Program
{
    /// <summary>What this launch asked for, read by <see cref="App"/>.</summary>
    internal static LaunchRequest Launch { get; private set; } = new(LaunchKind.Show);

    /// <summary>This copy's claim on being the running HashGuard.</summary>
    internal static SingleInstance? Instance { get; private set; }

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Contains(Installer.InstallArgument, StringComparer.OrdinalIgnoreCase))
        {
            return RunInstall(args);
        }

        Launch = LaunchRequest.Parse(args);
        Instance = SingleInstance.TryClaim();
        if (Instance is null && IsElevated())
        {
            // Started as administrator while a copy runs: a copy without administrator rights
            // closes for this one (it can't block or unblock), then this copy takes over.
            Instance = TakeOverFromRunningCopy();
        }

        if (Instance is null)
        {
            // Another copy is running. If it can't be reached (still starting after the wait, or
            // stuck), exit anyway rather than open a second copy next to it.
            return SingleInstance.TrySend(Launch) ? 0 : 1;
        }

        if (TryRelaunchElevated(args))
        {
            return 0;
        }

        try
        {
            WinRT.ComWrappersSupport.InitializeComWrappers();
            Application.Start(callback =>
            {
                SynchronizationContext.SetSynchronizationContext(new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread()));
                _ = new App();
            });
            return 0;
        }
        finally
        {
            Instance?.Dispose();
        }
    }

    /// <summary>
    /// The elevated install step started by first-run setup: no window. Waits for the copy that
    /// started it to close (so the installed copy becomes the running one), installs, starts it.
    /// </summary>
    private static int RunInstall(string[] args)
    {
        try
        {
            for (var waited = 0; waited < 75; waited++)
            {
                using var claim = SingleInstance.TryClaim();
                if (claim is not null)
                {
                    break;
                }

                Thread.Sleep(200);
            }

            var exe = Environment.ProcessPath ?? throw new InvalidOperationException("HashGuard couldn't find its own program file.");
            new Installer(exe).Install(new InstallOptions(args.Contains(Installer.DesktopShortcutArgument, StringComparer.OrdinalIgnoreCase)));
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException)
        {
            App.WriteCrashLog(ex);
            _ = MessageBoxW(0, $"HashGuard couldn't be installed:\n{ex.Message}\n\nYou can keep using it from the folder it's in.", "HashGuard setup", 0x10);
            return 1;
        }
    }

    internal static bool IsElevated()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    /// <summary>
    /// Asks the running copy to close for this administrator copy, and waits up to 10 seconds for
    /// it to go. Returns the claim, or null when the running copy stays (it's an administrator copy
    /// too, which then just shows itself).
    /// </summary>
    private static SingleInstance? TakeOverFromRunningCopy()
    {
        // Only a copy without administrator rights steps aside; asking an administrator copy
        // would just mean waiting here for nothing.
        if (!RunningCopyLacksAdministrator() || !SingleInstance.TrySend(new LaunchRequest(LaunchKind.ElevatedTakeover)))
        {
            return null;
        }

        for (var waited = 0; waited < 50; waited++)
        {
            Thread.Sleep(200);
            if (SingleInstance.TryClaim() is { } claim)
            {
                return claim;
            }
        }

        return null;
    }

    /// <summary>True when another HashGuard in this session runs without administrator rights.</summary>
    private static bool RunningCopyLacksAdministrator()
    {
        using var self = System.Diagnostics.Process.GetCurrentProcess();
        foreach (var other in System.Diagnostics.Process.GetProcessesByName(self.ProcessName))
        {
            using (other)
            {
                if (other.Id != self.Id && other.SessionId == self.SessionId && IsProcessElevated(other.Id) == false)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>Whether a process runs elevated; null when that can't be read.</summary>
    private static bool? IsProcessElevated(int processId)
    {
        const uint QueryLimitedInformation = 0x1000, TokenQuery = 0x0008, TokenElevation = 20;
        var process = OpenProcess(QueryLimitedInformation, false, (uint)processId);
        if (process == 0)
        {
            return null;
        }

        try
        {
            if (!OpenProcessToken(process, TokenQuery, out var token))
            {
                return null;
            }

            try
            {
                return GetTokenInformation(token, TokenElevation, out var elevated, sizeof(int), out _) ? elevated != 0 : null;
            }
            finally
            {
                CloseHandle(token);
            }
        }
        finally
        {
            CloseHandle(process);
        }
    }

    [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
    private static partial nint OpenProcess(uint access, [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] bool inherit, uint processId);

    [System.Runtime.InteropServices.LibraryImport("advapi32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(nint process, uint access, out nint token);

    [System.Runtime.InteropServices.LibraryImport("advapi32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(nint token, uint informationClass, out int information, int length, out int returnLength);

    [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    /// <summary>Starts this copy again as administrator (Windows asks); the new copy takes over. False when declined.</summary>
    internal static bool RestartAsAdministrator()
    {
        if (Environment.ProcessPath is not { } exe)
        {
            return false;
        }

        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
            return true;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false; // Declined.
        }
    }

    [System.Runtime.InteropServices.LibraryImport("user32.dll", StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
    private static partial int MessageBoxW(nint window, string text, string caption, uint type);

    /// <summary>
    /// "Run as administrator" is on but this copy isn't: start an elevated copy (Windows asks) and
    /// let it take over. Declining the prompt keeps this copy running, not elevated.
    /// </summary>
    private static bool TryRelaunchElevated(string[] args)
    {
        bool runElevated;
        try
        {
            runElevated = new SettingsStore().Load().RunElevated;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        if (!runElevated || new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)
            || Environment.ProcessPath is not { } exe)
        {
            return false;
        }

        // Free the single-instance claim so the elevated copy can take it.
        Instance?.Dispose();
        Instance = null;
        try
        {
            var arguments = string.Join(' ', args.Select(arg => arg.Length > 0 && !arg.Contains(' ') && !arg.Contains('"') ? arg : $"\"{arg.Replace("\"", "\\\"")}\""));
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe, arguments) { UseShellExecute = true, Verb = "runas" });
            return true;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // Declined: carry on without administrator rights.
            Instance = SingleInstance.TryClaim();
            return Instance is null && SingleInstance.TrySend(Launch);
        }
    }
}

using System.Net;
using HashGuard.Core;

/// <summary>Tests for v2's network monitor, with a fake firewall and fake connections.</summary>
internal static class V2NetworkTests
{
    public static (string Name, Action Test)[] All =>
    [
        ("Network: programs already online at first start are recorded quietly; later ones alert", () => WithTemp(dir =>
        {
            var first = Write(dir, "first.exe");
            var later = Write(dir, "later.exe");
            var connections = new List<(string, TcpConnection)> { (first, Conn(10, 443)) };
            var (monitor, _) = Monitor(dir, () => connections, mode: NetworkNotifyModes.NewApps);
            var alerts = new List<string>();
            monitor.NewAppsOnline += apps => alerts.AddRange(apps.Select(a => a.Name));

            monitor.Poll();
            Equal(0, alerts.Count);

            connections.Add((later, Conn(11, 80)));
            monitor.Poll();
            Equal("later.exe", alerts.Single());

            var view = monitor.Snapshot().Single(v => v.Name == "later.exe");
            True(view.Online);
            Equal(1, view.CurrentConnections);
            Equal("203.0.113.11:80", view.Endpoints.Single().Display.Replace("[", "").Replace("]", ""));
        })),
        ("Network: 'untrusted only' skips signed trusted programs and alerts on unsigned ones", () => WithTemp(dir =>
        {
            var notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "notepad.exe");
            var unsigned = Write(dir, "tool.exe");
            var connections = new List<(string, TcpConnection)> { (Write(dir, "seed.exe"), Conn(1, 443)) };
            var (monitor, _) = Monitor(dir, () => connections, mode: NetworkNotifyModes.Untrusted);
            var alerts = new List<string>();
            monitor.NewAppsOnline += apps => alerts.AddRange(apps.Select(a => a.Name));
            monitor.Poll(); // baseline

            connections.Add((notepad, Conn(2, 443)));
            connections.Add((unsigned, Conn(3, 443)));
            monitor.Poll();
            Equal("tool.exe", alerts.Single());
        })),
        ("Network: blocking needs administrator; elevated block and unblock use the HashGuard rules", () => WithTemp(dir =>
        {
            var app = Write(dir, "app.exe");
            var connections = new List<(string, TcpConnection)> { (app, Conn(5, 443)) };
            var (plain, _) = Monitor(dir, () => connections);
            Throws<UnauthorizedAccessException>(() => plain.Block(app, alsoInbound: false));

            var exceptions = new List<string>();
            var (monitor, firewall) = Monitor(dir, () => connections, elevated: true, exceptions: exceptions);
            monitor.Poll();
            monitor.Block(app, alsoInbound: false);
            True(firewall.Blocked.Contains(app));
            True(monitor.Snapshot().Single().Blocked);

            Equal(1, monitor.Unblock(app));
            False(monitor.Snapshot().Single().Blocked);
            Equal(0, exceptions.Count); // Unblocking alone never whitelists.

            monitor.Block(app, alsoInbound: false);
            Equal(1, monitor.Unblock(app, remember: true));
            True(exceptions.Single().StartsWith(HashGuardLogic.AutoBlockExceptionKey(app, ""), StringComparison.Ordinal));
            True(File.ReadAllText(Path.Combine(dir, "actions.log")).Contains("Unblocked"));
        })),
        ("Network: a program scanned as malicious is shown as such and auto-blocked once", () => WithTemp(dir =>
        {
            var bad = Write(dir, "bad.exe");
            var cache = new HashCache();
            cache.Set(new ScanResult(bad, "bad.exe", "7") { Sha256 = new string('a', 64), Status = "malicious", Malicious = 12 });
            var connections = new List<(string, TcpConnection)> { (Write(dir, "seed.exe"), Conn(1, 443)) };
            var (monitor, firewall) = Monitor(dir, () => connections, elevated: true, cache: cache);
            var autoBlocked = new List<string>();
            monitor.AutoBlocked += view => autoBlocked.Add(view.Name);
            monitor.Poll();

            connections.Add((bad, Conn(7, 443)));
            monitor.Poll();
            monitor.Poll();
            Equal(NetworkVerdictKind.Malicious, monitor.View(bad).Verdict.Kind);
            Equal("bad.exe", autoBlocked.Single());
            Equal(1, firewall.BlockCalls);
        })),
        ("Network: blocks, auto-blocks and unblocks are reported as kinds and counts", () => WithTemp(dir =>
        {
            var bad = Write(dir, "bad.exe");
            var tool = Write(dir, "tool.exe");
            var cache = new HashCache();
            cache.Set(new ScanResult(bad, "bad.exe", "7") { Sha256 = new string('d', 64), Status = "malicious", Malicious = 4 });
            var connections = new List<(string, TcpConnection)> { (Write(dir, "seed.exe"), Conn(1, 443)) };
            var (monitor, _) = Monitor(dir, () => connections, elevated: true, cache: cache);
            var actions = new List<string>();
            monitor.FirewallActionTaken += (kind, count) => actions.Add($"{kind}:{count}");
            monitor.Poll();

            connections.Add((bad, Conn(7, 443)));
            monitor.Poll();
            monitor.Block(tool, alsoInbound: false);
            monitor.Unblock(tool);
            monitor.Unblock(tool); // nothing left to remove: not counted
            monitor.RemoveAllRules();

            Equal("auto_blocks:1,user_blocks:1,unblocks:1,unblocks:1", string.Join(",", actions));
            True(HashGuardLogic.BuildFirewallActionTelemetry(FirewallActionKinds.AutoBlock) is not null);
            True(HashGuardLogic.BuildFirewallActionTelemetry(FirewallActionKinds.UserBlock) is not null);
            True(HashGuardLogic.BuildFirewallActionTelemetry(FirewallActionKinds.Unblock) is not null);
        })),
        ("Network: auto-block leaves a file alone after you unblocked it", () => WithTemp(dir =>
        {
            var bad = Write(dir, "bad.exe");
            var sha = new string('b', 64);
            var cache = new HashCache();
            cache.Set(new ScanResult(bad, "bad.exe", "7") { Sha256 = sha, Status = "malicious", Malicious = 3 });
            var connections = new List<(string, TcpConnection)> { (bad, Conn(7, 443)) };
            var exceptions = new List<string> { HashGuardLogic.AutoBlockExceptionKey(bad, sha) };
            var (monitor, firewall) = Monitor(dir, () => connections, elevated: true, cache: cache, exceptions: exceptions);
            monitor.Poll();
            Equal(0, firewall.BlockCalls);
        })),
        ("Network: a program a scan finds malicious is blocked straight away, even offline", () => WithTemp(dir =>
        {
            var bad = Write(dir, "bad.exe");
            var clean = Write(dir, "clean.exe");
            var cache = new HashCache();
            cache.Set(new ScanResult(bad, "bad.exe", "7") { Sha256 = new string('c', 64), Status = "malicious", Malicious = 5 });
            var none = new List<(string, TcpConnection)>();
            var (monitor, firewall) = Monitor(dir, () => none, elevated: true, cache: cache);
            var autoBlocked = new List<string>();
            monitor.AutoBlocked += view => autoBlocked.Add(view.Name);

            var blocked = monitor.BlockMalicious([bad, clean, bad]);
            Equal(bad, blocked.Single());
            True(firewall.Blocked.Contains(bad));
            False(firewall.Blocked.Contains(clean));
            Equal("bad.exe", autoBlocked.Single());
            Equal(0, monitor.BlockMalicious([bad]).Count); // Already blocked: once only.
            Equal(1, firewall.BlockCalls);

            // Not as administrator: nothing can be blocked, and nothing is attempted.
            var (plain, plainFirewall) = Monitor(dir, () => none, cache: cache);
            Equal(0, plain.BlockMalicious([bad]).Count);
            Equal(0, plainFirewall.BlockCalls);
        })),
        ("Network: Block again forgets that you allowed a program and blocks it", () => WithTemp(dir =>
        {
            var bad = Write(dir, "bad.exe");
            var sha = new string('e', 64);
            var cache = new HashCache();
            cache.Set(new ScanResult(bad, "bad.exe", "7") { Sha256 = sha, Status = "detected", Malicious = 1 });
            var none = new List<(string, TcpConnection)>();
            var exceptions = new List<string> { HashGuardLogic.AutoBlockExceptionKey(bad, sha), HashGuardLogic.AutoBlockExceptionKey(bad, new string('f', 64)) };
            Equal(bad.ToUpperInvariant(), HashGuardLogic.AutoBlockExceptionPath(exceptions[0]));

            var (monitor, firewall) = Monitor(dir, () => none, elevated: true, cache: cache, exceptions: exceptions);
            Equal(0, monitor.BlockMalicious([bad]).Count); // Allowed: left alone.
            Equal(AutoBlockOutcome.Blocked, monitor.StopAllowing(bad));
            Equal(0, exceptions.Count);
            True(firewall.Blocked.Contains(bad));

            // Not as administrator: the allowance is still forgotten, nothing is blocked yet.
            var later = new List<string> { HashGuardLogic.AutoBlockExceptionKey(bad, sha) };
            var (plain, plainFirewall) = Monitor(dir, () => none, cache: cache, exceptions: later);
            Equal(AutoBlockOutcome.NotAdministrator, plain.StopAllowing(bad));
            Equal(0, later.Count);
            Equal(0, plainFirewall.BlockCalls);
        })),
        ("Network: Block again says when it's already blocked, and finds the verdict by hashing", () => WithTemp(dir =>
        {
            var bad = Write(dir, "bad.exe");
            var copy = Path.Combine(dir, "copy.exe");
            File.Copy(bad, copy);
            var sha = FileHash.Sha256FileAsync(bad).GetAwaiter().GetResult();
            var cache = new HashCache();
            // Scanned under another path: the copy has no file details in the cache, only the same hash.
            cache.Set(new ScanResult(bad, "bad.exe", "7") { Sha256 = sha, Status = "detected", Malicious = 2 });
            var none = new List<(string, TcpConnection)>();
            var (monitor, firewall) = Monitor(dir, () => none, elevated: true, cache: cache);

            Equal(AutoBlockOutcome.Blocked, monitor.StopAllowing(copy));
            True(firewall.Blocked.Contains(copy));
            Equal(AutoBlockOutcome.AlreadyBlocked, monitor.StopAllowing(copy));
            Equal(AutoBlockOutcome.NotScanned, monitor.StopAllowing(Write(dir, "never-scanned.exe")));
            True(File.ReadAllText(Path.Combine(dir, "actions.log")).Contains("Removed from whitelist (already blocked)"));
        })),
        ("Network: unblocked for now is blocked again after a restart; whitelisted stays allowed", () => WithTemp(dir =>
        {
            var bad = Write(dir, "bad.exe");
            var sha = FileHash.Sha256FileAsync(bad).GetAwaiter().GetResult();
            var cache = new HashCache();
            cache.Set(new ScanResult(bad, "bad.exe", "7") { Sha256 = sha, Status = "detected", Malicious = 1 });
            var none = new List<(string, TcpConnection)>();
            var exceptions = new List<string>();

            var (monitor, _) = Monitor(dir, () => none, elevated: true, cache: cache, exceptions: exceptions);
            Equal(bad, monitor.BlockMalicious([bad]).Single());
            monitor.Unblock(bad); // For now.
            Equal(0, monitor.BlockMalicious([bad]).Count); // Not again this session.
            False(monitor.View(bad).AllowedByYou);

            var (restarted, restartedFirewall) = Monitor(dir, () => none, elevated: true, cache: cache, exceptions: exceptions);
            Equal(bad, restarted.BlockMalicious([bad]).Single()); // Blocked by default again.
            restarted.Unblock(bad, remember: true); // Whitelisted.
            True(restarted.View(bad).AllowedByYou);

            var (later, laterFirewall) = Monitor(dir, () => none, elevated: true, cache: cache, exceptions: exceptions);
            Equal(0, later.BlockMalicious([bad]).Count);
            Equal(0, laterFirewall.BlockCalls);
        })),
        ("Network: a flagged program unblocked for now is blocked again when it closes; whitelisted never", () => WithTemp(dir =>
        {
            var bad = Write(dir, "bad.exe");
            var sha = FileHash.Sha256FileAsync(bad).GetAwaiter().GetResult();
            var cache = new HashCache();
            cache.Set(new ScanResult(bad, "bad.exe", "7") { Sha256 = sha, Status = "detected", Malicious = 1 });
            var none = new List<(string, TcpConnection)>();
            var exceptions = new List<string>();
            var running = true;
            var firewall = new FakeFirewall();
            var monitor = new NetworkMonitor(cache, () => new NetworkMonitorSettings(true, NetworkNotifyModes.Untrusted, true, exceptions, []),
                exceptions.Add, prefix => exceptions.RemoveAll(e => e.StartsWith(prefix, StringComparison.Ordinal)), firewall,
                Path.Combine(dir, "seen.json"), Path.Combine(dir, "actions.log"), Path.Combine(dir, "HashGuard.exe"))
            {
                ReadConnections = () => [],
                IsElevated = true,
                IsRunning = _ => running,
            };

            monitor.BlockMalicious([bad]);
            monitor.Unblock(bad); // Until it closes.
            True(monitor.View(bad).UnblockedUntilClosed);
            Equal(0, monitor.ReblockClosed().Count); // Still running: stays unblocked.
            False(firewall.Blocked.Contains(bad));

            running = false;
            Equal(bad, monitor.ReblockClosed().Single()); // Closed: blocked again.
            True(firewall.Blocked.Contains(bad));
            False(monitor.View(bad).UnblockedUntilClosed);

            // Whitelisted: unblocked for good, and closing it changes nothing.
            Equal<string?>(null, monitor.Whitelist(bad));
            False(firewall.Blocked.Contains(bad));
            True(monitor.View(bad).AllowedByYou);
            running = true;
            monitor.ReblockClosed();
            running = false;
            Equal(0, monitor.ReblockClosed().Count);
            Equal(0, monitor.BlockMalicious([bad]).Count);
        })),
        ("Network: whitelisted programs are listed even when not seen this session, with their real name", () => WithTemp(dir =>
        {
            var tool = Write(dir, "Tool.exe");
            var sha = FileHash.Sha256FileAsync(tool).GetAwaiter().GetResult();
            var cache = new HashCache();
            cache.Set(new ScanResult(tool, "Tool.exe", "7") { Sha256 = sha, Status = "detected", Malicious = 1 });
            var none = new List<(string, TcpConnection)>();
            var exceptions = new List<string> { HashGuardLogic.AutoBlockExceptionKey(tool, sha) }; // Stored in capitals.
            var (monitor, _) = Monitor(dir, () => none, elevated: true, cache: cache, exceptions: exceptions);

            var listed = monitor.Snapshot().Single();
            Equal("Tool.exe", listed.Name);
            True(listed.AllowedByYou);
            False(listed.Online);
        })),
        ("Network: a file signed by a trusted publisher is never blocked automatically, however flagged", () => WithTemp(dir =>
        {
            var windowsFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
            var cache = new HashCache();
            var sha = FileHash.Sha256FileAsync(windowsFile).GetAwaiter().GetResult();
            cache.Set(new ScanResult(windowsFile, "cmd.exe", "7") { Sha256 = sha, Status = "detected", Malicious = 9 });
            var none = new List<(string, TcpConnection)>();
            var (monitor, firewall) = Monitor(dir, () => none, elevated: true, cache: cache); // Trusts Microsoft Windows.

            Equal(0, monitor.BlockMalicious([windowsFile]).Count);
            Equal(0, firewall.BlockCalls);
            Equal(AutoBlockOutcome.TrustedSigner, monitor.StopAllowing(windowsFile));
            Equal(NetworkVerdictKind.Malicious, monitor.View(windowsFile).Verdict.Kind); // Still shown as flagged.
        })),
        ("MetaDefender: a 'Not Infected' verdict with no engines is clean, not a detection", () =>
        {
            var result = new ScanResult(@"C:\x.exe", "x.exe", "1") { Status = "unknown" };
            using var json = System.Text.Json.JsonDocument.Parse("""{"scan_results":{"total_detected_avs":0,"total_avs":21,"scan_all_result_a":"Not Infected","scan_all_result_i":0}}""");
            MetaDefenderProvider.ApplyStats(result, json.RootElement);
            Equal("clean", result.Status);
            Equal(0, result.Suspicious);

            var infected = new ScanResult(@"C:\y.exe", "y.exe", "1") { Status = "unknown" };
            using var bad = System.Text.Json.JsonDocument.Parse("""{"scan_results":{"total_detected_avs":0,"total_avs":21,"scan_all_result_a":"Infected","scan_all_result_i":1}}""");
            MetaDefenderProvider.ApplyStats(infected, bad.RootElement);
            Equal("detected", infected.Status);
        }),
        ("Hash cache: the viewer lists results newest first; Delete forgets one, Delete all forgets every one", () =>
        {
            var cache = new HashCache();
            cache.Set(new ScanResult(@"C:\Apps\old.exe", "old.exe", "1") { Sha256 = new string('1', 64), Status = "clean", Undetected = 70 });
            cache.Set(new ScanResult(@"C:\Apps\new.exe", "new.exe", "2") { Sha256 = new string('2', 64), Status = "detected", Malicious = 3 });
            True(cache.TryGet(new string('1', 64), out var older));
            older.CheckedAtUtc = DateTimeOffset.UtcNow.AddDays(-2);
            var listed = cache.Snapshot();
            Equal(2, listed.Count);
            Equal(new string('2', 64), listed[0].Sha256);
            Equal(@"C:\Apps\new.exe", listed[0].Path);

            True(cache.Remove(new string('2', 64)));
            Equal(new string('1', 64), cache.Snapshot().Single().Sha256);
            False(cache.TryGetKnownHash(@"C:\Apps\new.exe", out _));

            cache.Clear();
            Equal(0, cache.Snapshot().Count);
        }),
        ("Hash cache: loads arriving together share one load, so the cache is never emptied mid-load", () =>
        {
            var cache = new HashCache();
            var first = cache.EnsureLoadedAsync();
            var second = cache.EnsureLoadedAsync();
            True(ReferenceEquals(first, second) || first.IsCompleted);
            Task.WaitAll(first, second);
            True(cache.IsLoaded);
            True(cache.EnsureLoadedAsync().IsCompleted);
            True(cache.WaitForPendingLoadAsync().IsCompleted);
        }),
        ("File activity: media is skipped, repeats are ignored, a changed file is checked again", () => WithTemp(dir =>
        {
            var queue = new FileActivityQueue();
            var doc = Write(dir, "report.docm");
            False(queue.TryAdd(Write(dir, "holiday.jpg")));
            False(queue.TryAdd(Path.Combine(dir, "missing.exe")));
            True(queue.TryAdd(doc));
            False(queue.TryAdd(doc));
            Equal(doc, queue.TakeAll().Single());

            False(queue.TryAdd(doc)); // Unchanged since it was queued.
            File.AppendAllText(doc, " changed");
            File.SetLastWriteTimeUtc(doc, DateTime.UtcNow.AddMinutes(1));
            True(queue.TryAdd(doc));
        })),
        ("File activity: the queue holds at most 200 files", () => WithTemp(dir =>
        {
            var queue = new FileActivityQueue();
            for (var i = 0; i < FileActivityQueue.MaxQueued + 5; i++)
            {
                queue.TryAdd(Write(dir, $"f{i}.exe"));
            }

            Equal(FileActivityQueue.MaxQueued, queue.Count);
        })),
    ];

    private static (NetworkMonitor Monitor, FakeFirewall Firewall) Monitor(
        string dir,
        Func<List<(string, TcpConnection)>> connections,
        string mode = NetworkNotifyModes.Untrusted,
        bool elevated = false,
        HashCache? cache = null,
        List<string>? exceptions = null)
    {
        exceptions ??= [];
        var firewall = new FakeFirewall();
        var settings = () => new NetworkMonitorSettings(true, mode, AutoBlockMalicious: true, exceptions, ["Microsoft Windows", "Microsoft Corporation"]);
        var monitor = new NetworkMonitor(
            cache ?? new HashCache(),
            settings,
            exceptions.Add,
            prefix => exceptions.RemoveAll(e => e.StartsWith(prefix, StringComparison.Ordinal)),
            firewall,
            Path.Combine(dir, "network-apps.json"),
            Path.Combine(dir, "actions.log"),
            Path.Combine(dir, "HashGuard.exe"))
        {
            ReadConnections = () => connections().Select(c => (c.Item1, c.Item2)).ToList(),
            IsElevated = elevated,
        };
        return (monitor, firewall);
    }

    private static TcpConnection Conn(int pid, int port) =>
        new(pid, IPAddress.Parse("192.168.1.10"), 50000 + pid, IPAddress.Parse($"203.0.113.{pid}"), port, TcpState.Established);

    private static string Write(string dir, string name)
    {
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, name);
        return path;
    }

    private sealed class FakeFirewall : IFirewall
    {
        public HashSet<string> Blocked { get; } = new(StringComparer.OrdinalIgnoreCase);

        public int BlockCalls { get; private set; }

        public IReadOnlyList<HashGuardFirewallRule> ListRules() =>
            [.. Blocked.Select(path => new HashGuardFirewallRule(FirewallRules.RuleName(path, false), path, false, true))];

        public void Block(string path, bool alsoInbound)
        {
            BlockCalls++;
            Blocked.Add(path);
        }

        public int Unblock(string path) => Blocked.Remove(path) ? 1 : 0;

        public int RemoveAll()
        {
            var count = Blocked.Count;
            Blocked.Clear();
            return count;
        }

        public FirewallProfileState ProfileState() => new(true, "Windows Firewall is on.");
    }

    private static void WithTemp(Action<string> test)
    {
        var dir = Directory.CreateTempSubdirectory("hg-net").FullName;
        try
        {
            test(dir);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void Throws<T>(Action action) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new InvalidOperationException($"Expected <{expected}> but got <{actual}>.");
        }
    }

    private static void True(bool value)
    {
        if (!value)
        {
            throw new InvalidOperationException("Expected true.");
        }
    }

    private static void False(bool value) => True(!value);
}

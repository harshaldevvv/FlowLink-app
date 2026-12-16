// Transfer tests: Windows code <-> phone code (run on the desktop JVM), loopback only, no settings touched.
// Run from the repo root: tests\run.ps1
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using FlowLink.Core;
using Microsoft.Win32;

var javaClasses = args[0];
var work = Directory.CreateTempSubdirectory("flowlink-test").FullName;
const string Key = "K7Q2-M9XA-P3TR", OtherKey = "AAAA-BBBB-CCCC";
var keys = KeyMaterial.Derive(Key);
int failed = 0;

var source = Path.Combine(work, "photo.bin");
var bytes = RandomNumberGenerator.GetBytes(20 * 1024 * 1024 + 7);
File.WriteAllBytes(source, bytes);

await Test("same key group and signature on both sides", async () =>
{
    using var java = Java("sign", Key, "hello|x");
    var line = await java.StandardOutput.ReadToEndAsync();
    Check(line.Trim() == $"{keys.Group} {keys.Sign("hello|x")}", line);
});

await Test("Windows -> phone, 20 MB", async () =>
{
    var target = Path.Combine(work, "to-phone.bin");
    await SendToJava(Key, target);
    Check(File.ReadAllBytes(target).AsSpan().SequenceEqual(bytes), "bytes differ");
});

await Test("phone -> Windows, 20 MB", async () =>
{
    var (got, name) = await ReceiveFromJava(Key);
    Check(name == "photo.bin" && got.AsSpan().SequenceEqual(bytes), "bytes or name differ");
});

await Test("wrong key is rejected by the phone", async () =>
{
    var target = Path.Combine(work, "rejected.bin");
    await Throws(() => SendToJava(OtherKey, target));
    Check(!File.Exists(target), "file was written");
});

await Test("wrong key is rejected by Windows", async () => await Throws(() => ReceiveFromJava(OtherKey)));

await Test("Windows app keeps the file name and numbers only real duplicates", async () =>
{
    var folder = Path.Combine(work, "received");
    using var engine = new Engine(new Settings { SyncKey = Key, DownloadFolder = folder });
    for (int i = 0; i < 2; i++) await SendToEngine(engine);
    var names = Directory.GetFiles(folder).Select(Path.GetFileName).Order(StringComparer.Ordinal).ToArray();
    Check(names.SequenceEqual(new[] { "photo (1).bin", "photo.bin" }), string.Join(", ", names));
});

await Test("a silent sender is dropped", async () =>
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    using var silent = new TcpClient();
    await silent.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
    using var server = await listener.AcceptTcpClientAsync();
    listener.Stop();
    Protocol.IdleLimit = TimeSpan.FromSeconds(1);
    try
    {
        await Protocol.ReceiveAsync(keys, server.GetStream(), _ => Stream.Null, _ => Task.CompletedTask,
            _ => { }, null, default).WaitAsync(TimeSpan.FromSeconds(10));
        throw new Exception("accepted nothing");
    }
    catch (IOException) { }
    finally { Protocol.IdleLimit = TimeSpan.FromSeconds(60); }
});

await Test("Tailscale status: only my own online devices", () =>
{
    var ips = Tailscale.Parse("""
        {"Self":{"UserID":1},"Peer":{
          "a":{"UserID":1,"Online":true,"TailscaleIPs":["100.100.1.2","fd7a::1"]},
          "b":{"UserID":1,"Online":false,"TailscaleIPs":["100.100.1.3"]},
          "c":{"UserID":2,"Online":true,"TailscaleIPs":["100.100.1.4"]}}}
        """);
    Check(ips.SequenceEqual(new[] { "100.100.1.2" }), string.Join(",", ips));
    Check(Tailscale.Parse("""{"Self":{"UserID":1},"Peer":null}""").Length == 0, "no peers");
    Check(!Tailscale.IsTailscale("192.168.1.5") && !Tailscale.IsTailscale("100.20.0.1"), "range");
    return Task.CompletedTask;
});

await Test("a sent folder keeps its structure on a Windows receiver", async () =>
{
    var (picked, folder) = (MakeTree("tree-win"), Path.Combine(work, "tree-received"));
    var (r, files) = await SendThrough(folder, "windows", picked, picked);
    Check(r is { Sent: 4, Failed: 0 }, $"{r}");
    var want = new[] { @"Trip\a (1).txt", @"Trip\a.txt", @"Trip\sub\deeper\b (1).txt", @"Trip\sub\deeper\b.txt" };
    Check(files.SequenceEqual(want), string.Join(", ", files));
    Check(File.ReadAllText(Path.Combine(folder, @"Trip\sub\deeper\b.txt")) == "bee", "content differs");
});

await Test("a phone still gets flat \"Folder - sub - file\" names", async () =>
{
    var (r, files) = await SendThrough(Path.Combine(work, "flat-received"), "android", MakeTree("tree-phone"));
    Check(r is { Sent: 2, Failed: 0 }, $"{r}");
    Check(files.SequenceEqual(new[] { "Trip - a.txt", "Trip - sub - deeper - b.txt" }), string.Join(", ", files));
    Check(!System.Text.Json.JsonSerializer.Serialize(new Header { Name = "x" }).Contains("\"dir\""), "null dir was written");
});

await Test("missing files and empty folders are reported, not dropped", async () =>
{
    var empty = Directory.CreateDirectory(Path.Combine(work, "empty")).FullName;
    var (r, _) = await SendThrough(Path.Combine(work, "none-received"), "windows", empty, Path.Combine(work, "nope.txt"));
    Check(r is { Sent: 0, Failed: 2 } && r.Error != null, $"{r}");
});

await Test("unsafe folder names are refused, nothing leaves the download folder", async () =>
{
    var area = Path.Combine(work, "trap");
    var folder = Path.Combine(area, "inner", "received");
    using var engine = new Engine(new Settings { SyncKey = Key, DownloadFolder = folder });
    string[] bad =
    {
        "..", "../..", "a/../../b", ".", "", "a//b", "a/", "/abs", "C:", "C:/Windows", @"a\..\..\b", @"\\server\share",
        "CON", "a/nul.txt", "com1", "LPT9.log", "dot./b", "space /b", "a:b", "a*b", "a\0b",
    };
    foreach (var dir in bad)
        await Throws(() => SendHeader(engine, new Header { Type = "file", From = "pc-id", Name = "evil.txt", Dir = dir }));
    Check(!Directory.Exists(area), "something was created for a refused transfer");

    foreach (var name in new[] { "../../evil.txt", @"..\..\evil.txt", @"C:\Windows\evil.txt", "..", "CON", "aux.txt", "trail. . " })
        await SendHeader(engine, new Header { Type = "file", From = "pc-id", Name = name, Dir = "ok" });
    var written = Directory.GetFiles(area, "*", SearchOption.AllDirectories)
        .Select(f => Path.GetRelativePath(folder, f)).Order(StringComparer.Ordinal).ToArray();
    var want = new[]
    {
        @"ok\_CON", @"ok\_aux.txt", @"ok\evil (1).txt", @"ok\evil (2).txt", @"ok\evil.txt", @"ok\file", @"ok\trail",
    };
    Check(written.SequenceEqual(want), string.Join(", ", written));

    // A junction already in the download folder must not be followed out of it.
    var outside = Directory.CreateDirectory(Path.Combine(area, "outside")).FullName;
    using (var mk = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Path.Combine(folder, "jump")}\" \"{outside}\"")
        { UseShellExecute = false, RedirectStandardOutput = true })!)
        await mk.WaitForExitAsync();
    Check(Directory.Exists(Path.Combine(folder, "jump")), "junction not made");
    await Throws(() => SendHeader(engine, new Header { Type = "file", From = "pc-id", Name = "evil.txt", Dir = "jump" }));
    Check(Directory.GetFileSystemEntries(outside).Length == 0, "followed the junction");
    Directory.Delete(Path.Combine(folder, "jump"));
});

await Test("an unsigned transfer creates no sender-named folder", async () =>
{
    var folder = Path.Combine(work, "unsigned-received");
    using var engine = new Engine(new Settings { SyncKey = Key, DownloadFolder = folder });
    await Throws(() => SendHeader(engine, new Header { Type = "file", From = "x", Name = "a.txt", Dir = "junk" },
        KeyMaterial.Derive(OtherKey)));
    Check(Directory.GetFileSystemEntries(folder).Length == 0, "left something behind");
});

await Test("old default download folder moves, a chosen one stays", () =>
{
    var downloads = Paths.Downloads();
    var old = new Settings { DownloadFolder = Paths.OldDefaultDownloadFolder.ToUpperInvariant() + "\\" };
    old.Migrate();
    Check(old.DownloadFolder == downloads && Path.IsPathFullyQualified(downloads), old.DownloadFolder);
    var custom = new Settings { DownloadFolder = @"D:\Incoming" };
    custom.Migrate();
    Check(custom.DownloadFolder == @"D:\Incoming", custom.DownloadFolder);
    old.DownloadFolder = Paths.OldDefaultDownloadFolder; // picked again by hand after the move
    old.Migrate();
    Check(old.DownloadFolder == Paths.OldDefaultDownloadFolder, "moved twice");
    Check(new Settings().ExplorerMenu, "menu should be on by default");
    return Task.CompletedTask;
});

await Test("right-click menu: one entry per device, safe names, removed when off", () =>
{
    var root = @"Software\FlowLinkTest-" + Guid.NewGuid().ToString("N"); // never the real Explorer keys
    var id = Guid.NewGuid().ToString();
    var exe = @"C:\Some Folder\FlowLink.exe";
    var peers = new List<Peer>
    {
        new() { Id = id, Name = "@evil.dll,-1 \" & calc\r\n\u202E" + new string('x', 500) },
        new() { Id = @"..\..\Run", Name = "bad id" },
        new() { Id = "{" + id + "}", Name = "braced" },
        new() { Id = " " + id, Name = "padded" },
    };
    try
    {
        ExplorerMenu.Sync(true, peers, exe, root);
        foreach (var target in new[] { "*", "Directory" })
        {
            using var menu = Registry.CurrentUser.OpenSubKey($@"{root}\{target}\shell\FlowLink.Send")!;
            Check((string?)menu.GetValue("MUIVerb") == "Send with FlowLink" && (string?)menu.GetValue("SubCommands") == "", "parent");
            Check((string?)menu.GetValue("Icon") == $"\"{exe}\",0", "icon");
            using var shell = menu.OpenSubKey("shell")!;
            Check(shell.GetSubKeyNames().SequenceEqual(new[] { id }), string.Join(",", shell.GetSubKeyNames()));
            var label = (string)shell.OpenSubKey(id)!.GetValue("MUIVerb")!;
            Check(label.StartsWith("Send to @evil.dll,-1 \" && calc") && label.Length < 80 && !label.Any(char.IsControl) &&
                  !label.Contains('\u202E'), label);
            var command = (string)shell.OpenSubKey($@"{id}\command")!.GetValue("")!;
            Check(command == $"\"{exe}\" --send-to {id} \"%1\"", command);
        }

        peers[0].Name = "Laptop";
        var second = new Peer { Id = Guid.NewGuid().ToString(), Name = "Phone" };
        ExplorerMenu.Sync(true, new[] { peers[0], second }, exe, root);
        string[] Entries() => Registry.CurrentUser.OpenSubKey($@"{root}\*\shell\FlowLink.Send\shell")!.GetSubKeyNames();
        Check(Entries().Length == 2, "added");
        Check((string?)Registry.CurrentUser.OpenSubKey($@"{root}\*\shell\FlowLink.Send\shell\{id}")!.GetValue("MUIVerb") ==
              "Send to Laptop", "renamed");
        ExplorerMenu.Sync(true, new[] { second }, exe, root);
        Check(Entries().SequenceEqual(new[] { second.Id }), "forgotten");
        ExplorerMenu.Sync(false, new[] { second }, exe, root);
        foreach (var target in new[] { "*", "Directory" })
            Check(Registry.CurrentUser.OpenSubKey($@"{root}\{target}\shell\FlowLink.Send") == null, "not removed");
    }
    finally { Registry.CurrentUser.DeleteSubKeyTree(root, false); }
    return Task.CompletedTask;
});

await Test("many processes hand over at once and arrive as one batch", async () =>
{
    var pipe = "FlowLinkTest-" + Guid.NewGuid().ToString("N");
    var id = Guid.NewGuid().ToString();
    var batches = new List<string[]>();
    int sending = 0, overlapped = 0;
    var queue = new SendQueue(async (_, paths) =>
    {
        if (Interlocked.Increment(ref sending) > 1) overlapped++;
        lock (batches) batches.Add(paths.ToArray());
        await Task.Delay(700);
        Interlocked.Decrement(ref sending);
    }, TimeSpan.FromMilliseconds(400));
    using var stop = new CancellationTokenSource();
    Task[] Senders(int from, int count) => Enumerable.Range(from, count).Select(i => Task.Factory.StartNew(
        () => InstancePipe.Send(pipe, new[] { InstancePipe.SendLine(id, $@"C:\files\ü {i}.txt") }),
        TaskCreationOptions.LongRunning)).ToArray();
    int Total() { lock (batches) return batches.Sum(b => b.Length); }

    var first = Senders(0, 60); // started before anything is listening, like a cold start
    await Task.Delay(300);
    var server = InstancePipe.ServeAsync(pipe, lines =>
    {
        foreach (var line in lines)
            if (InstancePipe.TryParseSendLine(line, out var peer, out var path)) queue.Add(peer, path);
    }, stop.Token);
    await Task.WhenAll(first);
    while (Total() < 60) await Task.Delay(50);
    Check(batches.Count == 1, $"{batches.Count} batches");
    await Task.WhenAll(Senders(60, 5)); // arrive while the first batch is still sending
    while (Total() < 65) await Task.Delay(50);
    await Task.Delay(900);
    stop.Cancel();
    await server;
    Check(batches.SelectMany(b => b).Distinct().Count() == 65 && overlapped == 0, $"{Total()} paths, {overlapped} overlaps");
    Check(!InstancePipe.TryParseSendLine("--send-to|nope|C:\\x", out _, out _) &&
          !InstancePipe.TryParseSendLine(@"C:\x", out _, out _), "bad line accepted");
});

await Test("unattended send reports start, success, offline and unknown device", async () =>
{
    var folder = Path.Combine(work, "notify-received");
    using var receiver = new Engine(new Settings { SyncKey = Key, DownloadFolder = folder });
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var accept = Task.Run(async () => await receiver.HandleConnection(await listener.AcceptTcpClientAsync()));
    var peer = new Peer
    {
        Id = Guid.NewGuid().ToString(), Name = "Laptop", Platform = "windows", Ip = "127.0.0.1",
        Port = ((IPEndPoint)listener.LocalEndpoint).Port,
    };
    using var sender = new Engine(new Settings { SyncKey = Key, Peers = new() { peer } }); // never started
    var seen = new List<(string Title, string Text, bool Error)>();
    Task Send(string id) => sender.SendToAsync(id, new[] { source }, TimeSpan.FromSeconds(2),
        (t, m, e) => seen.Add((t, m, e)));

    await Send(peer.Id);
    Check(seen.Count == 2 && seen[1] is { Title: "Laptop is offline", Error: true }, string.Join(" / ", seen));
    seen.Clear();
    var online = Send(peer.Id);
    await Task.Delay(500);
    peer.LastSeen = DateTime.UtcNow; // comes online during the wait
    await online;
    await accept;
    listener.Stop();
    Check(seen.Count == 2 && seen[0].Title == "Sending to Laptop" && seen[1] is { Title: "Sent to Laptop", Error: false },
        string.Join(" / ", seen));
    Check(File.Exists(Path.Combine(folder, "photo.bin")), "not received");
    seen.Clear();
    await Send(Guid.NewGuid().ToString());
    Check(seen.Count == 1 && seen[0].Error, string.Join(" / ", seen));
});

// The Rust desktop app. FLOWLINK_RUST names the built flowlink-interop program.
await Test("desktop app vectors match the C# code", () => Desktop.Vectors(Environment.GetEnvironmentVariable("FLOWLINK_VECTORS") ?? "tests/vectors/flowlink-v1.json"));
if (Environment.GetEnvironmentVariable("FLOWLINK_RUST") is { Length: > 0 } rustExe)
{
    await Test("Windows -> Rust app: folder, clipboard, wrong key", () => Desktop.CSharpToRust(rustExe));
    await Test("Rust app -> Windows: folder, clipboard, wrong key", () => Desktop.RustToCSharp(rustExe));
}
else Console.WriteLine("SKIP Rust app loopback (FLOWLINK_RUST not set)");

Console.WriteLine($"live: Tailscale reports {(await Tailscale.PeerIpsAsync(default)).Length} online device(s)");
Directory.Delete(work, true);
Console.WriteLine(failed == 0 ? "ALL PASSED" : $"{failed} FAILED");
return failed;

async Task Test(string name, Func<Task> body)
{
    try { await body().WaitAsync(TimeSpan.FromSeconds(90)); Console.WriteLine("PASS " + name); }
    catch (Exception ex) { failed++; Console.WriteLine($"FAIL {name}: {ex.Message}"); }
}

static void Check(bool ok, string why) { if (!ok) throw new Exception(why); }

static async Task Throws(Func<Task> body)
{
    try { await body(); }
    catch { return; }
    throw new Exception("expected a failure");
}

Process Java(params string[] more)
{
    var info = new ProcessStartInfo("java") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
    foreach (var a in new[] { "-cp", javaClasses, "dev.harshal.flowlink.InteropTest" }.Concat(more)) info.ArgumentList.Add(a);
    return Process.Start(info)!;
}

async Task SendToJava(string key, string target)
{
    using var java = Java("receive", key, target);
    var port = int.Parse((await java.StandardOutput.ReadLineAsync())!);
    try
    {
        await using var fs = File.OpenRead(source);
        var h = new Header { Type = "file", From = "pc-id", FromName = "Desk PC", Name = "photo.bin" };
        await Protocol.SendAsync(keys, new Peer { Name = "phone", Ip = "127.0.0.1", Port = port }, h, fs, fs.Length, null);
    }
    finally { await java.WaitForExitAsync(); }
}

async Task SendToEngine(Engine engine)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    try
    {
        await using var fs = File.OpenRead(source);
        var h = new Header { Type = "file", From = "pc-id", FromName = "Desk PC", Name = "photo.bin" };
        var peer = new Peer { Name = "engine", Ip = "127.0.0.1", Port = ((IPEndPoint)listener.LocalEndpoint).Port };
        var send = Protocol.SendAsync(keys, peer, h, fs, fs.Length, null);
        var receive = engine.HandleConnection(await listener.AcceptTcpClientAsync());
        await Task.WhenAll(send, receive);
    }
    finally { listener.Stop(); }
}

// A folder "Trip" with a.txt and sub\deeper\b.txt; returns the path to pick.
string MakeTree(string name)
{
    var trip = Path.Combine(work, name, "Trip");
    Directory.CreateDirectory(Path.Combine(trip, "sub", "deeper"));
    File.WriteAllText(Path.Combine(trip, "a.txt"), "ay");
    File.WriteAllText(Path.Combine(trip, "sub", "deeper", "b.txt"), "bee");
    return trip;
}

// Sends paths with one engine to another over loopback; returns the result and what arrived.
async Task<(SendResult Result, string[] Files)> SendThrough(string folder, string platform, params string[] paths)
{
    Directory.CreateDirectory(folder);
    using var receiver = new Engine(new Settings { SyncKey = Key, DownloadFolder = folder });
    using var sender = new Engine(new Settings { SyncKey = Key });
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    using var stop = new CancellationTokenSource();
    var handled = new List<Task>();
    var accept = Task.Run(async () =>
    {
        try { while (true) handled.Add(receiver.HandleConnection(await listener.AcceptTcpClientAsync(stop.Token))); }
        catch (OperationCanceledException) { }
    });
    var peer = new Peer { Name = "receiver", Platform = platform, Ip = "127.0.0.1", Port = ((IPEndPoint)listener.LocalEndpoint).Port };
    var result = await sender.SendFilesAsync(paths, peer);
    stop.Cancel();
    await accept;
    await Task.WhenAll(handled);
    listener.Stop();
    return (result, Directory.GetFiles(folder, "*", SearchOption.AllDirectories)
        .Select(f => Path.GetRelativePath(folder, f)).Order(StringComparer.Ordinal).ToArray());
}

// One small transfer with a hand-made header, to the engine's real receive code.
async Task SendHeader(Engine engine, Header h, KeyMaterial? with = null)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    try
    {
        var peer = new Peer { Name = "engine", Ip = "127.0.0.1", Port = ((IPEndPoint)listener.LocalEndpoint).Port };
        var send = Protocol.SendAsync(with ?? keys, peer, h, new MemoryStream(new byte[] { 1, 2, 3 }), 3, null);
        var receive = engine.HandleConnection(await listener.AcceptTcpClientAsync());
        await receive;
        await send;
    }
    finally { listener.Stop(); }
}

async Task<(byte[] Data, string? Name)> ReceiveFromJava(string javaKey)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    using var java = Java("send", javaKey, ((IPEndPoint)listener.LocalEndpoint).Port.ToString(), source);
    try
    {
        using var client = await listener.AcceptTcpClientAsync();
        var data = new MemoryStream();
        string? name = null;
        await using var ns = client.GetStream();
        await Protocol.ReceiveAsync(keys, ns, _ => data, h => { name = h.Name; return Task.CompletedTask; },
            _ => { }, null, default);
        await java.WaitForExitAsync();
        Check(java.ExitCode == 0, await java.StandardError.ReadToEndAsync());
        return (data.ToArray(), name);
    }
    finally
    {
        listener.Stop();
        if (!java.HasExited) java.Kill();
    }
}

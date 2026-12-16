using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FlowLink.Core;

public sealed record ReceivedClip(Peer From, string Mime, byte[] Data);
public sealed record ReceivedFile(Peer From, string Path);
public sealed record TransferProgress(string Label, long Done, long Total, bool Finished);
/// <summary>Files sent and not sent; <paramref name="Error"/> is the first reason.</summary>
public sealed record SendResult(int Sent, int Failed, string? Error);

/// <summary>Discovery, receiving and sending. UI-agnostic; events fire on worker threads.</summary>
public sealed class Engine : IDisposable
{
    public Settings Settings { get; }
    public KeyMaterial? Keys { get; private set; }

    public event Action? PeersChanged;
    public event Action<string>? Log;
    public event Action<ReceivedClip>? ClipReceived;
    public event Action<ReceivedFile>? FileReceived;
    public event Action<TransferProgress>? Progress;

    readonly CancellationTokenSource _cts = new();
    readonly object _peerLock = new();
    readonly object _fileLock = new();
    readonly HashSet<string> _warnedGroups = new();
    UdpClient? _udp;
    TcpListener? _tcp;

    public Engine(Settings settings)
    {
        Settings = settings;
        if (settings.SyncKey.Length > 0) Keys = KeyMaterial.Derive(settings.SyncKey);
    }

    public List<Peer> Peers
    {
        get { lock (_peerLock) return Settings.Peers.ToList(); }
    }

    public List<Peer> OnlinePeers => Peers.Where(p => p.Online).ToList();

    public void SetKey(string key)
    {
        Settings.SyncKey = key;
        Keys = KeyMaterial.Derive(key);
        Settings.Save();
        _ = SayHelloAsync();
    }

    public void Start()
    {
        _udp = new UdpClient(AddressFamily.InterNetwork);
        _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udp.EnableBroadcast = true;
        _udp.Client.Bind(new IPEndPoint(IPAddress.Any, Protocol.UdpPort));
        _tcp = new TcpListener(IPAddress.Any, Protocol.TcpPort);
        _tcp.Start();

        _ = Task.Run(UdpLoop);
        _ = Task.Run(AcceptLoop);
        _ = Task.Run(HelloLoop);
        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
    }

    void OnNetworkChanged(object? s, EventArgs e) => _ = Task.Delay(1500).ContinueWith(_ => SayHelloAsync());

    // ---------------------------------------------------------------- discovery

    string HelloPacket(string kind)
    {
        var k = Keys!;
        long ts = Protocol.Now;
        var name = Settings.DeviceName;
        var sig = k.Sign($"hello|{kind}|{Settings.DeviceId}|{name}|windows|{Protocol.TcpPort}|{ts}");
        return new JsonObject
        {
            ["app"] = "flowlink", ["v"] = 1, ["kind"] = kind, ["id"] = Settings.DeviceId, ["name"] = name,
            ["platform"] = "windows", ["port"] = Protocol.TcpPort, ["ts"] = ts, ["group"] = k.Group, ["sig"] = sig,
        }.ToJsonString();
    }

    static IEnumerable<IPAddress> BroadcastAddresses()
    {
        yield return IPAddress.Broadcast;
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask == null) continue;
                var ip = ua.Address.GetAddressBytes();
                var mask = ua.IPv4Mask.GetAddressBytes();
                if (ip[0] == 169 && ip[1] == 254) continue;
                var b = new byte[4];
                for (int i = 0; i < 4; i++) b[i] = (byte)(ip[i] | ~mask[i]);
                yield return new IPAddress(b);
            }
        }
    }

    public async Task SayHelloAsync()
    {
        if (Keys == null || _udp == null) return;
        var data = Encoding.UTF8.GetBytes(HelloPacket("hello"));
        var targets = BroadcastAddresses().Select(a => a.ToString())
            .Concat(Peers.Where(p => p.Ip.Length > 0).Select(p => p.Ip))
            .Concat(await Tailscale.PeerIpsAsync(_cts.Token)).Distinct().ToList();
        foreach (var t in targets)
        {
            try { await _udp.SendAsync(data, data.Length, new IPEndPoint(IPAddress.Parse(t), Protocol.UdpPort)); }
            catch { /* interface went away, unreachable host etc. */ }
        }
    }

    /// <summary>For networks that block broadcasts, or VPNs like Tailscale.</summary>
    public async Task<bool> ProbeAsync(IPAddress ip)
    {
        if (Keys == null || _udp == null || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var data = Encoding.UTF8.GetBytes(HelloPacket("hello"));
        for (int i = 0; i < 6; i++)
        {
            try { await _udp.SendAsync(data, data.Length, new IPEndPoint(ip, Protocol.UdpPort)); }
            catch (SocketException) { return false; } // no route to that address
            await Task.Delay(500);
            if (Peers.Any(p => p.Ip == ip.ToString() && p.Online)) return true;
        }
        return false;
    }

    async Task HelloLoop()
    {
        int tick = 0;
        while (!_cts.IsCancellationRequested)
        {
            await SayHelloAsync();
            if (++tick % 3 == 0) PeersChanged?.Invoke(); // refresh online/offline state in the UI
            await Task.Delay(5000, _cts.Token).ContinueWith(_ => { });
        }
    }

    async Task UdpLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            UdpReceiveResult r;
            try { r = await _udp!.ReceiveAsync(_cts.Token); }
            catch (OperationCanceledException) { return; }
            catch (SocketException) { continue; } // ICMP port unreachable from a peer that went away
            try { HandleHello(r); }
            catch { /* garbage packet */ }
        }
    }

    void HandleHello(UdpReceiveResult r)
    {
        var o = JsonNode.Parse(r.Buffer)!.AsObject();
        if ((string?)o["app"] != "flowlink" || Keys == null) return;
        string id = (string)o["id"]!, kind = (string)o["kind"]!, name = (string)o["name"]!,
            platform = (string)o["platform"]!, group = (string?)o["group"] ?? "";
        int port = (int)o["port"]!;
        long ts = (long)o["ts"]!;
        if (id == Settings.DeviceId) return;
        var ip = r.RemoteEndPoint.Address.ToString();

        if (group != Keys.Group)
        {
            if (_warnedGroups.Add(id))
                Log?.Invoke($"Found \"{name}\" at {ip}, but it uses a different sync key.");
            return;
        }
        if (!Keys.Verify($"hello|{kind}|{id}|{name}|{platform}|{port}|{ts}", (string?)o["sig"])) return;

        bool changed, isNew = false, answer;
        lock (_peerLock)
        {
            var p = Settings.Peers.FirstOrDefault(x => x.Id == id);
            if (p == null)
            {
                p = new Peer { Id = id };
                Settings.Peers.Add(p);
                isNew = true;
            }
            answer = DateTime.UtcNow - p.LastSeen > TimeSpan.FromSeconds(10);
            // Heard over both the local network and Tailscale: stay on the local address while it still answers.
            if (!Tailscale.IsTailscale(ip)) p.LanSeen = DateTime.UtcNow;
            else if (DateTime.UtcNow - p.LanSeen < TimeSpan.FromSeconds(20)) ip = p.Ip;
            changed = isNew || !p.Online || p.Ip != ip || p.Name != name;
            bool persist = isNew || p.Ip != ip || p.Name != name || p.Port != port;
            p.Name = name; p.Platform = platform; p.Ip = ip; p.Port = port;
            p.LastSeen = DateTime.UtcNow;
            if (persist) Settings.Save();
        }
        if (isNew) Log?.Invoke($"Paired with {name} ({platform}, {ip})");
        if (answer && kind == "hello")
        {
            var data = Encoding.UTF8.GetBytes(HelloPacket("reply"));
            _ = _udp!.SendAsync(data, data.Length, new IPEndPoint(r.RemoteEndPoint.Address, Protocol.UdpPort));
        }
        if (changed) PeersChanged?.Invoke();
    }

    public void Forget(Peer peer)
    {
        lock (_peerLock) Settings.Peers.RemoveAll(p => p.Id == peer.Id);
        Settings.Save();
        PeersChanged?.Invoke();
    }

    // ---------------------------------------------------------------- receiving

    async Task AcceptLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient c;
            try { c = await _tcp!.AcceptTcpClientAsync(_cts.Token); }
            catch (OperationCanceledException) { return; }
            catch (SocketException) { continue; }
            _ = Task.Run(() => HandleConnection(c));
        }
    }

    internal async Task HandleConnection(TcpClient client)
    {
        using var _ = client;
        var keys = Keys;
        if (keys == null) return;
        var remoteIp = ((IPEndPoint)client.Client.RemoteEndPoint!).Address.ToString();
        string? tempPath = null, folder = null;
        var fileName = "";
        MemoryStream? clip = null;
        var progressLabel = "";
        try
        {
            await using var ns = client.GetStream();
            await Protocol.ReceiveAsync(keys, ns,
                openSink: h =>
                {
                    if (h.Type == "clip") return clip = new MemoryStream();
                    folder = Paths.TargetFolder(Settings.DownloadFolder, h.Dir); // refuses unsafe names up front
                    fileName = Paths.SafeName(h.Name);
                    progressLabel = $"Receiving {fileName} from {h.FromName}";
                    // The header isn't verified yet: write to a part file with a name of our own, and only
                    // create sender-named folders once the signature has checked out.
                    Directory.CreateDirectory(Settings.DownloadFolder);
                    tempPath = Path.Combine(Settings.DownloadFolder, $"{Guid.NewGuid():N}.flowlink-part");
                    return new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20);
                },
                commit: h =>
                {
                    var from = PeerFor(h, remoteIp);
                    if (h.Type == "file")
                    {
                        string finalPath;
                        try
                        {
                            lock (_fileLock) // two files with one name arriving together must not collide
                            {
                                Directory.CreateDirectory(folder!);
                                finalPath = UniquePath(folder!, fileName);
                                File.Move(tempPath!, finalPath);
                            }
                        }
                        catch
                        {
                            try { File.Delete(tempPath!); } catch { }
                            Progress?.Invoke(new TransferProgress(progressLabel, 0, h.Size, true));
                            throw;
                        }
                        Progress?.Invoke(new TransferProgress(progressLabel, h.Size, h.Size, true));
                        var shown = Path.GetRelativePath(Settings.DownloadFolder, finalPath);
                        Log?.Invoke($"Received {shown} ({Fmt(h.Size)}) from {from.Name}");
                        FileReceived?.Invoke(new ReceivedFile(from, finalPath));
                    }
                    else
                    {
                        ClipReceived?.Invoke(new ReceivedClip(from, h.Mime ?? "text/plain", clip!.ToArray()));
                    }
                    return Task.CompletedTask;
                },
                abort: h =>
                {
                    if (tempPath != null) try { File.Delete(tempPath); } catch { }
                    if (h.Type == "file") Progress?.Invoke(new TransferProgress(progressLabel, 0, h.Size, true));
                },
                progress: (h, done) =>
                {
                    if (h.Type == "file" && (done == h.Size || done % (4 << 20) < 262144))
                        Progress?.Invoke(new TransferProgress(progressLabel, done, h.Size, false));
                },
                _cts.Token);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            Log?.Invoke($"Incoming transfer from {remoteIp} failed: {ex.Message}");
        }
    }

    Peer PeerFor(Header h, string ip)
    {
        lock (_peerLock)
            return Settings.Peers.FirstOrDefault(p => p.Id == h.From)
                   ?? new Peer { Id = h.From, Name = h.FromName, Ip = ip };
    }

    static string UniquePath(string dir, string name)
    {
        var path = Path.Combine(dir, name);
        var stem = Path.GetFileNameWithoutExtension(name);
        var ext = Path.GetExtension(name);
        for (int i = 1; Path.Exists(path); i++)
            path = Path.Combine(dir, $"{stem} ({i}){ext}");
        return path;
    }

    public static string Fmt(long b) => b switch
    {
        < 1024 => $"{b} B",
        < 1024 * 1024 => $"{b / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{b / 1048576.0:0.#} MB",
        _ => $"{b / 1073741824.0:0.##} GB",
    };

    // ---------------------------------------------------------------- sending

    Header NewHeader(string type) => new()
    {
        Type = type, From = Settings.DeviceId, FromName = Settings.DeviceName,
    };

    /// <summary>Sends clipboard content to each peer in parallel. Returns how many accepted it.</summary>
    public async Task<int> SendClipAsync(string mime, byte[] data, IEnumerable<Peer> targets)
    {
        if (Keys == null) return 0;
        var tasks = targets.Select(async p =>
        {
            try
            {
                var h = NewHeader("clip");
                h.Mime = mime;
                await Protocol.SendAsync(Keys, p, h, new MemoryStream(data), data.Length, null, _cts.Token);
                return 1;
            }
            catch (Exception ex)
            {
                Log?.Invoke($"Clipboard to {p.Name} failed: {ex.Message}");
                return 0;
            }
        });
        return (await Task.WhenAll(tasks)).Sum();
    }

    public async Task<SendResult> SendFilesAsync(IReadOnlyList<string> paths, Peer target)
    {
        int sent = 0, failed = 0;
        string? error = null;
        void Fail(string what, string why)
        {
            failed++;
            error ??= $"{what}: {why}";
            Log?.Invoke($"Sending {what} to {target.Name} failed: {why}");
        }

        if (Keys == null) return new SendResult(0, paths.Count, "No sync key is set");
        var files = new List<(string Path, string Name, string? Dir)>();
        foreach (var p in paths)
        {
            try
            {
                int before = files.Count;
                files.AddRange(Expand(p));
                if (files.Count == before) Fail(p, Directory.Exists(p) ? "the folder is empty" : "file not found");
            }
            catch (Exception ex) { Fail(p, ex.Message); }
        }

        // Only Windows understands "dir"; others get the folder spelled out in the file name.
        bool tree = target.Platform == "windows";
        foreach (var (path, name, dir) in files)
        {
            var shown = dir == null ? name : tree ? $"{dir}/{name}" : $"{dir.Replace("/", " - ")} - {name}";
            var label = $"Sending {shown} to {target.Name}";
            try
            {
                await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20);
                long size = fs.Length;
                var h = NewHeader("file");
                h.Name = tree ? name : shown;
                h.Dir = tree ? dir : null;
                long last = 0;
                var prog = new Progress<long>(done =>
                {
                    if (done - last >= (4 << 20) || done == size)
                    {
                        last = done;
                        Progress?.Invoke(new TransferProgress(label, done, size, false));
                    }
                });
                Progress?.Invoke(new TransferProgress(label, 0, size, false));
                await Protocol.SendAsync(Keys, target, h, fs, size, prog, _cts.Token);
                Progress?.Invoke(new TransferProgress(label, size, size, true));
                Log?.Invoke($"Sent {shown} ({Fmt(size)}) to {target.Name}");
                sent++;
            }
            catch (Exception ex)
            {
                Progress?.Invoke(new TransferProgress(label, 0, 1, true));
                Fail(shown, ex.Message);
            }
        }
        return new SendResult(sent, failed, error);
    }

    /// <summary>
    /// The unattended send behind Explorer's menu: waits a little for the device to show up and reports
    /// the start and the outcome through <paramref name="notify"/> (title, text, is error).
    /// </summary>
    public async Task SendToAsync(string peerId, IReadOnlyList<string> paths, TimeSpan wait,
        Action<string, string, bool> notify)
    {
        var what = paths.Count == 1 ? Path.GetFileName(Path.TrimEndingDirectorySeparator(paths[0])) : $"{paths.Count} items";
        if (what.Length == 0) what = paths[0]; // a whole drive
        void Report(string title, string text, bool isError)
        {
            if (isError) Log?.Invoke($"{title}. {text}");
            notify(title, text, isError);
        }

        try
        {
            var peer = Peers.FirstOrDefault(p => p.Id == peerId);
            if (Keys == null || peer == null)
            {
                Report("Not sent", $"{what}: " + (Keys == null ? "no sync key is set." : "that device is no longer paired."), true);
                return;
            }
            Report($"Sending to {peer.Name}", what, false);
            if (!peer.Online)
            {
                _ = SayHelloAsync();
                var until = DateTime.UtcNow + wait;
                while (!peer.Online && DateTime.UtcNow < until) await Task.Delay(200, _cts.Token);
            }
            if (!peer.Online)
            {
                Report($"{peer.Name} is offline", $"Not sent: {what}", true);
                return;
            }
            var r = await SendFilesAsync(paths, peer);
            if (r.Failed == 0) Report($"Sent to {peer.Name}", r.Sent == 1 ? what : $"{what} ({r.Sent} files)", false);
            else Report($"Sending to {peer.Name} failed", $"{r.Failed} of {r.Sent + r.Failed} not sent. {r.Error}", true);
        }
        catch (Exception ex) { Report("Not sent", $"{what}: {ex.Message}", true); }
    }

    /// <summary>A folder becomes its files, each with its folder relative to the one that was picked.</summary>
    static IEnumerable<(string Path, string Name, string? Dir)> Expand(string path)
    {
        if (File.Exists(path)) { yield return (path, Path.GetFileName(path), null); yield break; }
        if (!Directory.Exists(path)) yield break;
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var root = Path.GetDirectoryName(full) ?? full; // a whole drive has no parent
        foreach (var f in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
        {
            var dir = Path.GetDirectoryName(Path.GetRelativePath(root, f));
            yield return (f, Path.GetFileName(f), string.IsNullOrEmpty(dir) ? null : dir.Replace('\\', '/'));
        }
    }

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        _cts.Cancel();
        _udp?.Dispose();
        _tcp?.Stop();
    }
}

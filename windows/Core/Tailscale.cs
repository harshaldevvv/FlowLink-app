using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace FlowLink.Core;

/// <summary>
/// Asks the local Tailscale client for the addresses of this user's other devices.
/// Broadcasts do not cross a tailnet, so these get their hello directly. Without Tailscale the list is empty.
/// </summary>
public static class Tailscale
{
    static string[] _cache = Array.Empty<string>();
    static DateTime _nextRefresh;

    /// <summary>100.64.0.0/10, the range Tailscale hands out.</summary>
    public static bool IsTailscale(string ip) =>
        IPAddress.TryParse(ip, out var a) && a.AddressFamily == AddressFamily.InterNetwork &&
        a.GetAddressBytes() is var b && b[0] == 100 && b[1] >= 64 && b[1] <= 127;

    public static async Task<string[]> PeerIpsAsync(CancellationToken ct)
    {
        if (DateTime.UtcNow < _nextRefresh) return _cache;
        _nextRefresh = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        try { _cache = Parse(await StatusAsync(ct)); }
        catch { _cache = Array.Empty<string>(); } // not installed, stopped, or too slow
        return _cache;
    }

    static async Task<string> StatusAsync(CancellationToken ct)
    {
        var installed = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Tailscale", "tailscale.exe");
        using var p = Process.Start(new ProcessStartInfo(File.Exists(installed) ? installed : "tailscale", "status --json")
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8,
        })!;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var json = await p.StandardOutput.ReadToEndAsync(timeout.Token);
            await p.WaitForExitAsync(timeout.Token);
            return json;
        }
        catch (OperationCanceledException)
        {
            p.Kill();
            throw;
        }
    }

    /// <summary>IPv4 addresses of online peers that belong to the same Tailscale user as this device.</summary>
    public static string[] Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!root.TryGetProperty("Peer", out var peers) || peers.ValueKind != JsonValueKind.Object)
            return Array.Empty<string>();
        long me = root.GetProperty("Self").GetProperty("UserID").GetInt64();
        var ips = new List<string>();
        foreach (var entry in peers.EnumerateObject())
        {
            var peer = entry.Value;
            if (!peer.TryGetProperty("UserID", out var user) || user.GetInt64() != me) continue;
            if (!peer.TryGetProperty("Online", out var online) || !online.GetBoolean()) continue;
            if (!peer.TryGetProperty("TailscaleIPs", out var list) || list.ValueKind != JsonValueKind.Array) continue;
            foreach (var item in list.EnumerateArray())
                if (item.GetString() is { } ip && IsTailscale(ip)) ips.Add(ip);
        }
        return ips.ToArray();
    }
}

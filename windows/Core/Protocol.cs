using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FlowLink.Core;

public sealed class Header
{
    [JsonPropertyName("type")] public string Type { get; set; } = "";
    [JsonPropertyName("from")] public string From { get; set; } = "";
    [JsonPropertyName("fromName")] public string FromName { get; set; } = "";
    [JsonPropertyName("ts")] public long Ts { get; set; }
    [JsonPropertyName("iv")] public string Iv { get; set; } = "";
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("mime")] public string? Mime { get; set; }
    [JsonPropertyName("name")] public string? Name { get; set; }
    /// <summary>Folder the file sits in, relative, '/' separated. Left out for a loose file.</summary>
    [JsonPropertyName("dir"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Dir { get; set; }
}

/// <summary>Wire format for one transfer. See PROTOCOL.md.</summary>
public static class Protocol
{
    public const int UdpPort = 47820;
    public const int TcpPort = 47821;
    public const long MaxClip = 50L * 1024 * 1024;
    static readonly byte[] Magic = "FLK1"u8.ToArray();
    static readonly TimeSpan MaxSkew = TimeSpan.FromMinutes(15);
    /// <summary>A transfer that moves nothing for this long is dead (Wi-Fi gone, laptop asleep).</summary>
    public static TimeSpan IdleLimit = TimeSpan.FromSeconds(60);

    public static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    public static async Task SendAsync(KeyMaterial keys, Peer peer, Header h, Stream payload, long size,
        IProgress<long>? progress, CancellationToken ct = default)
    {
        using var tcp = new TcpClient { NoDelay = true };
        using (var cts = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            try { await tcp.ConnectAsync(IPAddress.Parse(peer.Ip), peer.Port, cts.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new IOException($"{peer.Name} did not answer at {peer.Ip} (offline or blocked by a firewall)");
            }
        }
        await using var ns = tcp.GetStream();

        var iv = RandomNumberGenerator.GetBytes(16);
        h.Iv = Convert.ToHexString(iv).ToLowerInvariant();
        h.Size = size;
        h.Ts = Now;
        var hb = JsonSerializer.SerializeToUtf8Bytes(h);

        var pre = new byte[8];
        Magic.CopyTo(pre, 0);
        BinaryPrimitives.WriteInt32BigEndian(pre.AsSpan(4), hb.Length);
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
        async Task Write(ReadOnlyMemory<byte> data)
        {
            idle.CancelAfter(IdleLimit);
            try { await ns.WriteAsync(data, idle.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new IOException($"{peer.Name} stopped responding");
            }
        }
        await Write(pre);
        await Write(hb);

        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keys.MacKey);
        mac.AppendData(hb);
        using var ctr = new AesCtr(keys.EncKey, iv);
        var buf = new byte[256 * 1024];
        long total = 0;
        int n;
        while ((n = await payload.ReadAsync(buf, ct)) > 0)
        {
            ctr.Transform(buf, 0, n);
            mac.AppendData(buf, 0, n);
            await Write(buf.AsMemory(0, n));
            total += n;
            progress?.Report(total);
        }
        if (total != size) throw new IOException("File changed while it was being sent");
        await Write(mac.GetHashAndReset());
        await ns.FlushAsync(ct);

        using var ackCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        ackCts.CancelAfter(TimeSpan.FromSeconds(60));
        var ack = new byte[1];
        int r = await ns.ReadAsync(ack, ackCts.Token);
        if (r != 1 || ack[0] != 1)
            throw new IOException($"{peer.Name} rejected the transfer (different sync key or clock?)");
    }

    /// <summary>
    /// Reads one transfer. <paramref name="openSink"/> picks where the plaintext goes;
    /// <paramref name="commit"/> runs only after the MAC verified, <paramref name="abort"/> otherwise.
    /// </summary>
    public static async Task ReceiveAsync(KeyMaterial keys, NetworkStream ns,
        Func<Header, Stream> openSink, Func<Header, Task> commit, Action<Header> abort,
        Action<Header, long>? progress, CancellationToken ct)
    {
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
        async Task<int> Read(Memory<byte> into)
        {
            idle.CancelAfter(IdleLimit);
            try { return await ns.ReadAsync(into, idle.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new IOException("The sender stopped responding");
            }
        }
        async Task ReadAll(byte[] into)
        {
            for (int at = 0, n; at < into.Length; at += n)
                if ((n = await Read(into.AsMemory(at))) == 0) throw new EndOfStreamException("Connection dropped");
        }

        var pre = new byte[8];
        await ReadAll(pre);
        if (!pre.AsSpan(0, 4).SequenceEqual(Magic)) throw new InvalidDataException("Not a FlowLink connection");
        int len = BinaryPrimitives.ReadInt32BigEndian(pre.AsSpan(4));
        if (len <= 0 || len > 65536) throw new InvalidDataException("Bad header length");
        var hb = new byte[len];
        await ReadAll(hb);
        var h = JsonSerializer.Deserialize<Header>(hb) ?? throw new InvalidDataException("Bad header");

        if (Math.Abs(Now - h.Ts) > MaxSkew.TotalMilliseconds)
            throw new InvalidDataException($"Clock of {h.FromName} is off by more than 15 minutes");
        if (h.Size < 0 || (h.Type == "clip" && h.Size > Protocol.MaxClip))
            throw new InvalidDataException("Bad size");
        if (h.Type != "clip" && h.Type != "file") throw new InvalidDataException("Unknown type " + h.Type);
        var iv = Convert.FromHexString(h.Iv);
        if (iv.Length != 16) throw new InvalidDataException("Bad iv");

        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keys.MacKey);
        mac.AppendData(hb);
        using var ctr = new AesCtr(keys.EncKey, iv);
        bool ok = false;
        var sink = openSink(h);
        try
        {
            var buf = new byte[256 * 1024];
            long remaining = h.Size, done = 0;
            while (remaining > 0)
            {
                int n = await Read(buf.AsMemory(0, (int)Math.Min(buf.Length, remaining)));
                if (n == 0) throw new EndOfStreamException("Connection dropped");
                mac.AppendData(buf, 0, n);
                ctr.Transform(buf, 0, n);
                await sink.WriteAsync(buf.AsMemory(0, n), ct);
                remaining -= n;
                done += n;
                progress?.Invoke(h, done);
            }
            await sink.FlushAsync(ct);
            var theirs = new byte[32];
            await ReadAll(theirs);
            ok = CryptographicOperations.FixedTimeEquals(theirs, mac.GetHashAndReset());
        }
        finally
        {
            if (!ok) { sink.Dispose(); abort(h); }
        }
        if (!ok)
        {
            await ns.WriteAsync(new byte[] { 0 }, ct);
            throw new InvalidDataException("Rejected data with a wrong signature (different sync key?)");
        }
        sink.Dispose();
        await commit(h);
        await ns.WriteAsync(new byte[] { 1 }, ct);
    }
}

// The new desktop app (desktop/, Rust): shared test vectors, and loopback transfers both ways between
// the real C# engine and the real Rust engine.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FlowLink.Core;

static class Desktop
{
    const string Key = "K7Q2-M9XA-P3TR";

    static void Check(bool ok, string why) { if (!ok) throw new Exception(why); }
    static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
    static string S(JsonElement e, string name) => e.GetProperty(name).GetString()!;

    public static async Task Vectors(string file)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllBytesAsync(file));
        var root = doc.RootElement;
        foreach (var v in root.GetProperty("keys").EnumerateArray())
        {
            Check(KeyMaterial.Normalize(S(v, "key")) == S(v, "normalized"), "normalize " + S(v, "key"));
            var k = KeyMaterial.Derive(S(v, "key"));
            Check(Hex(k.EncKey) == S(v, "enc") && Hex(k.MacKey) == S(v, "mac") && k.Group == S(v, "group"), "derive " + S(v, "key"));
        }
        var keys = KeyMaterial.Derive(Key);
        foreach (var v in root.GetProperty("hello").EnumerateArray())
        {
            var text = $"hello|{S(v, "kind")}|{S(v, "id")}|{S(v, "name")}|{S(v, "platform")}|{v.GetProperty("port").GetInt32()}|{v.GetProperty("ts").GetInt64()}";
            Check(text == S(v, "text") && keys.Sign(text) == S(v, "sig") && keys.Verify(text, S(v, "sig")), "hello " + S(v, "name"));
        }
        foreach (var v in root.GetProperty("encryption").EnumerateArray())
        {
            var data = Convert.FromHexString(S(v, "plain"));
            using var ctr = new AesCtr(keys.EncKey, Convert.FromHexString(S(v, "iv")));
            ctr.Transform(data, 0, data.Length);
            Check(Hex(data) == S(v, "cipher"), "encryption iv " + S(v, "iv"));
        }
        foreach (var set in new[] { "csharpFrames", "rustFrames" })
            foreach (var v in root.GetProperty(set).EnumerateArray())
            {
                var bytes = Convert.FromHexString(S(v, "bytes"));
                Check(Encoding.ASCII.GetString(bytes, 0, 4) == "FLK1", "magic");
                int len = BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(4));
                var head = bytes.AsSpan(8, len).ToArray();
                var h = JsonSerializer.Deserialize<Header>(head)!;
                if (set == "csharpFrames")
                    Check(JsonSerializer.SerializeToUtf8Bytes(h).AsSpan().SequenceEqual(head), "C# writes a different header");
                var cipher = bytes.AsSpan(8 + len, (int)h.Size).ToArray();
                var mac = HMACSHA256.HashData(keys.MacKey, head.Concat(cipher).ToArray());
                Check(mac.AsSpan().SequenceEqual(bytes.AsSpan(8 + len + cipher.Length)), set + " mac");
                using var ctr = new AesCtr(keys.EncKey, Convert.FromHexString(h.Iv));
                ctr.Transform(cipher, 0, cipher.Length);
                Check(Hex(cipher) == S(v, "plain"), set + " plaintext");
            }
    }

    static Process Rust(string exe, params string[] args)
    {
        var info = new ProcessStartInfo(exe)
        {
            RedirectStandardOutput = true, RedirectStandardInput = true, StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var a in args) info.ArgumentList.Add(a);
        return Process.Start(info)!;
    }

    static (string Folder, byte[] Big) Tree(string work)
    {
        var folder = Path.Combine(work, "Trip");
        Directory.CreateDirectory(Path.Combine(folder, "day 1"));
        var big = RandomNumberGenerator.GetBytes(20 * 1024 * 1024 + 7);
        File.WriteAllBytes(Path.Combine(folder, "day 1", "photo é.bin"), big);
        File.WriteAllText(Path.Combine(folder, "empty.txt"), "");
        return (folder, big);
    }

    static void CheckTree(string inbox, byte[] big)
    {
        Check(File.ReadAllBytes(Path.Combine(inbox, "Trip", "day 1", "photo é.bin")).AsSpan().SequenceEqual(big), "bytes differ");
        Check(new FileInfo(Path.Combine(inbox, "Trip", "empty.txt")).Length == 0, "empty file missing");
        Check(!Directory.EnumerateFiles(inbox, "*.flowlink-part", SearchOption.AllDirectories).Any(), "part file left behind");
    }

    public static async Task CSharpToRust(string exe)
    {
        var work = Directory.CreateTempSubdirectory("flowlink-rust").FullName;
        var inbox = Path.Combine(work, "inbox");
        var (folder, big) = Tree(work);
        using var rust = Rust(exe, "recv", Key, Path.Combine(work, "data"), inbox);
        try
        {
            var peer = new Peer { Id = "r", Name = "Rust", Platform = "windows", Ip = "127.0.0.1", Port = int.Parse((await rust.StandardOutput.ReadLineAsync())!) };
            using var engine = new Engine(new Settings { SyncKey = Key });
            var sent = await engine.SendFilesAsync(new[] { folder }, peer);
            Check(sent is { Sent: 2, Failed: 0 }, sent.Error ?? "not all sent");
            CheckTree(inbox, big);
            var text = Encoding.UTF8.GetBytes("héllo\r\nworld 📋");
            Check(await engine.SendClipAsync("text/plain", text, new[] { peer }) == 1, "clip refused");
            Check(await rust.StandardOutput.ReadLineAsync() == $"clip text/plain {Hex(text)}", "clip differs");
            using var other = new Engine(new Settings { SyncKey = "AAAA-BBBB-CCCC" });
            Check(await other.SendClipAsync("text/plain", text, new[] { peer }) == 0, "wrong key accepted");
        }
        finally { rust.Kill(); }
    }

    public static async Task RustToCSharp(string exe)
    {
        var work = Directory.CreateTempSubdirectory("flowlink-rust").FullName;
        var inbox = Path.Combine(work, "inbox");
        var (folder, big) = Tree(work);
        using var engine = new Engine(new Settings { SyncKey = Key, DownloadFolder = inbox });
        string? clip = null;
        engine.ClipReceived += c => clip = Encoding.UTF8.GetString(c.Data);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port.ToString();
        var serve = Task.Run(async () =>
        {
            try { while (true) _ = engine.HandleConnection(await listener.AcceptTcpClientAsync()); }
            catch { /* listener stopped */ }
        });
        try
        {
            async Task<int> Run(params string[] args)
            {
                using var rust = Rust(exe, args);
                await rust.WaitForExitAsync();
                return rust.ExitCode;
            }
            var data = Path.Combine(work, "data");
            Check(await Run("send", Key, data, port, folder) == 0, "Rust could not send the folder");
            CheckTree(inbox, big);
            Check(await Run("clip", Key, data, port, "from rust é") == 0, "Rust could not send a clip");
            Check(clip == "from rust é", "clip differs: " + clip);
            Check(await Run("clip", "AAAA-BBBB-CCCC", data, port, "x") != 0, "wrong key accepted");
        }
        finally { listener.Stop(); await serve; }
    }
}

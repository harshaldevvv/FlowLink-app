using System.Security.Cryptography;
using System.Text;

namespace FlowLink.Core;

/// <summary>Keys derived from the shared sync key. See PROTOCOL.md.</summary>
public sealed class KeyMaterial
{
    const string Salt = "flowlink.v1.salt";
    const int Iterations = 100_000;
    const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    public byte[] EncKey { get; }
    public byte[] MacKey { get; }
    public string Group { get; }

    KeyMaterial(byte[] enc, byte[] mac)
    {
        EncKey = enc;
        MacKey = mac;
        Group = Convert.ToHexString(SHA256.HashData(mac))[..8].ToLowerInvariant();
    }

    public static string Normalize(string key) =>
        new string(key.Where(char.IsAsciiLetterOrDigit).ToArray()).ToUpperInvariant();

    public static KeyMaterial Derive(string key)
    {
        var bytes = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(Normalize(key)),
            Encoding.UTF8.GetBytes(Salt), Iterations, HashAlgorithmName.SHA256, 64);
        return new KeyMaterial(bytes[..32], bytes[32..]);
    }

    public static string Generate()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < 12; i++)
        {
            if (i > 0 && i % 4 == 0) sb.Append('-');
            sb.Append(Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)]);
        }
        return sb.ToString();
    }

    public string Sign(string text) =>
        Convert.ToHexString(HMACSHA256.HashData(MacKey, Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    public bool Verify(string text, string? sig) =>
        sig != null && CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Sign(text)), Encoding.ASCII.GetBytes(sig.ToLowerInvariant()));
}

/// <summary>AES-256-CTR with a full 128-bit big-endian counter (same as Java's AES/CTR/NoPadding).</summary>
public sealed class AesCtr : IDisposable
{
    const int Batch = 4096; // blocks of keystream generated per ECB call
    readonly Aes _aes;
    readonly ICryptoTransform _ecb;
    readonly byte[] _counter;
    readonly byte[] _ctrBuf = new byte[Batch * 16];
    readonly byte[] _ks = new byte[Batch * 16];
    int _ksPos = Batch * 16, _ksLen = Batch * 16;

    public AesCtr(byte[] key, byte[] iv)
    {
        _aes = Aes.Create();
        _aes.Key = key;
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _ecb = _aes.CreateEncryptor();
        _counter = (byte[])iv.Clone();
    }

    public void Transform(byte[] buf, int off, int count)
    {
        for (int i = 0; i < count; i++)
        {
            if (_ksPos >= _ksLen) Refill();
            buf[off + i] ^= _ks[_ksPos++];
        }
    }

    void Refill()
    {
        for (int b = 0; b < Batch; b++)
        {
            Buffer.BlockCopy(_counter, 0, _ctrBuf, b * 16, 16);
            for (int j = 15; j >= 0; j--)
                if (++_counter[j] != 0) break;
        }
        _ecb.TransformBlock(_ctrBuf, 0, _ctrBuf.Length, _ks, 0);
        _ksPos = 0;
    }

    public void Dispose()
    {
        _ecb.Dispose();
        _aes.Dispose();
    }
}

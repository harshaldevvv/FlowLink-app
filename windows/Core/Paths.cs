using System.Runtime.InteropServices;

namespace FlowLink.Core;

/// <summary>Where received files go, and what a sender may call them.</summary>
public static class Paths
{
    [DllImport("shell32.dll")]
    static extern int SHGetKnownFolderPath(in Guid id, uint flags, IntPtr token, out IntPtr path);

    static string Profile => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

    /// <summary>The user's Downloads folder, wherever Windows says it is (it can be moved).</summary>
    public static string Downloads()
    {
        var downloads = new Guid("374DE290-123F-4565-9164-39C4925E467B");
        const uint dontVerify = 0x4000; // a moved folder on a drive that is unplugged right now is still the answer
        int hr = SHGetKnownFolderPath(downloads, dontVerify, IntPtr.Zero, out var p);
        try
        {
            var path = hr == 0 ? Marshal.PtrToStringUni(p) : null;
            return string.IsNullOrEmpty(path) ? Path.Combine(Profile, "Downloads") : path;
        }
        finally { Marshal.FreeCoTaskMem(p); }
    }

    /// <summary>The default up to 1.0: always under the profile, even if Downloads had been moved.</summary>
    public static string OldDefaultDownloadFolder => Path.Combine(Profile, "Downloads", "FlowLink");

    static bool IsReserved(string name)
    {
        var stem = name.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$") return true;
        return stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && "0123456789¹²³".Contains(stem[3]);
    }

    /// <summary>A file name is repaired rather than refused: phones allow names that Windows does not.</summary>
    public static string SafeName(string? name)
    {
        name = Path.GetFileName(name ?? "");
        foreach (var c in Path.GetInvalidFileNameChars()) name = name.Replace(c, '_');
        name = name.Trim().TrimEnd('.', ' ');
        if (name.Length == 0) return "file";
        return IsReserved(name) ? "_" + name : name;
    }

    static bool SafeSegment(string s) =>
        s.Length is > 0 and <= 255 && s != "." && s != ".." && s.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        !s.EndsWith('.') && !s.EndsWith(' ') && !IsReserved(s);

    /// <summary>
    /// The folder under <paramref name="root"/> that a header's "dir" names (root itself when null).
    /// Throws if any part of it is unsafe. Creates nothing.
    /// </summary>
    public static string TargetFolder(string root, string? dir)
    {
        root = Path.GetFullPath(root);
        if (dir == null) return root;
        var parts = dir.Split('/');
        if (!parts.All(SafeSegment)) throw new InvalidDataException("Unsafe folder name");

        var path = root;
        foreach (var part in parts)
        {
            path = Path.Combine(path, part);
            // A link or junction already sitting in the download folder could lead anywhere.
            if (new DirectoryInfo(path).LinkTarget != null) throw new InvalidDataException($"{part} is a link to another folder");
        }
        var prefix = Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar;
        if (!Path.GetFullPath(path).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Folder is outside the download folder");
        return path;
    }
}

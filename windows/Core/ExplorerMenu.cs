using System.Globalization;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace FlowLink.Core;

/// <summary>
/// Explorer right-click "Send with FlowLink" with one entry per paired device. Plain per-user registry
/// verbs: no admin rights and no shell extension. Windows 11 lists it under "Show more options".
/// </summary>
[SupportedOSPlatform("windows")]
public static class ExplorerMenu
{
    public const string ClassesKey = @"Software\Classes";
    public const string Verb = "FlowLink.Send";
    static readonly string[] Targets = { "*", "Directory" }; // all files, all folders

    /// <summary>Ids come off the network and end up in key names and a command line: GUIDs only.</summary>
    public static bool IsSafeId(string? id) =>
        id is { Length: 36 } && id.All(c => c == '-' || char.IsAsciiHexDigit(c)) && Guid.TryParseExact(id, "D", out _);

    /// <summary>A device name made safe to show as menu text.</summary>
    public static string Label(string? name)
    {
        var s = new string((name ?? "").Where(c =>
            !char.IsControl(c) && char.GetUnicodeCategory(c) != UnicodeCategory.Format).ToArray()).Trim();
        if (s.Length > 60) s = s[..(char.IsHighSurrogate(s[59]) ? 59 : 60)] + "…";
        // "Send to " in front also stops Windows reading a leading @ as a resource reference.
        return "Send to " + (s.Length == 0 ? "device" : s.Replace("&", "&&")); // a single & is a shortcut marker
    }

    /// <summary>Rewrites the menu to match the paired devices; removes it when disabled or there are none.</summary>
    public static void Sync(bool enabled, IEnumerable<Peer> peers, string exe, string classes = ClassesKey)
    {
        var list = peers.Where(p => IsSafeId(p.Id)).OrderBy(p => p.Name).ToList();
        foreach (var target in Targets)
        {
            var path = $@"{classes}\{target}\shell\{Verb}";
            Registry.CurrentUser.DeleteSubKeyTree(path, false);
            if (!enabled || list.Count == 0) continue;

            using var menu = Registry.CurrentUser.CreateSubKey(path);
            Describe(menu, "Send with FlowLink", exe);
            menu.SetValue("SubCommands", ""); // tells Explorer the entries are in the "shell" subkey
            foreach (var p in list)
            {
                using var item = menu.CreateSubKey($@"shell\{p.Id}");
                Describe(item, Label(p.Name), exe);
                using var command = item.CreateSubKey("command");
                command.SetValue("", $"\"{exe}\" --send-to {p.Id} \"%1\"");
            }
        }
    }

    static void Describe(RegistryKey key, string text, string exe)
    {
        key.SetValue("MUIVerb", text);
        key.SetValue("Icon", $"\"{exe}\",0");
        key.SetValue("MultiSelectModel", "Player"); // otherwise the entry disappears above 15 selected items
    }
}

using System.Text.Json;
using System.Text.Json.Serialization;

namespace FlowLink.Core;

public sealed class Settings
{
    public static readonly string Dir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FlowLink");
    static string FilePath => Path.Combine(Dir, "settings.json");

    public string DeviceId { get; set; } = Guid.NewGuid().ToString();
    public string DeviceName { get; set; } = Environment.MachineName;
    public string SyncKey { get; set; } = "";
    public bool AutoSendClipboard { get; set; } = true;
    public bool AutoReceiveClipboard { get; set; } = true;
    public bool SyncImages { get; set; } = true;
    public string DownloadFolder { get; set; } = Paths.Downloads();
    /// <summary>Set once the 1.0 default folder has been moved, so choosing that folder again sticks.</summary>
    public bool DownloadFolderMigrated { get; set; }
    public bool ExplorerMenu { get; set; } = true;
    public bool FirstRunDone { get; set; }
    public List<Peer> Peers { get; set; } = new();

    [JsonIgnore] public bool IsNew { get; private set; }

    public static Settings Load()
    {
        Settings? s = null;
        try
        {
            if (File.Exists(FilePath)) s = JsonSerializer.Deserialize<Settings>(File.ReadAllText(FilePath));
        }
        catch { /* corrupt file: start fresh */ }
        s ??= new Settings { IsNew = true };
        s.Migrate();
        return s;
    }

    /// <summary>Received files used to default to Downloads\FlowLink. A folder the user picked is kept.</summary>
    public void Migrate()
    {
        if (DownloadFolderMigrated) return;
        DownloadFolderMigrated = true;
        if (string.Equals(Path.TrimEndingDirectorySeparator(DownloadFolder), Paths.OldDefaultDownloadFolder,
                StringComparison.OrdinalIgnoreCase))
            DownloadFolder = Paths.Downloads();
    }

    readonly object _saveLock = new();

    public void Save()
    {
        lock (_saveLock)
        {
            Directory.CreateDirectory(Dir);
            var tmp = FilePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(tmp, FilePath, true);
        }
    }
}

public sealed class Peer
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Platform { get; set; } = "";
    public string Ip { get; set; } = "";
    public int Port { get; set; } = Protocol.TcpPort;

    [JsonIgnore] public DateTime LastSeen { get; set; } = DateTime.MinValue;
    [JsonIgnore] public DateTime LanSeen { get; set; } = DateTime.MinValue;
    [JsonIgnore] public bool Online => DateTime.UtcNow - LastSeen < TimeSpan.FromSeconds(30);

    public override string ToString() => Name;
}

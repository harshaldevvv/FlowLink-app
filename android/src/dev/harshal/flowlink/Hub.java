package dev.harshal.flowlink;

import android.graphics.BitmapFactory;
import android.graphics.Bitmap;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/** App-wide state shared by the service and the activities (same process). */
final class Hub {
    static final String CH_SERVICE = "service", CH_TRANSFER = "transfers";
    static final int NOTIF_SERVICE = 1;

    private static Hub instance;

    static synchronized Hub get(Context c) {
        if (instance == null) {
            instance = new Hub(c.getApplicationContext());
            Account.refreshIfDue(instance); // app start: in the background, at most once a day
            instance.keepLicenseCurrent();
        }
        return instance;
    }

    final Context app;
    final SharedPreferences prefs;
    final String deviceId;
    final Handler main = new Handler(Looper.getMainLooper());
    final ExecutorService pool = Executors.newFixedThreadPool(4);
    private final Map<String, Peer> peers = new LinkedHashMap<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private final LinkedList<String> log = new LinkedList<>();
    private final AtomicInteger notifIds = new AtomicInteger(100);
    private volatile Crypto crypto;
    /** The same keys, set only while they come from a long key. Never filled from a separately read preference. */
    private volatile Crypto longCrypto;
    final ReplayCache replay;
    volatile RelayClient relay;
    volatile String relayStatus = "";

    // clipboard loop prevention
    volatile String lastClipHash = "";
    volatile long suppressUntil;

    private Hub(Context app) {
        this.app = app;
        prefs = app.getSharedPreferences("flowlink", Context.MODE_PRIVATE);
        String id = prefs.getString("id", null);
        if (id == null) {
            id = UUID.randomUUID().toString();
            prefs.edit().putString("id", id).apply();
        }
        deviceId = id;
        try {
            JSONArray arr = new JSONArray(prefs.getString("peers", "[]"));
            for (int i = 0; i < arr.length(); i++) {
                Peer p = Peer.fromJson(arr.getJSONObject(i));
                peers.put(p.id, p);
            }
        } catch (Exception ignored) { }
        String derived = prefs.getString("derived", null);
        if (derived != null) {
            try { crypto = new Crypto(Crypto.unhex(derived)); } catch (Exception ignored) { }
        }
        if (Seal.longKey(prefs.getString("key", ""))) longCrypto = crypto;
        replay = new ReplayCache(new File(app.getFilesDir(), "seen-items"));
        createChannels();
        Analytics.init(app); // everything that records usage gets here first
    }

    // ------------------------------------------------------------------ settings

    String name() {
        String n = prefs.getString("name", null);
        if (n != null) return n;
        String dn = Settings.Global.getString(app.getContentResolver(), "device_name");
        return dn != null && !dn.isEmpty() ? dn : Build.MODEL;
    }

    void setName(String n) {
        prefs.edit().putString("name", n).apply();
        SyncService.helloSoon();
    }

    String key() { return prefs.getString("key", ""); }

    Crypto crypto() { return crypto; }

    /** Slow (PBKDF2); call off the main thread. */
    void setKey(String key) throws Exception {
        byte[] d = Crypto.derive(key);
        Crypto next = new Crypto(d);
        longCrypto = null;
        crypto = next;
        if (Seal.longKey(key)) longCrypto = next;
        prefs.edit().putString("key", key).putString("derived", Crypto.hex(d)).apply();
        log("Sync key set.");
        SyncService.helloSoon();
        remoteChanged();
    }

    // ------------------------------------------------------------------ remote

    /** Keys that may be used with the relay, or null for a key it must never learn anything about. */
    Crypto longCrypto() { return longCrypto; }

    /** On by default when the signed-in account has Remote. */
    boolean useRemote() {
        return prefs.getBoolean("useRemote", Account.remoteToken(app) != null);
    }

    /** Null means: do not contact the relay. Remote needs a signed-in account with Remote; local sync never does. */
    Crypto relayCrypto() {
        return Gate.REMOTE_UI && Gate.canSend(app) && useRemote() && Account.remoteToken(app) != null ? longCrypto : null;
    }

    /** What the relay session sends: {"kind":"account","token":...}, or null (then Remote stays off). */
    JSONObject relayLicense() {
        return RelayClient.accountLicense(Account.remoteToken(app));
    }

    /** Why the account keeps Remote off, or null when it does not. */
    String remoteBlocked() {
        if (!Account.signedIn(app)) return "Sign in to use Remote";
        return Account.remoteToken(app) == null ? "This account has no Remote subscription" : null;
    }

    /** The key, subscription or switch changed. */
    void remoteChanged() {
        RelayClient r = relay;
        if (r != null) r.reset();
        changed();
    }

    boolean flag(String k, boolean def) { return prefs.getBoolean(k, def); }

    void setFlag(String k, boolean v) { prefs.edit().putBoolean(k, v).apply(); }

    boolean autoReceive() { return flag("autoReceive", true); }

    boolean autoSend() { return flag("autoSend", true); }

    boolean startOnBoot() { return flag("boot", true); }

    // ------------------------------------------------------------------ peers

    synchronized List<Peer> peers() {
        List<Peer> list = new ArrayList<>(peers.values());
        Collections.sort(list, (a, b) -> {
            if (a.online() != b.online()) return a.online() ? -1 : 1;
            return a.name.compareToIgnoreCase(b.name);
        });
        return list;
    }

    List<Peer> onlinePeers() {
        List<Peer> out = new ArrayList<>();
        for (Peer p : peers()) if (p.online()) out.add(p);
        return out;
    }

    synchronized Peer peer(String id) { return peers.get(id); }

    /** Returns true if the peer is new or changed in a way the UI should show. */
    synchronized boolean seen(String id, String name, String platform, String ip, int port) {
        Peer p = peers.get(id);
        boolean isNew = p == null;
        if (isNew) {
            p = new Peer();
            p.id = id;
            peers.put(id, p);
        }
        boolean wasOnline = p.online();
        // Heard over both the local network and Tailscale: stay on the local address while it still answers.
        if (!Peer.isTailscale(ip)) p.lanSeen = System.currentTimeMillis();
        else if (System.currentTimeMillis() - p.lanSeen < 20000) ip = p.ip;
        boolean persist = isNew || !ip.equals(p.ip) || !name.equals(p.name) || p.port != port;
        p.name = name;
        p.platform = platform;
        p.ip = ip;
        p.port = port;
        p.lastSeen = System.currentTimeMillis();
        if (persist) savePeers();
        if (isNew) log("Paired with " + name);
        return isNew || persist || !wasOnline;
    }

    /** Returns true if the UI should be redrawn. */
    synchronized boolean seenRemote(String id, String name, String platform) {
        Peer p = peers.get(id);
        boolean isNew = p == null;
        if (isNew) {
            p = new Peer();
            p.id = id;
            p.ip = "";
            peers.put(id, p);
        }
        boolean changed = isNew || !p.online() || !name.equals(p.name);
        p.name = name;
        p.platform = platform;
        p.remote = true;
        if (changed) savePeers();
        if (isNew) log("Paired with " + name);
        return changed;
    }

    /** id = null: everyone. */
    synchronized void remoteGone(String id) {
        for (Peer p : peers.values()) if (id == null || id.equals(p.id)) p.remote = false;
    }

    synchronized void forget(Peer p) {
        peers.remove(p.id);
        savePeers();
        changed();
    }

    private void savePeers() {
        JSONArray arr = new JSONArray();
        try {
            for (Peer p : peers.values()) arr.put(p.toJson());
        } catch (Exception ignored) { }
        prefs.edit().putString("peers", arr.toString()).apply();
    }

    // ------------------------------------------------------------------ ui plumbing

    void addListener(Runnable r) { listeners.add(r); }

    void removeListener(Runnable r) { listeners.remove(r); }

    /** The sync service can run for months, so license receipts are renewed while it does, not only at start. */
    private void keepLicenseCurrent() {
        main.postDelayed(() -> {
            Account.refreshIfDue(this);
            Gate.refresh(app, null);
            keepLicenseCurrent();
        }, 6 * 60 * 60 * 1000L);
    }

    void changed() {
        main.post(() -> { for (Runnable r : listeners) r.run(); });
    }

    void log(String msg) {
        String line = new SimpleDateFormat("HH:mm", Locale.getDefault()).format(new Date()) + "  " + msg;
        synchronized (log) {
            log.addFirst(line);
            while (log.size() > 50) log.removeLast();
        }
        changed();
    }

    List<String> logLines() {
        synchronized (log) { return new ArrayList<>(log); }
    }

    void toast(String msg) {
        main.post(() -> Toast.makeText(app, msg, Toast.LENGTH_SHORT).show());
    }

    // ------------------------------------------------------------------ sending

    interface Done { void done(int okCount); }

    private JSONObject header(String type) throws Exception {
        return new JSONObject().put("type", type).put("from", deviceId).put("fromName", name());
    }

    /**
     * Direct first; Remote only if no direct connection can be opened. False: queued, not delivered yet.
     * relayed[0] is set once the item takes the relay.
     */
    private boolean transfer(Crypto c, Peer p, JSONObject h, InputStream in, long size, Proto.Progress progress,
                             String what, boolean[] relayed) throws Exception {
        RelayClient r = relay;
        boolean remote = r != null && r.usable();
        if (p.ip != null && !p.ip.isEmpty()) {
            try {
                Proto.send(c, p, h, in, size, progress, remote && !p.lan() ? 1500 : 5000);
                return true;
            } catch (Proto.Unreachable e) {
                if (!remote) throw e;
            }
        }
        if (!remote) throw new java.io.IOException(p.name + " is not reachable");
        relayed[0] = true;
        return r.send(p.id, what + " for " + p.name, h, in, size, progress);
    }

    void sendClip(String mime, byte[] data, List<Peer> targets, Done done) {
        Crypto c = crypto;
        if (!Gate.canSend(app)) { // every clipboard send passes here
            Gate.blocked(this);
            return;
        }
        if (c == null || targets.isEmpty()) {
            if (done != null) main.post(() -> done.done(0));
            return;
        }
        AtomicInteger ok = new AtomicInteger(), left = new AtomicInteger(targets.size());
        for (Peer p : targets) {
            pool.execute(() -> {
                boolean[] relayed = {false};
                try {
                    transfer(c, p, header("clip").put("mime", mime), new ByteArrayInputStream(data), data.length, null,
                            "Clipboard", relayed);
                    ok.incrementAndGet();
                    Analytics.transfer(app, clipKind(mime), "send", relayed[0], true, data.length);
                } catch (Exception e) {
                    log("Clipboard to " + p.name + " failed: " + e.getMessage());
                    Analytics.transfer(app, clipKind(mime), "send", relayed[0], false, data.length);
                    Analytics.error(app, "send_failed", "sync");
                }
                if (left.decrementAndGet() == 0 && done != null) main.post(() -> done.done(ok.get()));
            });
        }
    }

    static String clipKind(String mime) {
        return mime.startsWith("image/") ? "clipboard_image" : "clipboard_text";
    }

    /** Reads the clipboard (needs foreground focus on Android 10+) and sends it to every online device. */
    void sendClipboardNow(Context ctx, boolean quiet) {
        sendClipboardNow(ctx, quiet, null);
    }

    /** to = null means every online device. */
    void sendClipboardNow(Context ctx, boolean quiet, Peer to) {
        if (!Gate.canSend(app)) { // say so only when the user tapped something
            if (!quiet) Gate.blocked(this);
            return;
        }
        ClipboardManager cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) {
            if (!quiet) toast("Clipboard is empty");
            return;
        }
        List<Peer> online = to == null ? onlinePeers() : Collections.singletonList(to);
        if (online.isEmpty()) {
            if (!quiet) toast("No devices online");
            return;
        }
        ClipData.Item item = clip.getItemAt(0);
        String[] images = clip.getDescription().filterMimeTypes("image/*"); // the image type is not always listed first
        String mime = images != null ? images[0]
                : clip.getDescription().getMimeTypeCount() > 0 ? clip.getDescription().getMimeType(0) : "text/plain";
        if (item.getUri() != null && mime.startsWith("image/")) {
            if (!foreign(ctx, item.getUri())) {
                if (!quiet) toast("Could not read the copied image");
                return;
            }
            InputStream in;
            try { // opened now, while we still hold the focus that lets us read the clipboard
                in = ctx.getContentResolver().openInputStream(item.getUri());
                if (in == null) throw new java.io.IOException("no data");
            } catch (Exception e) {
                if (!quiet) toast("Could not read the copied image");
                return;
            }
            pool.execute(() -> {
                try (InputStream src = in) {
                    byte[] data = readAll(src, Proto.MAX_CLIP);
                    String outMime = mime;
                    if (!mime.equals("image/png") && !mime.equals("image/jpeg")) { // PCs cannot paste WebP or HEIC
                        Bitmap bitmap = BitmapFactory.decodeByteArray(data, 0, data.length);
                        if (bitmap == null) throw new java.io.IOException("unsupported image");
                        ByteArrayOutputStream png = new ByteArrayOutputStream();
                        bitmap.compress(Bitmap.CompressFormat.PNG, 100, png);
                        data = png.toByteArray();
                        outMime = "image/png";
                    }
                    deliverClip(outMime, data, online, quiet);
                } catch (Exception e) {
                    log("Copied image was not sent: " + e.getMessage());
                    if (!quiet) toast("Could not read the copied image");
                }
            });
            return;
        }
        CharSequence text = item.getText() == null && item.getUri() != null && !foreign(ctx, item.getUri())
                ? null : item.coerceToText(ctx);
        if (text == null || text.length() == 0) {
            if (!quiet) toast("Clipboard is empty");
            return;
        }
        deliverClip("text/plain", text.toString().getBytes(StandardCharsets.UTF_8), online, quiet);
    }

    private void deliverClip(String mime, byte[] data, List<Peer> targets, boolean quiet) {
        String hash = Crypto.sha256(data);
        if (quiet && hash.equals(lastClipHash)) return;
        lastClipHash = hash;
        sendClip(mime, data, targets, n -> {
            if (n > 0) {
                String sent = "Clipboard sent to " + n + (n == 1 ? " device" : " devices");
                toast(sent);
                log(sent);
            } else if (!quiet) toast("Could not reach your devices");
        });
    }

    void sendUris(List<Uri> uris, Peer target) {
        Crypto c = crypto;
        if (c == null) return;
        if (!Gate.canSend(app)) { // every file send passes here
            Gate.blocked(this);
            return;
        }
        pool.execute(() -> {
            NotificationManager nm = app.getSystemService(NotificationManager.class);
            int nid = notifIds.incrementAndGet();
            int sent = 0, queued = 0;
            for (Uri uri : uris) {
                String name = displayName(uri);
                File temp = null;
                long size = -1;
                boolean[] relayed = {false};
                try {
                    size = size(uri);
                    InputStream in;
                    if (size < 0) { // provider doesn't know the size: spool to cache first
                        temp = File.createTempFile("send", ".tmp", app.getCacheDir());
                        try (InputStream src = app.getContentResolver().openInputStream(uri);
                             OutputStream dst = new FileOutputStream(temp)) {
                            copy(src, dst);
                        }
                        size = temp.length();
                        in = new FileInputStream(temp);
                    } else {
                        in = app.getContentResolver().openInputStream(uri);
                    }
                    final long total = size;
                    final String label = "Sending " + name + " to " + target.name;
                    nm.notify(nid, progressNotif(label, 0, total));
                    boolean delivered;
                    try (InputStream src = in) {
                        delivered = transfer(c, target, header("file").put("name", name), src, total,
                                done -> nm.notify(nid, progressNotif(label, done, total)), name, relayed);
                    }
                    if (delivered) sent++;
                    else queued++;
                    Analytics.transfer(app, "file", "send", relayed[0], true, total);
                    log((delivered ? "Sent " : "Queued ") + name + " (" + fmt(total) + ")"
                            + (delivered ? " to " : " for ") + target.name);
                } catch (Exception e) {
                    log("Sending " + name + " failed: " + e.getMessage());
                    toast("Sending " + name + " failed");
                    Analytics.transfer(app, "file", "send", relayed[0], false, Math.max(0, size));
                    Analytics.error(app, "send_failed", "sync");
                } finally {
                    if (temp != null) temp.delete();
                }
            }
            nm.cancel(nid);
            if (sent > 0) toast("Sent " + sent + (sent == 1 ? " file" : " files") + " to " + target.name);
            if (queued > 0) toast(queued + (queued == 1 ? " file" : " files") + " waiting for " + target.name
                    + " for up to 24 hours");
        });
    }

    private String displayName(Uri uri) {
        try (Cursor c = app.getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getString(0);
        } catch (Exception ignored) { }
        String last = uri.getLastPathSegment();
        return last != null ? last : "file";
    }

    private long size(Uri uri) {
        try (Cursor c = app.getContentResolver().query(uri, new String[]{OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getLong(0);
        } catch (Exception ignored) { }
        return -1;
    }

    // ------------------------------------------------------------------ notifications

    private void createChannels() {
        NotificationManager nm = app.getSystemService(NotificationManager.class);
        NotificationChannel svc = new NotificationChannel(CH_SERVICE, "Connection", NotificationManager.IMPORTANCE_LOW);
        svc.setDescription("Keeps FlowLink connected to your devices");
        svc.setShowBadge(false);
        NotificationChannel tr = new NotificationChannel(CH_TRANSFER, "Files and transfers", NotificationManager.IMPORTANCE_DEFAULT);
        nm.createNotificationChannel(svc);
        nm.createNotificationChannel(tr);
    }

    Notification progressNotif(String label, long done, long total) {
        return new Notification.Builder(app, CH_TRANSFER)
                .setSmallIcon(R.drawable.ic_stat_flowlink)
                .setColor(app.getColor(R.color.primary))
                .setContentTitle(label)
                .setContentText(fmt(done) + " / " + fmt(total))
                .setProgress(100, total == 0 ? 100 : (int) (100 * done / total), false)
                .setOnlyAlertOnce(true)
                .setOngoing(true)
                .build();
    }

    int nextNotifId() { return notifIds.incrementAndGet(); }

    // ------------------------------------------------------------------ util

    /**
     * Only another app's content. We read what we are handed with our own uid, so a file:// path (symlinks,
     * /proc/self/...) or a provider of ours could reach FlowLink's private files and the sync key.
     * No other app can hand us a file:// we may read anyway (scoped storage, no storage permission).
     */
    static boolean foreign(Context c, Uri u) {
        if (u == null || !ContentResolver.SCHEME_CONTENT.equals(u.getScheme())) return false;
        String authority = u.getAuthority();
        if (authority == null || authority.isEmpty()) return false;
        authority = authority.substring(authority.lastIndexOf('@') + 1); // "10@authority" names another user
        ProviderInfo provider = c.getPackageManager().resolveContentProvider(authority, 0);
        return provider == null || !c.getPackageName().equals(provider.packageName);
    }

    static String fmt(long b) {
        if (b < 1024) return b + " B";
        if (b < 1024 * 1024) return String.format(Locale.US, "%.1f KB", b / 1024.0);
        if (b < 1024L * 1024 * 1024) return String.format(Locale.US, "%.1f MB", b / 1048576.0);
        return String.format(Locale.US, "%.2f GB", b / 1073741824.0);
    }

    static void copy(InputStream in, OutputStream out) throws java.io.IOException {
        byte[] buf = new byte[1 << 16];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
    }

    static byte[] readAll(InputStream in, long max) throws java.io.IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1 << 16];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
            if (out.size() > max) throw new java.io.IOException("Too large");
        }
        return out.toByteArray();
    }
}

package dev.harshal.flowlink;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Environment;
import android.os.IBinder;
import android.os.PowerManager;
import android.provider.MediaStore;
import android.webkit.MimeTypeMap;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Foreground service: keeps discovery and the receiver running while the phone is in your pocket. */
public class SyncService extends Service {
    static final String ACTION_SEND_URIS = "dev.harshal.flowlink.SEND_URIS";
    static final String ACTION_STOP = "dev.harshal.flowlink.STOP";
    private static final String ACTION_REPOST = "dev.harshal.flowlink.REPOST";

    /** Shows the notification again: it was swiped away while pinned, or the pin switch changed. */
    static void repost(Context c) {
        c.startForegroundService(new Intent(c, SyncService.class).setAction(ACTION_REPOST));
    }
    static final String EXTRA_PEER = "peer";
    /** Incoming connections handled at once; more wait in the listen backlog. They never use hub.pool. */
    private static final int MAX_INCOMING = 8;

    private static volatile SyncService running;
    private static final Proto.Budget clipMemory = new Proto.Budget(), diskSpace = new Proto.Budget();

    private Hub hub;
    private DatagramSocket udp;
    private ServerSocket tcp;
    private ScheduledExecutorService timer;
    private WifiManager.MulticastLock multicastLock;
    private WifiManager.WifiLock wifiLock;
    private ConnectivityManager.NetworkCallback netCallback;
    private volatile boolean stopped;
    private int lastOnline = -1;
    private volatile boolean lan = true;
    private volatile long tickNo;
    private PowerManager.WakeLock transferLock;
    private final Semaphore incoming = new Semaphore(MAX_INCOMING);

    static void start(Context c) {
        c.startForegroundService(new Intent(c, SyncService.class));
    }

    static void helloSoon() {
        SyncService s = running;
        if (s != null) s.soon(s::sayHello, 0);
    }

    /** Unicast hello to an IP the user typed (networks without broadcast, VPNs). */
    static void probe(String ip) {
        SyncService s = running;
        if (s == null) return;
        s.soon(() -> {
            for (int i = 0; i < 4; i++) {
                s.sendHello("hello", ip);
                try { Thread.sleep(500); } catch (InterruptedException ignored) { }
            }
        }, 0);
    }

    /** Runs on the timer thread, unless the service is starting up or shutting down. */
    private void soon(Runnable task, long delayMs) {
        ScheduledExecutorService t = timer;
        if (t == null) return;
        try { t.schedule(task, delayMs, TimeUnit.MILLISECONDS); } catch (RejectedExecutionException ignored) { }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        hub = Hub.get(this);
        startForeground(Hub.NOTIF_SERVICE, buildNotification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        if (!Gate.canSend(this)) return; // locked: no sockets or threads; onStartCommand stops the service
        begin();
        Gate.refresh(this, null);
    }

    private void begin() {
        running = this;

        WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        multicastLock = wm.createMulticastLock("flowlink");
        multicastLock.setReferenceCounted(false);
        // Normal Wi-Fi mode, not high performance (which switches Wi-Fi power saving off). Both locks are held
        // only while Wi-Fi or Ethernet is the active network, see applyNetwork.
        wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL, "flowlink");
        wifiLock.setReferenceCounted(false);
        ConnectivityManager cm0 = getSystemService(ConnectivityManager.class);
        applyNetwork(cm0.getNetworkCapabilities(cm0.getActiveNetwork()));

        new Thread(this::udpLoop, "flowlink-udp").start();
        new Thread(this::tcpLoop, "flowlink-tcp").start();
        timer = Executors.newSingleThreadScheduledExecutor();
        soon(this::tickLoop, 300);

        if (Gate.REMOTE_UI) {
            transferLock = getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "flowlink:remote");
            hub.relay = new RelayClient(Gate.RELAY_URL, new RemoteHost(), hub.replay);
            hub.relay.start();
        }

        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        netCallback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) {
                soon(SyncService.this::sayHello, 1500);
                RelayClient r = hub.relay;
                if (r != null) r.networkChanged();
            }

            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                boolean wasLan = lan;
                applyNetwork(caps);
                if (lan && !wasLan) soon(SyncService.this::sayHello, 1500);
            }

            @Override public void onLost(Network network) {
                applyNetwork(null);
            }
        };
        cm.registerDefaultNetworkCallback(netCallback);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            hub.setFlag("enabled", false);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!Gate.canSend(this)) {
            if (intent != null && ACTION_SEND_URIS.equals(intent.getAction())) Gate.blocked(hub);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (intent != null && ACTION_REPOST.equals(intent.getAction()))
            startForeground(Hub.NOTIF_SERVICE, buildNotification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        if (timer == null) begin();
        hub.setFlag("enabled", true);
        if (Updater.supported()) Updater.checkIfDue(this, false, null);
        if (intent != null && ACTION_SEND_URIS.equals(intent.getAction())) {
            Peer target = hub.peer(intent.getStringExtra(EXTRA_PEER));
            ClipData clip = intent.getClipData();
            if (target != null && clip != null) {
                List<Uri> uris = new ArrayList<>();
                for (int i = 0; i < clip.getItemCount(); i++) if (clip.getItemAt(i).getUri() != null) uris.add(clip.getItemAt(i).getUri());
                hub.sendUris(uris, target);
            }
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        stopped = true;
        running = null;
        RelayClient relay = hub.relay;
        hub.relay = null;
        if (relay != null) relay.stop();
        hub.relayStatus = "";
        if (timer != null) timer.shutdownNow();
        if (udp != null) udp.close();
        try { if (tcp != null) tcp.close(); } catch (Exception ignored) { }
        synchronized (this) {
            if (multicastLock != null && multicastLock.isHeld()) multicastLock.release();
            if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        }
        if (netCallback != null)
            try { getSystemService(ConnectivityManager.class).unregisterNetworkCallback(netCallback); } catch (Exception ignored) { }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    // ------------------------------------------------------------------ notification

    private Notification buildNotification() {
        int online = hub.onlinePeers().size();
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent sendClip = PendingIntent.getActivity(this, 1,
                new Intent(this, ClipSendActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        .putExtra(ClipSendActivity.FROM_NOTIFICATION, true),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent sendFiles = PendingIntent.getActivity(this, 2,
                new Intent(this, MainActivity.class).setAction(MainActivity.ACTION_PICK_FILES),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        String text = hub.crypto() == null ? "Open FlowLink to enter your sync key"
                : online == 0 ? "Looking for your devices…"
                : "Connected to " + online + (online == 1 ? " device" : " devices");
        // Android 14+ lets people swipe any app's notification away; "pinned" brings it back.
        PendingIntent swiped = hub.flag("pinNotification", false) ? PendingIntent.getForegroundService(this, 3,
                new Intent(this, SyncService.class).setAction(ACTION_REPOST),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT) : null;
        return new Notification.Builder(this, Hub.CH_SERVICE)
                .setDeleteIntent(swiped)
                .setSmallIcon(R.drawable.ic_stat_flowlink)
                .setColor(getColor(R.color.primary))
                .setContentTitle("FlowLink")
                .setContentText(text)
                .setContentIntent(open)
                .setOngoing(true)
                .setShowWhen(false)
                .addAction(new Notification.Action.Builder(null, "Send clipboard", sendClip).build())
                .addAction(new Notification.Action.Builder(null, "Send files", sendFiles).build())
                .build();
    }

    /** The one periodic chain: runs a tick, then waits as long as Power says. */
    private void tickLoop() {
        try {
            tickNo++;
            tick();
        } finally {
            soon(this::tickLoop, Power.helloIntervalMs(lan, !hub.onlinePeers().isEmpty()));
        }
    }

    /** Holds the Wi-Fi and multicast locks only while Wi-Fi or Ethernet is the active network. */
    private synchronized void applyNetwork(NetworkCapabilities caps) {
        boolean wifi = caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
        lan = wifi || caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        if (stopped) return;
        if (wifi) {
            if (multicastLock != null && !multicastLock.isHeld()) multicastLock.acquire();
            if (wifiLock != null && !wifiLock.isHeld()) wifiLock.acquire();
        } else {
            if (multicastLock != null && multicastLock.isHeld()) multicastLock.release();
            if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        }
    }

    private void tick() {
        if (!Gate.canSend(this)) { // the trial ran out while we were running
            stopSelf();
            return;
        }
        if (Updater.supported() && tickNo % 180 == 0) Updater.checkIfDue(this, false, null);
        sayHello();
        int online = hub.onlinePeers().size();
        if (online != lastOnline) {
            lastOnline = online;
            getSystemService(NotificationManager.class).notify(Hub.NOTIF_SERVICE, buildNotification());
            hub.changed();
        }
    }

    // ------------------------------------------------------------------ discovery

    private String helloPacket(String kind) throws Exception {
        Crypto c = hub.crypto();
        long ts = System.currentTimeMillis();
        String name = hub.name();
        String sig = c.sign("hello|" + kind + "|" + hub.deviceId + "|" + name + "|android|" + Proto.TCP_PORT + "|" + ts);
        JSONObject o = new JSONObject().put("app", "flowlink").put("v", 1).put("kind", kind).put("id", hub.deviceId)
                .put("name", name).put("platform", "android").put("port", Proto.TCP_PORT).put("ts", ts)
                .put("group", c.group).put("sig", sig);
        long trial = Trial.startedAt(this);
        if (trial > 0) o.put("trial", trial).put("tsig", c.sign("trial|" + hub.deviceId + "|" + ts + "|" + trial));
        return o.toString();
    }

    private void sendHello(String kind, String host) {
        DatagramSocket s = udp;
        if (s == null || hub.crypto() == null) return;
        try {
            byte[] data = helloPacket(kind).getBytes(StandardCharsets.UTF_8);
            s.send(new DatagramPacket(data, data.length, InetAddress.getByName(host), Proto.UDP_PORT));
        } catch (Exception ignored) { }
    }

    private void sayHello() {
        if (hub.crypto() == null) return;
        Set<String> targets = new LinkedHashSet<>();
        targets.add("255.255.255.255");
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (InterfaceAddress ia : ni.getInterfaceAddresses())
                    if (ia.getBroadcast() != null) targets.add(ia.getBroadcast().getHostAddress());
            }
        } catch (Exception ignored) { }
        for (Peer p : hub.peers())
            if (p.ip != null && !p.ip.isEmpty() && Power.unicastStalePeer(p.online(), tickNo)) targets.add(p.ip);
        for (String t : targets) sendHello("hello", t);
    }

    private void udpLoop() {
        Set<String> warned = new LinkedHashSet<>();
        while (!stopped) {
            try {
                DatagramSocket s = new DatagramSocket(null);
                s.setReuseAddress(true);
                s.setBroadcast(true);
                s.bind(new InetSocketAddress(Proto.UDP_PORT));
                udp = s;
                byte[] buf = new byte[4096];
                while (!stopped) {
                    DatagramPacket pk = new DatagramPacket(buf, buf.length);
                    s.receive(pk);
                    try {
                        handleHello(new JSONObject(new String(pk.getData(), 0, pk.getLength(), StandardCharsets.UTF_8)),
                                pk.getAddress().getHostAddress(), warned);
                    } catch (Exception ignored) { }
                }
            } catch (Exception e) {
                if (stopped) return;
                try { Thread.sleep(2000); } catch (InterruptedException ignored) { return; }
            }
        }
    }

    private void handleHello(JSONObject o, String ip, Set<String> warned) throws Exception {
        Crypto c = hub.crypto();
        if (c == null || !"flowlink".equals(o.optString("app"))) return;
        String id = o.getString("id"), kind = o.getString("kind"), name = o.getString("name"),
                platform = o.getString("platform");
        int port = o.getInt("port");
        long ts = o.getLong("ts");
        if (id.equals(hub.deviceId)) return;
        if (!c.group.equals(o.optString("group"))) {
            if (warned.add(id)) hub.log("Found \"" + name + "\" at " + ip + ", but it uses a different sync key.");
            return;
        }
        if (!c.verify("hello|" + kind + "|" + id + "|" + name + "|" + platform + "|" + port + "|" + ts, o.optString("sig", null))) return;
        long trial = o.optLong("trial");
        if (trial > 0 && c.verify("trial|" + id + "|" + ts + "|" + trial, o.optString("tsig", null)) && Trial.join(this, trial)) hub.changed();
        Peer before = hub.peer(id);
        boolean answer = before == null || System.currentTimeMillis() - before.lastSeen > 10000;
        if (hub.seen(id, name, platform, ip, port)) {
            hub.changed();
            timer.execute(this::tick);
        }
        if (answer && "hello".equals(kind)) sendHello("reply", ip);
    }

    // ------------------------------------------------------------------ receiving

    private void tcpLoop() {
        while (!stopped) {
            try {
                ServerSocket ss = new ServerSocket();
                ss.setReuseAddress(true);
                ss.bind(new InetSocketAddress(Proto.TCP_PORT));
                tcp = ss;
                while (!stopped) {
                    if (!incoming.tryAcquire(1, TimeUnit.SECONDS)) continue;
                    Socket s;
                    try {
                        s = ss.accept();
                    } catch (Exception e) {
                        incoming.release();
                        throw e;
                    }
                    try {
                        new Thread(() -> {
                            try { handle(s); } finally { incoming.release(); }
                        }, "flowlink-receive").start();
                    } catch (Throwable e) { // no thread for it
                        incoming.release();
                        try { s.close(); } catch (Exception ignored) { }
                    }
                }
            } catch (Exception e) {
                if (stopped) return;
                try { Thread.sleep(2000); } catch (InterruptedException ignored) { return; }
            }
        }
    }

    private void handle(Socket s) {
        Crypto c = hub.crypto();
        String ip = s.getInetAddress().getHostAddress();
        boolean locked = !Gate.canSend(this);
        if (c == null || locked) {
            try { s.close(); } catch (Exception ignored) { }
            if (locked) stopSelf();
            return;
        }
        Receiver r = new Receiver(false);
        try {
            Proto.receive(c, s, r, r, hub.replay);
        } catch (Exception e) {
            hub.log("Incoming transfer from " + ip + " failed: " + e.getMessage());
            Analytics.error(this, "receive_failed", "sync");
            if (r.nid != 0) getSystemService(NotificationManager.class).cancel(r.nid);
        } finally {
            try { s.close(); } catch (Exception ignored) { }
        }
    }

    /** What FlowLink Remote needs from the app. */
    private class RemoteHost implements RelayClient.Host {
        @Override public String deviceId() { return hub.deviceId; }
        @Override public String name() { return hub.name(); }
        @Override public String platform() { return "android"; }
        @Override public Crypto crypto() { return hub.relayCrypto(); }
        @Override public JSONObject license() { return hub.relayLicense(); }
        @Override public Proto.Sink receiver() { return new Receiver(true); }
        @Override public void log(String message) { hub.log(message); }

        @Override public void online(String id, String name, String platform) {
            if (hub.seenRemote(id, name, platform)) refresh();
        }

        @Override public void offline(String id) {
            hub.remoteGone(id);
            refresh();
        }

        @Override public void status(String status) {
            if (status.equals(hub.relayStatus)) return;
            hub.relayStatus = status;
            hub.changed();
        }

        @Override public void busy(boolean busy) {
            if (busy) transferLock.acquire(10 * 60 * 1000L);
            else if (transferLock.isHeld()) try { transferLock.release(); } catch (RuntimeException ignored) { }
        }

        private void refresh() {
            hub.changed();
            if (!stopped) soon(SyncService.this::tick, 0);
        }
    }

    /** Puts clipboard content on the clipboard and files into Downloads/FlowLink. */
    private class Receiver implements Proto.Sink, Proto.Progress {
        private final boolean relayed;
        ByteArrayOutputStream clip;
        Uri uri;
        int nid;
        String label;
        long size;
        private Proto.Budget held; // what size is reserved from, until commit or abort

        Receiver(boolean relayed) {
            this.relayed = relayed;
        }

        @Override
        public OutputStream open(JSONObject h) throws Exception {
            size = h.getLong("size");
            boolean isClip = h.getString("type").equals("clip");
            // Nothing is authenticated yet: what the header declares must fit in what all connections share.
            // Downloads (emulated primary storage) lives on the same /data partition as our files dir.
            Proto.Budget b = isClip ? clipMemory : diskSpace;
            if (!b.reserve(size, isClip ? Proto.MAX_BUFFERED : getFilesDir().getUsableSpace() - Proto.DISK_MARGIN))
                throw new IOException(isClip ? "Too much clipboard data arriving at once" : "Not enough free space for " + Hub.fmt(size));
            held = b;
            try {
                if (isClip) return clip = new ByteArrayOutputStream((int) size);
                String name = safeName(h.optString("name", "file"));
                ContentValues v = new ContentValues();
                v.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                v.put(MediaStore.MediaColumns.MIME_TYPE, mimeFor(name));
                v.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/FlowLink");
                v.put(MediaStore.MediaColumns.IS_PENDING, 1);
                uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                if (uri == null) throw new Exception("Could not create file in Downloads");
                nid = hub.nextNotifId();
                label = "Receiving " + name + " from " + h.optString("fromName");
                update(0);
                OutputStream out = getContentResolver().openOutputStream(uri);
                if (out == null) throw new Exception("Could not open the new file");
                return out;
            } catch (Throwable e) { // don't leave a half-created entry in Downloads, or the reservation
                abort(h);
                throw e;
            }
        }

        private void release() {
            Proto.Budget b = held;
            held = null;
            if (b != null) b.release(size);
        }

        @Override
        public void update(long done) {
            if (nid != 0) getSystemService(NotificationManager.class).notify(nid, hub.progressNotif(label, done, size));
        }

        @Override
        public void commit(JSONObject h) throws Exception {
            try {
                publish(h);
            } finally {
                release();
            }
        }

        private void publish(JSONObject h) throws Exception {
            Peer from = hub.peer(h.optString("from"));
            String fromName = from != null ? from.name : h.optString("fromName");
            if (clip != null) {
                String mime = h.optString("mime", "text/plain");
                applyClip(mime, clip.toByteArray(), fromName);
                Analytics.transfer(SyncService.this, Hub.clipKind(mime), "receive", relayed, true, size);
                return;
            }
            ContentValues v = new ContentValues();
            v.put(MediaStore.MediaColumns.IS_PENDING, 0);
            try {
                getContentResolver().update(uri, v, null, null);
            } catch (RuntimeException e) { // still pending: delete it rather than leave it behind
                abort(h);
                throw e;
            }
            Analytics.transfer(SyncService.this, "file", "receive", relayed, true, size);
            String name = safeName(h.optString("name", "file"));
            hub.log("Received " + name + " (" + Hub.fmt(size) + ") from " + fromName);
            NotificationManager nm = getSystemService(NotificationManager.class);
            nm.cancel(nid);
            Intent view = new Intent(Intent.ACTION_VIEW).setDataAndType(uri, mimeFor(name))
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            PendingIntent pi = PendingIntent.getActivity(SyncService.this, nid, view,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            nm.notify(nid, new Notification.Builder(SyncService.this, Hub.CH_TRANSFER)
                    .setSmallIcon(R.drawable.ic_stat_flowlink)
                .setColor(getColor(R.color.primary))
                    .setContentTitle(name)
                    .setContentText("From " + fromName + " · saved to Downloads/FlowLink")
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .build());
        }

        @Override
        public void abort(JSONObject h) {
            release();
            clip = null;
            if (nid != 0) getSystemService(NotificationManager.class).cancel(nid);
            if (uri != null) try { getContentResolver().delete(uri, null, null); } catch (Exception ignored) { }
        }
    }

    private void applyClip(String mime, byte[] data, String fromName) throws Exception {
        if (!hub.autoReceive()) {
            hub.log("Clipboard from " + fromName + " ignored (auto-receive is off)");
            return;
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (mime.startsWith("image/")) {
            String ext = MimeTypeMap.getSingleton().getExtensionFromMimeType(mime);
            ContentValues v = new ContentValues();
            v.put(MediaStore.MediaColumns.DISPLAY_NAME, "clipboard-" + System.currentTimeMillis() + "." + (ext != null ? ext : "png"));
            v.put(MediaStore.MediaColumns.MIME_TYPE, mime);
            v.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_PICTURES + "/FlowLink");
            ContentResolver cr = getContentResolver();
            Uri img = cr.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, v);
            if (img == null) throw new Exception("Could not save image");
            try (OutputStream out = cr.openOutputStream(img)) { out.write(data); }
            hub.lastClipHash = Crypto.sha256(data);
            hub.suppressUntil = System.currentTimeMillis() + 1500;
            hub.main.post(() -> cm.setPrimaryClip(ClipData.newUri(cr, "Image from " + fromName, img)));
            hub.toast("Image from " + fromName + " copied (also in Pictures/FlowLink)");
            hub.log("Image from " + fromName + " copied to the clipboard");
            return;
        }
        // Android's clipboard cannot carry more than about 1 MB; save long text as a file instead of crashing.
        if (data.length > 200_000) {
            saveLongText(data, fromName);
            return;
        }
        String text = new String(data, StandardCharsets.UTF_8).replace("\r\n", "\n");
        hub.lastClipHash = Crypto.sha256(text.getBytes(StandardCharsets.UTF_8));
        hub.suppressUntil = System.currentTimeMillis() + 1500;
        hub.main.post(() -> {
            try {
                cm.setPrimaryClip(ClipData.newPlainText("From " + fromName, text));
                hub.toast("Clipboard from " + fromName);
                hub.log("Clipboard from " + fromName);
            } catch (RuntimeException e) {
                hub.log("Could not put text from " + fromName + " on the clipboard: " + e.getMessage());
            }
        });
    }

    private void saveLongText(byte[] data, String fromName) throws Exception {
        ContentValues v = new ContentValues();
        v.put(MediaStore.MediaColumns.DISPLAY_NAME, "clipboard-" + System.currentTimeMillis() + ".txt");
        v.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
        v.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/FlowLink");
        Uri file = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
        if (file == null) throw new Exception("Could not save the long text");
        try (OutputStream out = getContentResolver().openOutputStream(file)) { out.write(data); }
        hub.log("Long text from " + fromName + " saved to Downloads/FlowLink");
        hub.toast("Long text from " + fromName + " saved to Downloads/FlowLink");
    }

    static String safeName(String name) {
        name = name.replaceAll("[\\\\/:*?\"<>|\\x00-\\x1f]", "_").trim();
        int slash = name.lastIndexOf('/');
        if (slash >= 0) name = name.substring(slash + 1);
        return name.isEmpty() || name.equals(".") || name.equals("..") ? "file" : name;
    }

    static String mimeFor(String name) {
        int dot = name.lastIndexOf('.');
        String m = dot >= 0 ? MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substring(dot + 1).toLowerCase()) : null;
        return m != null ? m : "application/octet-stream";
    }
}

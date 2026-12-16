package dev.harshal.flowlink;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * FlowLink Remote: session, live channel and blobs (PROTOCOL.md "Remote / relay"). Used only when a device
 * cannot be reached directly. Nothing here talks to the network while Host.crypto() is null.
 * The token and the license are never logged. Free of Android classes so it can be tested on a PC.
 */
final class RelayClient {
    interface Host {
        String deviceId();
        String name();
        String platform();
        /** Null whenever this device must not contact the relay (no Remote, switched off, short key). */
        Crypto crypto();
        /** {"kind":"account","token":...} of the signed-in account with Remote (docs/ACCOUNTS.md), or null. */
        JSONObject license();
        /** Where one incoming item goes; a Proto.Progress too if it wants to show progress. */
        Proto.Sink receiver();
        /** The device is online through the relay and proved it holds the key. */
        void online(String id, String name, String platform);
        /** null = nobody is reachable through the relay any more. */
        void offline(String id);
        void log(String message);
        void status(String status);
        /** Brackets a blob transfer, so the host can keep the CPU awake. */
        void busy(boolean busy);
    }

    private static final long PING_MS = 90_000, SILENCE_MS = 200_000, ACK_MS = 60_000;
    private static final long MAX_BACKOFF_MS = 5 * 60_000, REFUSED_MS = 15 * 60_000;
    private static final long RENEW_MARGIN_MS = 2 * 60_000;

    static final class Refused extends IOException {
        final int status;
        final long retryAfterMs;

        Refused(int status, String message, long retryAfterMs) {
            super(message);
            this.status = status;
            this.retryAfterMs = retryAfterMs;
        }

        /** The license or the group is the problem: retrying soon cannot help. */
        boolean lasting() {
            return status == 401 || status == 402 || status == 403 || status == 409;
        }
    }

    /** One session: everything derived from one sync key, so a key change cannot mix old and new. */
    private static final class Session {
        Crypto crypto;
        Seal seal;
        String token;
        long expiresAt, inlineMax, blobMax;
    }

    private static final class Pending {
        final String peer, label;
        Boolean ok;         // the ack
        String error;       // the relay could not deliver

        Pending(String peer, String label) {
            this.peer = peer;
            this.label = label;
        }
    }

    private final String base;
    private final Host host;
    private final ReplayCache replay;
    private final Object lock = new Object();
    private final Set<String> listed = new HashSet<>();
    private final Set<String> fetching = new HashSet<>();
    /** iv of what we sent and have no ack for yet. Oldest dropped: a queued blob may never be acked. */
    private final Map<String, Pending> pending = new LinkedHashMap<String, Pending>() {
        @Override protected boolean removeEldestEntry(Map.Entry<String, Pending> e) {
            return size() > 200;
        }
    };
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
    private final ExecutorService blobs = Executors.newSingleThreadExecutor();

    private volatile boolean stopped;
    private volatile Session session;
    private volatile Ws ws;
    private volatile boolean refused, tried;
    private boolean kicked; // guarded by lock

    RelayClient(String base, Host host, ReplayCache replay) {
        this.base = base;
        this.host = host;
        this.replay = replay;
    }

    void start() {
        new Thread(this::run, "flowlink-relay").start();
        timer.scheduleWithFixedDelay(this::keepAlive, PING_MS - 5000, PING_MS - 5000, TimeUnit.MILLISECONDS);
    }

    void stop() {
        stopped = true;
        wake();
        timer.shutdownNow();
        blobs.shutdownNow();
    }

    /** The key, license or switch changed: drop what we have and start over now. */
    void reset() {
        refused = false;
        tried = false;
        session = null;
        wake();
    }

    /** The network changed. A refusal still has to be waited out. */
    void networkChanged() {
        if (!refused) wake();
    }

    private void wake() {
        synchronized (lock) {
            kicked = true;
            lock.notifyAll();
        }
        Ws w = ws;
        // Closing TLS writes to the network, which Android forbids on the main thread (switch, billing callbacks).
        if (w != null) new Thread(w::close, "flowlink-relay-close").start();
    }

    /** Whether it is worth handing an item to send(). */
    boolean usable() {
        return !stopped && !refused && host.crypto() != null && (session != null || !tried);
    }

    // ------------------------------------------------------------------ connection

    private void run() {
        long backoff = 1000;
        Random jitter = new Random();
        while (!stopped) {
            synchronized (lock) { kicked = false; }
            long wait;
            long connectedAt = 0;
            try {
                Crypto c = host.crypto();
                if (c == null) {
                    session = null;
                    host.status("");
                    pause(60_000); // looks again; no network use
                    continue;
                }
                Session s = session;
                if (s == null || s.crypto != c || s.expiresAt - RENEW_MARGIN_MS <= System.currentTimeMillis())
                    session = s = newSession(c);
                Ws w = new Ws(base, "/v1/ws", s.token, (int) SILENCE_MS);
                ws = w;
                try {
                    synchronized (lock) { if (kicked || stopped) continue; }
                    connectedAt = System.currentTimeMillis();
                    host.status("Connected");
                    int code = read(s, w);
                    if (code == 4001) session = null;
                    if (code == 4003) {
                        session = null;
                        throw new Refused(402, "The subscription no longer covers these devices", 0);
                    }
                } finally {
                    ws = null;
                    w.close();
                    dropPeers();
                }
                // 4001 and our own renewal reconnect at once; 4000 means a second connection, so back off
                wait = session == null ? 0 : backoff;
            } catch (Refused e) {
                session = null;
                refused = e.lasting();
                host.status(e.getMessage());
                host.log("Remote: " + e.getMessage());
                wait = e.lasting() ? REFUSED_MS : Math.max(backoff, e.retryAfterMs);
            } catch (Exception e) {
                if (stopped) break;
                if (e instanceof Ws.Unauthorized) session = null;
                host.status("Not connected, trying again");
                wait = backoff;
            } finally {
                tried = true;
            }
            boolean stable = connectedAt > 0 && System.currentTimeMillis() - connectedAt > 60_000;
            backoff = stable ? 1000 : Math.min(backoff * 2, MAX_BACKOFF_MS);
            if (stable) wait = 1000;
            if (wait > 0 && pause(wait + (long) (jitter.nextDouble() * wait / 5))) backoff = 1000;
            refused = false;
        }
        dropPeers();
    }

    /** True if woken early. */
    private boolean pause(long ms) {
        synchronized (lock) {
            long end = System.currentTimeMillis() + ms;
            try {
                while (!kicked && !stopped) {
                    long left = end - System.currentTimeMillis();
                    if (left <= 0) return false;
                    lock.wait(left);
                }
            } catch (InterruptedException e) {
                stopped = true;
            }
            return true;
        }
    }

    private Session newSession(Crypto c) throws Exception {
        Session s = new Session();
        s.crypto = c;
        s.seal = new Seal(c);
        JSONObject o = requestSession(base, host.deviceId(), s.seal.groupSecret, host.license());
        s.token = o.getString("token");
        s.expiresAt = o.getLong("expiresAt");
        JSONObject limits = o.getJSONObject("limits");
        s.inlineMax = Math.min(limits.getLong("inlineMax"), 1L << 20); // never let the relay size our buffers
        s.blobMax = Math.min(limits.getLong("blobMax"), 512L << 20);
        return s;
    }

    /** POST /v1/session. Blocks. */
    static JSONObject requestSession(String base, String deviceId, String groupSecret, JSONObject license) throws Exception {
        JSONObject body = new JSONObject().put("deviceId", deviceId).put("groupSecret", groupSecret);
        if (license != null) body.put("license", license);
        byte[] data = body.toString().getBytes(StandardCharsets.UTF_8);
        HttpURLConnection con = open(base, "POST", "/v1/session", null);
        try {
            con.setRequestProperty("Content-Type", "application/json");
            con.setDoOutput(true);
            con.setFixedLengthStreamingMode(data.length);
            try (OutputStream out = con.getOutputStream()) {
                out.write(data);
            }
            if (con.getResponseCode() != 200) throw refusal(con);
            try (InputStream in = con.getInputStream()) {
                return new JSONObject(new String(readAll(in), StandardCharsets.UTF_8));
            }
        } finally {
            con.disconnect();
        }
    }

    /** The session's license for an account token: Remote is tied to an account. Null without a token. */
    static JSONObject accountLicense(String token) {
        if (token == null || token.isEmpty()) return null;
        try {
            return new JSONObject().put("kind", "account").put("token", token);
        } catch (Exception e) { // the test stubs of org.json do not throw checked exceptions
            return null;
        }
    }

    private static HttpURLConnection open(String base, String method, String path, String token) throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(base + path).openConnection();
        con.setConnectTimeout(20000);
        con.setReadTimeout(60000);
        con.setInstanceFollowRedirects(false); // never carry the token or license elsewhere
        con.setRequestMethod(method);
        if (token != null) con.setRequestProperty("Authorization", "Bearer " + token);
        return con;
    }

    private static Refused refusal(HttpURLConnection con) throws IOException {
        int status = con.getResponseCode();
        String code = "", message = "";
        try (InputStream in = con.getErrorStream()) {
            if (in != null) {
                JSONObject o = new JSONObject(new String(readAll(in), StandardCharsets.UTF_8));
                code = o.optString("error");
                message = o.optString("message");
            }
        } catch (Exception ignored) { }
        long retry = 0;
        try { retry = Long.parseLong(con.getHeaderField("Retry-After").trim()) * 1000; } catch (Exception ignored) { }
        return new Refused(status, explain(status, code, message), retry);
    }

    static String explain(int status, String code, String message) {
        switch (code) {
            case "license_invalid": return "Your Remote license was not accepted";
            case "no_subscription": return "No active Remote subscription covers these devices";
            case "license_not_remote": return "This account has no Remote subscription";
            case "account_invalid": return "Your sign-in has expired. Sign in again to use Remote";
            case "account_required": return "Sign in to use Remote";
            case "account_no_remote": case "no_remote": return "This account has no Remote subscription";
            case "device_limit": return "Remote already has 10 devices with this key";
            case "license_moved_too_often": return "The subscription changed sync keys too often today";
            case "rate_limited": return "Too many requests, trying again soon";
            case "entitlement_unavailable": return "Could not check the subscription right now";
            case "quota": return "The Remote data limit is used up";
            case "too_large": return "Too large for Remote";
            default: return message.isEmpty() ? "The relay answered " + status : message;
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
            if (out.size() > 1 << 16) throw new IOException("Answer too large");
        }
        return out.toByteArray();
    }

    private void keepAlive() {
        Ws w = ws;
        Session s = session;
        if (w == null) return;
        if (s == null || s.expiresAt - RENEW_MARGIN_MS <= System.currentTimeMillis() || host.crypto() != s.crypto) {
            w.close(); // the loop reconnects with a new session, or stays away
            return;
        }
        try { w.sendText("ping"); } catch (IOException e) { w.close(); }
    }

    // ------------------------------------------------------------------ incoming

    private int read(Session s, Ws w) throws Exception {
        while (true) {
            Ws.Message m = w.read();
            if (m.data == null) return m.closeCode;
            if (host.crypto() != s.crypto) return 1000;
            try {
                if (m.text) onText(s, w, new String(m.data, StandardCharsets.UTF_8));
                else onItem(s, w, m.data);
            } catch (Exception e) { // one bad message does not end the connection
                host.log("Remote: " + e.getMessage());
            }
        }
    }

    private void onText(Session s, Ws w, String text) throws Exception {
        if (text.equals("pong")) return;
        JSONObject o = new JSONObject(text);
        switch (o.optString("t")) {
            case "peers": {
                JSONArray peers = o.getJSONArray("peers");
                synchronized (listed) {
                    for (int i = 0; i < peers.length(); i++) listed.add(peers.getString(i));
                }
                if (peers.length() > 0) sendHello(s, w, "hello", new byte[16]);
                break;
            }
            case "join":
                synchronized (listed) { listed.add(o.getString("id")); }
                sendHello(s, w, "hello", new byte[16]);
                break;
            case "leave":
                synchronized (listed) { listed.remove(o.getString("id")); }
                host.offline(o.getString("id"));
                break;
            case "blob":
                fetch(s, o.getString("id"));
                break;
            case "error": {
                String code = o.optString("code"), to = o.optString("to");
                synchronized (pending) {
                    for (Pending p : pending.values())
                        if (p.ok == null && (to.isEmpty() ? !code.equals("offline") : p.peer.equals(to))) p.error = code;
                    pending.notifyAll();
                }
                break;
            }
        }
    }

    private void sendHello(Session s, Ws w, String kind, byte[] to) throws Exception {
        send(w, to, s.seal.seal(s.seal.hello(kind, host.deviceId(), host.name(), host.platform())));
    }

    private static void send(Ws w, byte[] to, byte[] sealed) throws IOException {
        byte[] out = Arrays.copyOf(to, 16 + sealed.length);
        System.arraycopy(sealed, 0, out, 16, sealed.length);
        w.send(out);
    }

    private void onItem(Session s, Ws w, byte[] data) throws Exception {
        if (data.length < 32) return;
        String from = Seal.id(data);
        if (from.equals(host.deviceId())) return;
        byte[] inner = s.seal.unseal(data, 16);
        if (inner.length == 0) return;
        if (inner[0] == 'F') {
            receive(s, new ByteArrayInputStream(inner), from, Proto.MAX_SKEW_MS, inner.length);
        } else if (inner[0] == '{') {
            JSONObject o = Seal.json(inner);
            String kind = o.optString("kind");
            if (kind.equals("ack")) {
                if (s.seal.validAck(o)) acked(from, o.getString("iv"), o.optBoolean("ok"));
            } else if ((kind.equals("hello") || kind.equals("reply")) && from.equalsIgnoreCase(o.optString("id"))
                    && s.seal.validHello(o)) {
                boolean here;
                synchronized (listed) { here = listed.contains(from); }
                if (here) host.online(from, o.getString("name"), o.getString("platform"));
                if (kind.equals("hello")) sendHello(s, w, "reply", Seal.idBytes(from));
            }
        }
    }

    /** Publishes an item and acks it. Throws, without an ack, if it may succeed later. */
    private void receive(Session s, InputStream in, String from, long maxAge, long maxFrame) throws Exception {
        Proto.Sink sink = host.receiver();
        String iv;
        boolean ok = true;
        try {
            iv = Proto.readFrame(s.crypto, in, sink, sink instanceof Proto.Progress ? (Proto.Progress) sink : null,
                    replay, maxAge, from, maxFrame).getString("iv");
        } catch (Proto.Rejected e) {
            if (e.replay || e.iv == null) return; // a repeat is dropped without a word
            host.log("Remote: refused an item: " + e.getMessage());
            iv = e.iv;
            ok = false;
        }
        Ws w = ws;
        if (w != null) try { send(w, Seal.idBytes(from), s.seal.seal(s.seal.ack(iv, ok))); } catch (IOException ignored) { }
    }

    private void acked(String from, String iv, boolean ok) {
        synchronized (pending) {
            Pending p = pending.get(iv);
            if (p == null || p.ok != null || !p.peer.equals(from)) return; // not ours, or already answered
            p.ok = ok;
            pending.notifyAll();
            if (p.label != null) { // a queued blob: nobody is waiting
                pending.remove(iv);
                host.log(ok ? p.label + " arrived" : p.label + " was refused");
            }
        }
    }

    private void dropPeers() {
        synchronized (listed) { listed.clear(); }
        host.offline(null);
        synchronized (pending) {
            for (Pending p : pending.values()) if (p.ok == null && p.label == null) p.error = "disconnected";
            pending.notifyAll();
        }
    }

    // ------------------------------------------------------------------ blobs in

    private void fetch(Session s, String id) {
        if (!id.matches("[0-9a-f-]{36}")) return;
        synchronized (fetching) { if (!fetching.add(id)) return; }
        try {
            blobs.execute(() -> {
                host.busy(true);
                try {
                    download(s, id);
                } catch (Exception e) { // still on the relay: announced again on the next connection
                    host.log("Remote download failed: " + e.getMessage());
                } finally {
                    host.busy(false);
                    synchronized (fetching) { fetching.remove(id); }
                }
            });
        } catch (RejectedExecutionException ignored) { }
    }

    private void download(Session s, String id) throws Exception {
        if (host.crypto() != s.crypto) return;
        Session now = session;
        String token = now != null && now.crypto == s.crypto ? now.token : s.token;
        HttpURLConnection con = open(base, "GET", "/v1/blobs/" + id, token);
        try {
            con.setRequestProperty("Accept-Encoding", "identity"); // Android would ask for gzip and lose the length
            int status = con.getResponseCode();
            if (status == 404) return;
            if (status != 200) throw refusal(con);
            String from = con.getHeaderField("x-flowlink-from");
            long length = con.getContentLengthLong();
            if (from == null || length < 0) throw new IOException("Incomplete answer"); // keep it, try again later
            if (!from.equalsIgnoreCase(host.deviceId()) && length > 16 && length - 16 <= s.blobMax) {
                try (InputStream in = con.getInputStream()) {
                    receive(s, s.seal.open(in), from.toLowerCase(java.util.Locale.ROOT), Proto.MAX_BLOB_AGE_MS, length - 16);
                }
            }
        } finally {
            con.disconnect();
        }
        delete(token, id); // verified or rejected: either way we are done with it
    }

    private void delete(String token, String id) {
        try {
            HttpURLConnection con = open(base, "DELETE", "/v1/blobs/" + id, token);
            try { con.getResponseCode(); } finally { con.disconnect(); }
        } catch (IOException ignored) { } // announced again later and dropped as a repeat
    }

    // ------------------------------------------------------------------ outgoing

    /** The session to send with; waits a moment for the first one. */
    private Session ready() throws Exception {
        long end = System.currentTimeMillis() + 15000;
        while (session == null || ws == null) { // an online peer needs the socket; give it the chance
            if (!usable() || System.currentTimeMillis() > end) break;
            Thread.sleep(100);
        }
        Session s = session;
        if (s == null || s.crypto != host.crypto()) throw new IOException("Remote is not connected");
        return s;
    }

    /**
     * Sends one item through the relay. True: the other device confirmed it. False: it is queued on the
     * relay for up to 24 hours. The header gets a fresh iv, ts and size.
     */
    boolean send(String peer, String label, JSONObject header, InputStream payload, long size, Proto.Progress progress)
            throws Exception {
        Session s = ready();
        byte[] hb = Proto.stamp(header, size);
        String iv = header.getString("iv");
        long frame = Proto.frameLength(hb, size);
        long padded = Seal.bucket(frame);
        boolean online;
        synchronized (listed) { online = listed.contains(peer); }
        if (padded <= s.inlineMax) {
            ByteArrayOutputStream whole = new ByteArrayOutputStream((int) frame);
            Proto.writeFrame(s.crypto, hb, payload, size, whole, progress);
            byte[] sealed = s.seal.seal(whole.toByteArray());
            Ws w = ws;
            if (online && w != null && inline(w, peer, iv, sealed)) return true;
            upload(s, peer, label, iv, sealed.length, out -> out.write(sealed));
            return false;
        }
        if (padded > s.blobMax) throw new IOException("Too large for Remote (limit " + (s.blobMax >> 20) + " MB)");
        upload(s, peer, label, iv, 16 + padded, out -> {
            Seal.Output sealed = s.seal.new Output(out);
            Proto.writeFrame(s.crypto, hb, payload, size, sealed, progress);
            sealed.pad();
        });
        return false;
    }

    /** True once acked; false if the relay says the device is offline, so a blob should be used. */
    private boolean inline(Ws w, String peer, String iv, byte[] sealed) throws Exception {
        Pending p = new Pending(peer, null);
        synchronized (pending) { pending.put(iv, p); }
        try {
            send(w, Seal.idBytes(peer), sealed);
            long end = System.currentTimeMillis() + ACK_MS;
            synchronized (pending) {
                while (p.ok == null && p.error == null) {
                    long left = end - System.currentTimeMillis();
                    if (left <= 0) throw new IOException("No answer through Remote");
                    pending.wait(left);
                }
            }
        } finally {
            synchronized (pending) { pending.remove(iv); }
        }
        if (p.ok != null) {
            if (!p.ok) throw new IOException("The other device rejected it (different sync key or clock?)");
            return true;
        }
        if (p.error.equals("offline")) return false;
        throw new IOException(p.error.equals("disconnected") ? "Remote connection lost" : explain(0, p.error, p.error));
    }

    private interface Body { void write(OutputStream out) throws Exception; }

    private void upload(Session s, String peer, String label, String iv, long length, Body body) throws Exception {
        host.busy(true);
        synchronized (pending) { pending.put(iv, new Pending(peer, label)); }
        boolean queued = false;
        HttpURLConnection con = open(base, "POST", "/v1/blobs?to=" + java.util.UUID.fromString(peer), s.token);
        try {
            con.setDoOutput(true);
            con.setRequestProperty("Content-Type", "application/octet-stream");
            con.setFixedLengthStreamingMode(length);
            try (OutputStream out = new BufferedOutputStream(con.getOutputStream(), 1 << 16)) {
                body.write(out);
            }
            int status = con.getResponseCode();
            if (status != 201) {
                if (status == 401) reset(); // stale token
                if (status == 400) throw new IOException("That device has not used Remote yet");
                throw refusal(con);
            }
            queued = true;
        } finally {
            con.disconnect();
            if (!queued) synchronized (pending) { pending.remove(iv); }
            host.busy(false);
        }
    }
}

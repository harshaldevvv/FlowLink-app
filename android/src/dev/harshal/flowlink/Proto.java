package dev.harshal.flowlink;

import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.Mac;

/** Wire format for one transfer. See PROTOCOL.md. */
final class Proto {
    static final int UDP_PORT = 47820, TCP_PORT = 47821;
    static final long MAX_CLIP = 50L * 1024 * 1024;
    static final long MAX_SKEW_MS = 15 * 60 * 1000;
    /** A relay blob may have waited for its receiver for up to a day. */
    static final long MAX_BLOB_AGE_MS = 24L * 60 * 60 * 1000 + MAX_SKEW_MS;
    static final byte[] MAGIC = "FLK1".getBytes(StandardCharsets.US_ASCII);
    /** Clipboard bytes all incoming items together may hold in memory before their MACs verify. */
    static final long MAX_BUFFERED = 64L * 1024 * 1024;
    /** Free space an incoming file must leave on the disk. */
    static final long DISK_MARGIN = 64L * 1024 * 1024;

    interface Progress { void update(long done); }

    /** Where received plaintext goes. commit() runs only when the MAC verified, abort() otherwise. */
    interface Sink {
        OutputStream open(JSONObject header) throws Exception;
        void commit(JSONObject header) throws Exception;
        void abort(JSONObject header);
    }

    /** The direct connection could not be opened: nothing was read or sent, so another path may be tried. */
    static final class Unreachable extends IOException {
        Unreachable(String message) { super(message); }
    }

    /** The item itself is unacceptable, as opposed to a dropped connection or a full disk. */
    static final class Rejected extends IOException {
        final String iv; // null when the header could not be read
        final boolean replay;

        Rejected(String message, String iv, boolean replay) {
            super(message);
            this.iv = iv;
            this.replay = replay;
        }
    }

    /**
     * Room shared by concurrent incoming items (memory for clips, disk for files). The sender is not
     * authenticated until the MAC at the very end, so what it declares must be paid for up front.
     */
    static final class Budget {
        private long used;

        /** Reserves n bytes, or nothing and false if that would go over limit. */
        synchronized boolean reserve(long n, long limit) {
            if (n < 0 || n > limit - used) return false;
            used += n;
            return true;
        }

        synchronized void release(long n) { used -= n; }

        synchronized long used() { return used; }
    }

    static void send(Crypto c, Peer peer, JSONObject h, InputStream payload, long size, Progress p) throws Exception {
        send(c, peer, h, payload, size, p, 5000);
    }

    static void send(Crypto c, Peer peer, JSONObject h, InputStream payload, long size, Progress p, int connectMs) throws Exception {
        Socket s = new Socket();
        try {
            try {
                s.connect(new InetSocketAddress(peer.ip, peer.port), connectMs);
            } catch (IOException e) {
                throw new Unreachable(peer.name + " did not answer at " + peer.ip + " (offline or firewall)");
            }
            s.setSoTimeout(60000);
            s.setTcpNoDelay(true);
            OutputStream out = new BufferedOutputStream(s.getOutputStream(), 1 << 16);
            writeFrame(c, stamp(h, size), payload, size, out, p);
            out.flush();
            int ack = s.getInputStream().read();
            if (ack != 1) throw new IOException(peer.name + " rejected it (different sync key or clock?)");
        } finally {
            try { s.close(); } catch (IOException ignored) { }
        }
    }

    /** Adds the per-item fields and returns the header bytes. A new iv each time: never reuse one. */
    static byte[] stamp(JSONObject h, long size) throws Exception {
        h.put("iv", Crypto.hex(Crypto.random(16))).put("size", size).put("ts", System.currentTimeMillis());
        byte[] hb = h.toString().getBytes(StandardCharsets.UTF_8);
        if (hb.length > 65536) throw new IOException("Name too long");
        return hb;
    }

    static long frameLength(byte[] header, long size) {
        return 4 + 4 + header.length + size + 32;
    }

    /** One FLK1 frame, the same bytes on TCP and inside a relay envelope. hb comes from stamp(). */
    static void writeFrame(Crypto c, byte[] hb, InputStream payload, long size, OutputStream to, Progress p) throws Exception {
        byte[] iv = Crypto.unhex(new JSONObject(new String(hb, StandardCharsets.UTF_8)).getString("iv"));
        DataOutputStream out = new DataOutputStream(to);
        out.write(MAGIC);
        out.writeInt(hb.length);
        out.write(hb);

        Mac mac = c.newMac();
        mac.update(hb);
        Cipher ctr = c.newCtr(iv);
        byte[] buf = new byte[1 << 16];
        byte[] ct = new byte[buf.length + 32];
        long total = 0, lastReport = 0;
        int n;
        while ((n = payload.read(buf)) > 0) {
            total += n;
            if (total > size) break;
            int m = ctr.update(buf, 0, n, ct, 0);
            mac.update(ct, 0, m);
            out.write(ct, 0, m);
            if (p != null && total - lastReport > (1 << 20)) { p.update(total); lastReport = total; }
        }
        byte[] tail = ctr.doFinal();
        if (tail.length > 0) { mac.update(tail); out.write(tail); }
        if (total != size) throw new IOException("File changed while it was being sent");
        out.write(mac.doFinal());
        out.flush();
        if (p != null) p.update(total);
    }

    static void receive(Crypto c, Socket s, Sink sink, Progress p) throws Exception {
        receive(c, s, sink, p, null);
    }

    static void receive(Crypto c, Socket s, Sink sink, Progress p, ReplayCache seen) throws Exception {
        s.setSoTimeout(60000);
        InputStream in = new BufferedInputStream(s.getInputStream(), 1 << 16);
        OutputStream ackOut = s.getOutputStream();
        try {
            readFrame(c, in, sink, p, seen, MAX_SKEW_MS, null, Long.MAX_VALUE);
        } catch (Rejected e) {
            ackOut.write(0);
            ackOut.flush();
            throw e;
        }
        ackOut.write(1);
        ackOut.flush();
    }

    /**
     * Reads, checks and publishes one frame and returns its header. Leaves anything after the mac unread.
     * maxAgeMs: how old ts may be (it may never be more than 15 minutes ahead). from: the sender the relay
     * named, which the MAC-covered header must agree with; null on a direct connection. maxFrame: bytes available.
     */
    static JSONObject readFrame(Crypto c, InputStream stream, Sink sink, Progress p, ReplayCache seen,
                                long maxAgeMs, String from, long maxFrame) throws Exception {
        DataInputStream in = new DataInputStream(stream);
        byte[] magic = new byte[4];
        in.readFully(magic);
        if (!Arrays.equals(magic, MAGIC)) throw new Rejected("Not a FlowLink connection", null, false);
        int len = in.readInt();
        if (len <= 0 || len > 65536) throw new Rejected("Bad header length", null, false);
        byte[] hb = new byte[len];
        in.readFully(hb);

        JSONObject h;
        String type, ivHex;
        long size, ts;
        byte[] iv;
        try {
            h = new JSONObject(new String(hb, StandardCharsets.UTF_8));
            type = h.getString("type");
            size = h.getLong("size");
            ts = h.getLong("ts");
            ivHex = h.getString("iv").toLowerCase(Locale.ROOT);
            iv = Crypto.unhex(ivHex);
        } catch (Exception e) {
            throw new Rejected("Bad header", null, false);
        }
        if (iv.length != 16 || ivHex.length() != 32) throw new Rejected("Bad iv", null, false);
        long now = System.currentTimeMillis();
        if (ts < now - maxAgeMs || ts > now + MAX_SKEW_MS)
            throw new Rejected("Clock of " + h.optString("fromName") + " is off by more than 15 minutes", ivHex, false);
        if (!type.equals("clip") && !type.equals("file")) throw new Rejected("Unknown type " + type, ivHex, false);
        if (size < 0 || (type.equals("clip") && size > MAX_CLIP) || size > maxFrame - frameLength(hb, 0))
            throw new Rejected("Bad size", ivHex, false);
        if (from != null && !from.equalsIgnoreCase(h.optString("from")))
            throw new Rejected("Sender does not match", ivHex, false);
        if (seen != null && !seen.claim(ivHex)) throw new Rejected("Already received", ivHex, true);

        boolean accepted = false;
        try {
            Mac mac = c.newMac();
            mac.update(hb);
            Cipher ctr = c.newCtr(iv);
            boolean ok = false;
            IOException unfinished = null; // close() failed: the data may not all be on disk
            OutputStream out = sink.open(h);
            try {
                byte[] buf = new byte[1 << 16];
                byte[] pt = new byte[buf.length + 32];
                long remaining = size, done = 0, lastReport = 0;
                while (remaining > 0) {
                    int n = in.read(buf, 0, (int) Math.min(buf.length, remaining));
                    if (n < 0) throw new EOFException("Connection dropped");
                    mac.update(buf, 0, n);
                    int m = ctr.update(buf, 0, n, pt, 0);
                    out.write(pt, 0, m);
                    remaining -= n;
                    done += n;
                    if (p != null && done - lastReport > (1 << 20)) { p.update(done); lastReport = done; }
                }
                byte[] tail = ctr.doFinal();
                if (tail.length > 0) out.write(tail);
                out.flush();
                byte[] theirs = new byte[32];
                in.readFully(theirs);
                ok = MessageDigest.isEqual(theirs, mac.doFinal());
            } finally {
                try { out.close(); } catch (IOException e) { unfinished = e; }
                if (!ok || unfinished != null) sink.abort(h);
            }
            if (!ok) throw new Rejected("Rejected data with a wrong signature (different sync key?)", ivHex, false);
            // not Rejected: no ack at all, and the iv stays free, so the sender may try again
            if (unfinished != null) throw new IOException("Could not save it: " + unfinished.getMessage(), unfinished);
            sink.commit(h);
            accepted = true;
        } finally {
            if (seen != null) seen.settle(ivHex, accepted, Math.max(now, ts) + MAX_BLOB_AGE_MS);
        }
        return h;
    }
}

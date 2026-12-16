package dev.harshal.flowlink;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

/** Receiving side of Proto: what happens when saving fails, and the shared budgets. Loopback only. */
public class ProtoTest {
    static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
        System.out.println("ok  " + what);
    }

    /** Collects the data; its stream can be made to fail on close(), like a file whose last write did not land. */
    static final class Sink implements Proto.Sink {
        final boolean failClose;
        final ByteArrayOutputStream data = new ByteArrayOutputStream();
        boolean committed, aborted;

        Sink(boolean failClose) { this.failClose = failClose; }

        public OutputStream open(JSONObject h) {
            return new OutputStream() {
                public void write(int b) { data.write(b); }
                public void write(byte[] b, int off, int len) { data.write(b, off, len); }
                public void close() throws IOException { if (failClose) throw new IOException("disk full"); }
            };
        }

        public void commit(JSONObject h) { committed = true; }
        public void abort(JSONObject h) { aborted = true; }
    }

    static byte[] frame(Crypto c, byte[] payload) throws Exception {
        JSONObject h = new JSONObject().put("type", "file").put("from", "phone-id").put("fromName", "T").put("name", "a.bin");
        byte[] hb = Proto.stamp(h, payload.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Proto.writeFrame(c, hb, new ByteArrayInputStream(payload), payload.length, out, null);
        return out.toByteArray();
    }

    static ReplayCache cache() throws Exception {
        File f = File.createTempFile("seen", ".txt");
        f.delete();
        f.deleteOnExit();
        return new ReplayCache(f);
    }

    static void closeFailure(Crypto c) throws Exception {
        byte[] payload = Crypto.random(200_000);
        byte[] good = frame(c, payload);
        ReplayCache seen = cache();

        Sink broken = new Sink(true);
        Exception thrown = null;
        try {
            Proto.readFrame(c, new ByteArrayInputStream(good), broken, null, seen, Proto.MAX_SKEW_MS, null, good.length);
        } catch (Exception e) {
            thrown = e;
        }
        check(thrown instanceof IOException && !(thrown instanceof Proto.Rejected), "close failure fails the item (not as a rejection)");
        check(broken.aborted && !broken.committed, "close failure: partial data aborted, not committed");

        Sink retry = new Sink(false);
        Proto.readFrame(c, new ByteArrayInputStream(good), retry, null, seen, Proto.MAX_SKEW_MS, null, good.length);
        check(retry.committed && !retry.aborted && java.util.Arrays.equals(retry.data.toByteArray(), payload),
                "close failure does not record the iv: a retry is accepted");

        byte[] bad = frame(c, payload);
        bad[bad.length - 1] ^= 1;
        Sink both = new Sink(true);
        thrown = null;
        try {
            Proto.readFrame(c, new ByteArrayInputStream(bad), both, null, cache(), Proto.MAX_SKEW_MS, null, bad.length);
        } catch (Exception e) {
            thrown = e;
        }
        check(thrown instanceof Proto.Rejected && both.aborted && !both.committed, "wrong MAC is still a rejection when close fails too");
    }

    /** Proto.send against Proto.receive whose sink fails on close: the sender must not see success. */
    static void noAckOnCloseFailure(Crypto c) throws Exception {
        byte[] payload = "hello".getBytes(StandardCharsets.UTF_8);
        AtomicReference<Exception> receiveError = new AtomicReference<>();
        Sink sink = new Sink(true);
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(30000);
            Thread receiver = new Thread(() -> {
                try (Socket s = server.accept()) {
                    Proto.receive(c, s, sink, null, cache());
                } catch (Exception e) {
                    receiveError.set(e);
                }
            });
            receiver.start();
            Peer p = new Peer();
            p.name = "phone";
            p.ip = "127.0.0.1";
            p.port = server.getLocalPort();
            JSONObject h = new JSONObject().put("type", "file").put("from", "pc-id").put("fromName", "PC").put("name", "a.txt");
            boolean sent = true;
            try {
                Proto.send(c, p, h, new ByteArrayInputStream(payload), payload.length, null);
            } catch (IOException e) {
                sent = false;
            }
            receiver.join(30000);
            check(!sent, "sender is not acked when the receiver could not finish writing");
            check(receiveError.get() instanceof IOException && sink.aborted && !sink.committed, "receiver aborted it");
        }
    }

    static void budgets() {
        Proto.Budget b = new Proto.Budget();
        check(b.reserve(40, 100) && b.reserve(60, 100), "reserves up to the limit");
        check(!b.reserve(1, 100) && b.used() == 100, "refuses past it, reserving nothing");
        b.release(60);
        check(b.reserve(50, 100) && b.used() == 90, "released room can be used again");
        check(!b.reserve(Long.MAX_VALUE, 100) && !b.reserve(-1, 100), "huge or negative sizes refused");
        check(!new Proto.Budget().reserve(0, -5), "nothing fits when the disk is below its margin");
        check(new Proto.Budget().reserve(Proto.MAX_CLIP, Proto.MAX_BUFFERED), "one clip of the maximum size fits");
    }

    public static void main(String[] args) {
        try {
            Crypto c = new Crypto(Crypto.derive("K7Q2-M9XA-P3TR"));
            closeFailure(c);
            noAckOnCloseFailure(c);
            budgets();
        } catch (Throwable e) {
            e.printStackTrace(System.out);
            System.out.println("PROTO TESTS FAILED");
            System.exit(1);
        }
        System.out.println("PROTO TESTS PASSED");
        System.exit(0);
    }
}

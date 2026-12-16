package dev.harshal.flowlink;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;

/**
 * FlowLink Remote client. Without arguments: envelope, frame, age, replay and privacy checks.
 * With a relay URL (wrangler dev + a fake Dodo that accepts REMOTE-TEST-KEY): two real clients end to end.
 */
public class RelayTest {
    static final String KEY = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345";

    static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
        System.out.println("ok  " + what);
    }

    static final class Got implements Proto.Sink {
        final ByteArrayOutputStream data = new ByteArrayOutputStream();
        final List<byte[]> done;
        boolean committed, aborted;

        Got(List<byte[]> done) { this.done = done; }

        public OutputStream open(JSONObject h) { return data; }
        public void commit(JSONObject h) { committed = true; done.add(data.toByteArray()); }
        public void abort(JSONObject h) { aborted = true; }
    }

    static final class Device implements RelayClient.Host {
        final String id = java.util.UUID.randomUUID().toString(), name;
        final List<byte[]> received = new CopyOnWriteArrayList<>();
        final List<String> log = new CopyOnWriteArrayList<>();
        final Map<String, String> online = new ConcurrentHashMap<>();
        final ReplayCache replay;
        volatile Crypto crypto;
        volatile JSONObject license;
        volatile String status = "";
        RelayClient client;

        Device(String name, Crypto crypto) throws Exception {
            this.name = name;
            this.crypto = crypto;
            File f = File.createTempFile("seen", ".txt");
            f.deleteOnExit();
            replay = new ReplayCache(f);
        }

        void start(String base) {
            client = new RelayClient(base, this, replay);
            client.start();
        }

        public String deviceId() { return id; }
        public String name() { return name; }
        public String platform() { return "android"; }
        public Crypto crypto() { return crypto; }
        public JSONObject license() { return license; }
        public Proto.Sink receiver() { return new Got(received); }
        public void online(String peer, String n, String platform) { online.put(peer, n); }
        public void offline(String peer) { if (peer == null) online.clear(); else online.remove(peer); }
        public void log(String m) { log.add(m); System.out.println("    [" + name + "] " + m); }
        public void status(String s) { status = s; }
        public void busy(boolean b) { }
    }

    static void await(BooleanSupplier ready, String what) throws Exception {
        long end = System.currentTimeMillis() + 30000;
        while (!ready.getAsBoolean()) {
            if (System.currentTimeMillis() > end) throw new AssertionError("timed out: " + what);
            Thread.sleep(50);
        }
        System.out.println("ok  " + what);
    }

    static byte[] frame(Crypto c, byte[] payload, long ts, String from) throws Exception {
        JSONObject h = new JSONObject().put("type", "clip").put("from", from).put("fromName", "T")
                .put("mime", "text/plain");
        Proto.stamp(h, payload.length);
        byte[] hb = h.put("ts", ts).toString().getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Proto.writeFrame(c, hb, new ByteArrayInputStream(payload), payload.length, out, null);
        return out.toByteArray();
    }

    /** "ok", "replay" or "rejected". */
    static String read(Crypto c, byte[] frame, ReplayCache seen, long maxAge, String from, Got got) throws Exception {
        try {
            Proto.readFrame(c, new ByteArrayInputStream(frame), got, null, seen, maxAge, from, frame.length);
            return "ok";
        } catch (Proto.Rejected e) {
            return e.replay ? "replay" : "rejected";
        }
    }

    static void unit(Crypto c) throws Exception {
        Seal seal = new Seal(c);
        // vectors from Node's crypto, not from this code
        check(seal.groupSecret.equals("d13e416bc6e9b8a4984ecdd01e1776e86765b8569b5b95d17b64ff29a088157d"), "groupSecret");
        byte[] fixed = new byte[528];
        byte[] iv = Crypto.unhex("000102030405060708090a0b0c0d0e0f");
        System.arraycopy(iv, 0, fixed, 0, 16);
        byte[] head = Crypto.unhex("fc9ccce59cb9f3f57d78761d51aff82db3d27f6ef0d4a6c88222a48919e70521");
        System.arraycopy(head, 0, fixed, 16, head.length);
        check(new String(seal.unseal(fixed, 0), 0, 12, StandardCharsets.UTF_8).equals("{\"kind\":\"x\"}"), "unseals Node's envelope");

        long[][] buckets = {{1, 512}, {512, 512}, {513, 1024}, {1024, 1024}, {1025, 2048},
                {1 << 20, 1 << 20}, {(1 << 20) + 1, 2 << 20}, {5 << 20, 5 << 20}};
        for (long[] b : buckets) if (Seal.bucket(b[0]) != b[1]) throw new AssertionError("bucket " + b[0]);
        check(true, "padding buckets");
        check(Seal.longKey(KEY) && !Seal.longKey("K7Q2-M9XA-P3TR") && !Seal.longKey("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-10IO"),
                "only long generated keys qualify");
        String id = "a1b2c3d4-0011-2233-4455-66778899aabb";
        check(Crypto.hex(Seal.idBytes(id)).equals(id.replace("-", "")) && Seal.id(Seal.idBytes(id)).equals(id), "device id bytes");

        byte[] big = Crypto.random(200_000);
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        Seal.Output out = seal.new Output(wire);
        out.write(big, 0, 7);
        out.write(big, 7, big.length - 7);
        out.pad();
        check(wire.size() == 16 + 262144, "streamed envelope is padded to the bucket");
        byte[] back = seal.unseal(wire.toByteArray(), 0);
        java.io.InputStream open = seal.open(new ByteArrayInputStream(wire.toByteArray()));
        byte[] streamed = new byte[big.length];
        new java.io.DataInputStream(open).readFully(streamed);
        check(Arrays.equals(Arrays.copyOf(back, big.length), big) && Arrays.equals(streamed, big), "envelope round trip");

        JSONObject ack = Seal.json(seal.unseal(seal.seal(seal.ack("00", true)), 0));
        check(seal.validAck(ack) && !seal.validAck(ack.put("ok", false)), "ack signature");
        check(seal.validHello(Seal.json(seal.unseal(seal.seal(seal.hello("hello", id, "A \"q\"", "android")), 0))), "hello signature");

        File f = File.createTempFile("seen", ".txt");
        f.delete();
        ReplayCache seen = new ReplayCache(f);
        long now = System.currentTimeMillis(), hour = 3600_000;
        byte[] payload = "hi".getBytes(StandardCharsets.UTF_8);
        byte[] good = frame(c, payload, now, id);
        byte[] bad = good.clone();
        bad[bad.length - 1] ^= 1;
        Got got = new Got(new CopyOnWriteArrayList<>());
        check(read(c, bad, seen, Proto.MAX_SKEW_MS, id, got).equals("rejected") && got.aborted && !got.committed, "bad MAC rejected");
        check(read(c, good, seen, Proto.MAX_SKEW_MS, id, new Got(new CopyOnWriteArrayList<>())).equals("ok"), "and does not burn the iv");
        check(read(c, good, seen, Proto.MAX_SKEW_MS, id, new Got(new CopyOnWriteArrayList<>())).equals("replay"), "repeat dropped");
        check(read(c, good, new ReplayCache(f), Proto.MAX_SKEW_MS, id, new Got(new CopyOnWriteArrayList<>())).equals("replay"),
                "repeat dropped after a restart");
        List<byte[]> done = new CopyOnWriteArrayList<>();
        check(read(c, frame(c, payload, now - hour, id), seen, Proto.MAX_SKEW_MS, id, new Got(done)).equals("rejected"), "inline: 15 min age limit");
        check(read(c, frame(c, payload, now - 23 * hour, id), seen, Proto.MAX_BLOB_AGE_MS, id, new Got(done)).equals("ok"), "blob: a day old is fine");
        check(read(c, frame(c, payload, now - 25 * hour, id), seen, Proto.MAX_BLOB_AGE_MS, id, new Got(done)).equals("rejected"), "blob: older is not");
        check(read(c, frame(c, payload, now + hour, id), seen, Proto.MAX_BLOB_AGE_MS, id, new Got(done)).equals("rejected"), "blob: not from the future");
        check(read(c, frame(c, payload, now, id), seen, Proto.MAX_SKEW_MS, "00000000-0000-0000-0000-000000000000", new Got(done))
                .equals("rejected"), "relay 'from' must match the signed one");

        // privacy: without Remote nothing is sent at all
        try (ServerSocket relay = new ServerSocket(0)) {
            Device off = new Device("off", null);
            off.start("http://127.0.0.1:" + relay.getLocalPort());
            relay.setSoTimeout(1500);
            boolean contacted = true;
            try { relay.accept().close(); } catch (SocketTimeoutException e) { contacted = false; }
            check(!contacted && !off.client.usable(), "no contact with the relay while Remote is off");
            off.client.stop();
        }
    }

    static void endToEnd(String base, Crypto c) throws Exception {
        Device stranger = new Device("stranger", new Crypto(Crypto.derive(Crypto.generateLong())));
        stranger.start(base);
        await(() -> stranger.status.contains("No active Remote subscription"), "a group without a subscription is refused");
        check(!stranger.client.usable(), "and stops being used");
        stranger.client.stop();

        Device a = new Device("alice", c), b = new Device("bob", c);
        a.license = new JSONObject().put("kind", "dodo").put("key", "REMOTE-TEST-KEY");
        a.start(base);
        await(() -> a.status.equals("Connected"), "subscriber connects");
        b.start(base);
        await(() -> a.online.containsKey(b.id) && b.online.containsKey(a.id), "both see each other (b has no license of its own)");

        byte[] text = "hello over the relay".getBytes(StandardCharsets.UTF_8);
        JSONObject h = new JSONObject().put("type", "clip").put("from", b.id).put("fromName", "bob").put("mime", "text/plain");
        check(b.client.send(a.id, "Clipboard", h, new ByteArrayInputStream(text), text.length, null), "inline item is acked");
        check(a.received.size() == 1 && Arrays.equals(a.received.get(0), text), "and arrived intact");

        byte[] file = Crypto.random(3 * 1024 * 1024 + 123);
        h = new JSONObject().put("type", "file").put("from", a.id).put("fromName", "alice").put("name", "big.bin");
        check(!a.client.send(b.id, "big.bin for bob", h, new ByteArrayInputStream(file), file.length, null), "big file is queued as a blob");
        await(() -> b.received.size() == 1 && Arrays.equals(b.received.get(0), file), "blob arrives intact");
        await(() -> a.log.contains("big.bin for bob arrived"), "sender gets the blob's ack");

        b.client.stop();
        await(() -> !a.online.containsKey(b.id), "leaving is noticed");
        h = new JSONObject().put("type", "clip").put("from", a.id).put("fromName", "alice").put("mime", "text/plain");
        check(!a.client.send(b.id, "Clipboard for bob", h, new ByteArrayInputStream(text), text.length, null), "offline device: queued");
        b.start(base);
        await(() -> b.received.size() == 2 && Arrays.equals(b.received.get(1), text), "delivered when it returns");
        await(() -> a.log.contains("Clipboard for bob arrived"), "and acked");
        a.client.stop();
        b.client.stop();
    }

    public static void main(String[] args) {
        // client threads would keep a failed (or hung) run alive for ever
        Thread watchdog = new Thread(() -> {
            try { Thread.sleep(180_000); } catch (InterruptedException ignored) { }
            System.out.println("RELAY TESTS FAILED: timed out");
            System.exit(1);
        });
        watchdog.setDaemon(true);
        watchdog.start();
        try {
            unit(new Crypto(Crypto.derive("ABCDEFGHJKLMNPQRSTUVWXYZ2345")));
            // a new group each run: the dev relay keeps its state
            if (args.length > 0) endToEnd(args[0], new Crypto(Crypto.derive(Crypto.generateLong())));
        } catch (Throwable e) {
            e.printStackTrace(System.out);
            System.out.println("RELAY TESTS FAILED");
            System.exit(1);
        }
        System.out.println("RELAY TESTS PASSED");
        System.exit(0);
    }
}

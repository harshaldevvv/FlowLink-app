package dev.harshal.flowlink;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Fake computers for emulator screenshots, speaking the app's own protocol code.
 * First: adb emu redir add udp:57820:47820 ; adb emu redir add tcp:57821:47821
 * Build: javac -d out android/src/dev/harshal/flowlink/{Proto,Crypto,Peer}.java tests/java/org/json/*.java this-file
 * Run:   java -cp out dev.harshal.flowlink.DemoPeer KEY hello                  (stays online; prints what it receives)
 *        java -cp out dev.harshal.flowlink.DemoPeer KEY clip "Name" "text"
 *        java -cp out dev.harshal.flowlink.DemoPeer KEY file "Name" file.ext sizeBytes
 */
public class DemoPeer {
    private static final String[][] DEVICES = {
            // id, name, platform, port this machine listens on
            {"demo-office", "Office PC", "windows", "57901"},
            {"demo-mac", "Studio MacBook", "mac", "57902"},
            {"demo-linux", "Living Room PC", "linux", "57903"},
    };

    public static void main(String[] args) throws Exception {
        Crypto c = new Crypto(Crypto.derive(args[0]));
        if (args[1].equals("hello")) {
            for (String[] d : DEVICES) listen(c, d);
            try (DatagramSocket udp = new DatagramSocket()) {
                while (true) {
                    for (String[] d : DEVICES) {
                        long ts = System.currentTimeMillis();
                        int port = Integer.parseInt(d[3]);
                        String sig = c.sign("hello|reply|" + d[0] + "|" + d[1] + "|" + d[2] + "|" + port + "|" + ts);
                        byte[] data = new JSONObject().put("app", "flowlink").put("v", 1).put("kind", "reply").put("id", d[0])
                                .put("name", d[1]).put("platform", d[2]).put("port", port).put("ts", ts)
                                .put("group", c.group).put("sig", sig).toString().getBytes(StandardCharsets.UTF_8);
                        udp.send(new DatagramPacket(data, data.length, InetAddress.getByName("127.0.0.1"), 57820));
                    }
                    Thread.sleep(5000);
                }
            }
        }
        String[] from = null;
        for (String[] d : DEVICES) if (d[1].equals(args[2])) from = d;
        if (from == null) throw new IllegalArgumentException("unknown device " + args[2]);
        Peer phone = new Peer();
        phone.ip = "127.0.0.1";
        phone.port = 57821;
        phone.name = "phone";
        boolean clip = args[1].equals("clip");
        byte[] data = clip ? args[3].getBytes(StandardCharsets.UTF_8) : new byte[Integer.parseInt(args[4])];
        JSONObject h = new JSONObject().put("type", args[1]).put("from", from[0]).put("fromName", from[1]);
        if (clip) h.put("mime", "text/plain");
        else h.put("name", args[3]);
        Proto.send(c, phone, h, new ByteArrayInputStream(data), data.length, null);
        System.out.println("sent " + args[1] + " from " + from[1]);
    }

    private static void listen(Crypto c, String[] device) throws Exception {
        ServerSocket server = new ServerSocket(Integer.parseInt(device[3]), 4, InetAddress.getByName("127.0.0.1"));
        new Thread(() -> {
            while (true) {
                try (Socket s = server.accept()) {
                    ByteArrayOutputStream data = new ByteArrayOutputStream();
                    Proto.receive(c, s, new Proto.Sink() {
                        public OutputStream open(JSONObject h) { return data; }
                        public void commit(JSONObject h) {
                            System.out.println(device[1] + " received " + h.optString("type") + " " + h.optString("name")
                                    + " (" + data.size() + " bytes)"
                                    + (h.optString("type").equals("clip") ? ": " + new String(data.toByteArray(), StandardCharsets.UTF_8) : ""));
                        }
                        public void abort(JSONObject h) { }
                    }, null);
                    Thread.sleep(700); // the emulator's NAT can lose the ack byte if the socket closes at once
                } catch (Exception e) {
                    System.out.println(device[1] + ": " + e.getMessage());
                }
            }
        }).start();
    }
}

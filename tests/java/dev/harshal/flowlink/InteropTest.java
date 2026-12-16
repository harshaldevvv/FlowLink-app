package dev.harshal.flowlink;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;

/** Drives the phone's transfer code from the desktop test. Loopback only. */
public class InteropTest {
    public static void main(String[] args) throws Exception {
        String mode = args[0];
        Crypto c = new Crypto(Crypto.derive(args[1]));
        if (mode.equals("sign")) {
            System.out.println(c.group + " " + c.sign(args[2]));
        } else if (mode.equals("send")) {
            Peer p = new Peer();
            p.name = "desktop";
            p.ip = "127.0.0.1";
            p.port = Integer.parseInt(args[2]);
            File f = new File(args[3]);
            JSONObject h = new JSONObject().put("type", "file").put("from", "phone-id").put("fromName", "Phone").put("name", f.getName());
            try (FileInputStream in = new FileInputStream(f)) {
                Proto.send(c, p, h, in, f.length(), null);
            }
        } else {
            try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                System.out.println(server.getLocalPort());
                System.out.flush();
                server.setSoTimeout(30000);
                try (Socket s = server.accept()) {
                    ByteArrayOutputStream data = new ByteArrayOutputStream();
                    Proto.receive(c, s, new Proto.Sink() {
                        public OutputStream open(JSONObject h) { return data; }
                        public void commit(JSONObject h) throws Exception {
                            Files.write(new File(args[2]).toPath(), data.toByteArray());
                        }
                        public void abort(JSONObject h) { }
                    }, null);
                }
            }
        }
    }
}

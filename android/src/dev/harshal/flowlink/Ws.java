package dev.harshal.flowlink;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Locale;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * The small part of WebSocket (RFC 6455) the relay needs, so the app takes on no library. No extensions.
 * One thread calls read(); send and close are safe from any thread.
 */
final class Ws implements Closeable {
    private static final int MAX_MESSAGE = 4 << 20; // the relay's largest is about 1 MiB

    /** A whole message. closeCode is set (and data is null) when the server closed. */
    static final class Message {
        final byte[] data;
        final boolean text;
        final int closeCode;

        private Message(byte[] data, boolean text, int closeCode) {
            this.data = data;
            this.text = text;
            this.closeCode = closeCode;
        }
    }

    static final class Unauthorized extends IOException {
        Unauthorized() { super("Relay refused the token"); }
    }

    private final Socket socket;
    private final DataInputStream in;
    private final OutputStream out;

    /** base is https://host[:port] (http only in tests). readTimeoutMs: silence after which read() gives up. */
    Ws(String base, String path, String token, int readTimeoutMs) throws Exception {
        URI uri = URI.create(base);
        boolean tls = "https".equals(uri.getScheme());
        String host = uri.getHost();
        int port = uri.getPort() > 0 ? uri.getPort() : tls ? 443 : 80;
        Socket s = new Socket();
        boolean ok = false;
        try {
            s.connect(new InetSocketAddress(host, port), 20000);
            s.setSoTimeout(20000);
            if (tls) {
                SSLSocket secure = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(s, host, port, true);
                s = secure;
                SSLParameters p = secure.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS"); // a plain SSLSocket does not check the host name
                secure.setSSLParameters(p);
                secure.startHandshake();
            }
            socket = s;
            in = new DataInputStream(new BufferedInputStream(s.getInputStream(), 1 << 16));
            out = s.getOutputStream();
            String key = Base64.getEncoder().encodeToString(Crypto.random(16));
            out.write(("GET " + path + " HTTP/1.1\r\n"
                    + "Host: " + host + (uri.getPort() > 0 ? ":" + port : "") + "\r\n"
                    + "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n"
                    + "Authorization: Bearer " + token + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String status = line();
            if (status.startsWith("HTTP/1.1 401")) throw new Unauthorized();
            if (!status.startsWith("HTTP/1.1 101")) throw new IOException("Relay refused the connection: " + status);
            String expect = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                    .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
            boolean accepted = false;
            for (String header = line(); !header.isEmpty(); header = line()) {
                if (header.toLowerCase(Locale.ROOT).startsWith("sec-websocket-accept:"))
                    accepted = expect.equals(header.substring(header.indexOf(':') + 1).trim());
            }
            if (!accepted) throw new IOException("Not a WebSocket answer");
            s.setSoTimeout(readTimeoutMs);
            ok = true;
        } finally {
            if (!ok) s.close();
        }
    }

    private String line() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int c = in.read(); c != '\n'; c = in.read()) {
            if (c < 0 || sb.length() > 8192) throw new IOException("Bad answer from the relay");
            if (c != '\r') sb.append((char) c);
        }
        return sb.toString();
    }

    Message read() throws IOException {
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        int kind = 0;
        while (true) {
            int first = in.readUnsignedByte(), second = in.readUnsignedByte();
            int opcode = first & 15;
            boolean fin = (first & 128) != 0;
            if ((first & 0x70) != 0 || (second & 128) != 0) throw new IOException("Bad frame");
            long length = second & 127;
            if (length == 126) length = in.readUnsignedShort();
            else if (length == 127) length = in.readLong();
            if (length < 0 || length > MAX_MESSAGE - message.size()) throw new IOException("Frame too large");
            byte[] data = new byte[(int) length];
            in.readFully(data);
            if (opcode >= 8) { // control frames may sit between the fragments of a message
                if (!fin || length > 125) throw new IOException("Bad control frame");
                if (opcode == 8) {
                    int code = length >= 2 ? (data[0] & 255) << 8 | data[1] & 255 : 1005;
                    return new Message(null, false, code);
                }
                if (opcode == 9) frame(10, data);
                continue;
            }
            if (opcode == 0 ? kind == 0 : kind != 0 || opcode > 2) throw new IOException("Bad fragment");
            if (opcode != 0) kind = opcode;
            message.write(data, 0, data.length);
            if (fin) return new Message(message.toByteArray(), kind == 1, 0);
        }
    }

    void sendText(String text) throws IOException {
        frame(1, text.getBytes(StandardCharsets.UTF_8));
    }

    void send(byte[] data) throws IOException {
        frame(2, data);
    }

    private synchronized void frame(int opcode, byte[] data) throws IOException {
        int n = data.length;
        int head = n < 126 ? 2 : n < 65536 ? 4 : 10;
        byte[] f = new byte[head + 4 + n];
        f[0] = (byte) (128 | opcode);
        if (n < 126) {
            f[1] = (byte) (128 | n);
        } else if (n < 65536) {
            f[1] = (byte) (128 | 126);
            f[2] = (byte) (n >> 8);
            f[3] = (byte) n;
        } else {
            f[1] = (byte) (128 | 127);
            for (int i = 0; i < 8; i++) f[2 + i] = (byte) ((long) n >> (56 - 8 * i));
        }
        byte[] mask = Crypto.random(4);
        System.arraycopy(mask, 0, f, head, 4);
        for (int i = 0; i < n; i++) f[head + 4 + i] = (byte) (data[i] ^ mask[i & 3]);
        out.write(f);
        out.flush();
    }

    /** Drops the connection at once, which also ends a blocked read(). */
    @Override public void close() {
        try { socket.close(); } catch (IOException ignored) { }
    }
}

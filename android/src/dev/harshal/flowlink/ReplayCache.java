package dev.harshal.flowlink;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * The ivs of accepted items, kept until they are too old to be accepted again, so that nothing that
 * stores or forwards a sealed item can deliver it twice. Survives restarts. One "iv expiry" per line.
 */
final class ReplayCache {
    private final File file;
    private final Map<String, Long> seen = new HashMap<>();
    private final Set<String> busy = new HashSet<>();

    ReplayCache(File file) {
        this.file = file;
        long now = System.currentTimeMillis();
        int dropped = 0;
        try (BufferedReader in = new BufferedReader(new InputStreamReader(new FileInputStream(file), StandardCharsets.US_ASCII))) {
            String line;
            while ((line = in.readLine()) != null) {
                int space = line.indexOf(' ');
                try {
                    long expiry = Long.parseLong(line.substring(space + 1));
                    if (space == 32 && expiry > now) seen.put(line.substring(0, space), expiry);
                    else dropped++;
                } catch (RuntimeException e) { // half-written last line
                    dropped++;
                }
            }
        } catch (IOException ignored) { } // first run
        if (dropped > 0) rewrite();
    }

    /** False if this iv was accepted before or is being received right now. Follow a true with settle(). */
    synchronized boolean claim(String iv) {
        Long expiry = seen.get(iv);
        if (expiry != null && expiry > System.currentTimeMillis()) return false;
        return busy.add(iv);
    }

    synchronized void settle(String iv, boolean accepted, long expiry) {
        busy.remove(iv);
        if (!accepted) return;
        seen.put(iv, expiry);
        try (Writer out = new OutputStreamWriter(new FileOutputStream(file, true), StandardCharsets.US_ASCII)) {
            out.write(iv + " " + expiry + "\n");
        } catch (IOException ignored) { } // still remembered until the process ends
    }

    private void rewrite() {
        File next = new File(file.getPath() + ".new");
        try (Writer out = new OutputStreamWriter(new FileOutputStream(next), StandardCharsets.US_ASCII)) {
            for (Map.Entry<String, Long> e : seen.entrySet()) out.write(e.getKey() + " " + e.getValue() + "\n");
        } catch (IOException e) {
            return;
        }
        if (!next.renameTo(file) && file.delete()) next.renameTo(file);
    }
}

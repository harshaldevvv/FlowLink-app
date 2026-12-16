package dev.harshal.flowlink;

import org.json.JSONException;
import org.json.JSONObject;

final class Peer {
    String id, name, platform, ip;
    int port = Proto.TCP_PORT;
    volatile long lastSeen, lanSeen;
    /** Reachable through FlowLink Remote. */
    volatile boolean remote;

    boolean online() {
        return lan() || remote;
    }

    /** Heard directly in the last 30 s. */
    boolean lan() {
        return System.currentTimeMillis() - lastSeen < 30000;
    }

    /** 100.64.0.0/10, the range Tailscale hands out. */
    static boolean isTailscale(String ip) {
        if (ip == null || !ip.startsWith("100.")) return false;
        int dot = ip.indexOf('.', 4);
        if (dot < 0) return false;
        try {
            int second = Integer.parseInt(ip.substring(4, dot));
            return second >= 64 && second <= 127;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    boolean isPhone() {
        return "android".equals(platform);
    }

    JSONObject toJson() throws JSONException {
        return new JSONObject().put("id", id).put("name", name).put("platform", platform).put("ip", ip).put("port", port);
    }

    static Peer fromJson(JSONObject o) {
        Peer p = new Peer();
        p.id = o.optString("id");
        p.name = o.optString("name");
        p.platform = o.optString("platform");
        p.ip = o.optString("ip");
        p.port = o.optInt("port", Proto.TCP_PORT);
        return p;
    }
}

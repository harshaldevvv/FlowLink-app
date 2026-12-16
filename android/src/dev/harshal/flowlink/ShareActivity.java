package dev.harshal.flowlink;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Target of Share → FlowLink and of the text-selection menu. */
public class ShareActivity extends Activity {
    interface PeerChosen { void chosen(Peer p); }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Hub hub = Hub.get(this);
        if (hub.crypto() == null) {
            hub.toast("Open FlowLink and set your sync key first");
            startActivity(new Intent(this, MainActivity.class));
            finish();
            return;
        }
        if (!Gate.canSend(this)) {
            Gate.blocked(hub);
            finish();
            return;
        }
        SyncService.start(this);
        Analytics.feature(this, "share_sheet");
        Intent in = getIntent();
        String action = in.getAction();

        if (Intent.ACTION_PROCESS_TEXT.equals(action)) {
            CharSequence t = in.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT);
            sendText(hub, t);
            return;
        }

        ArrayList<Uri> uris = new ArrayList<>();
        if (Intent.ACTION_SEND.equals(action)) {
            Uri u = in.getParcelableExtra(Intent.EXTRA_STREAM);
            if (u != null) uris.add(u);
        } else if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
            ArrayList<Uri> list = in.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
            if (list != null) uris.addAll(list);
        }
        int offered = uris.size();
        uris.removeIf(u -> u == null || !Hub.foreign(this, u));
        if (uris.size() < offered) {
            int skipped = offered - uris.size();
            hub.toast("Skipped " + skipped + (skipped == 1 ? " item" : " items") + " FlowLink cannot send");
            if (uris.isEmpty()) { finish(); return; }
        }
        if (uris.isEmpty()) {
            sendText(hub, in.getCharSequenceExtra(Intent.EXTRA_TEXT));
            return;
        }
        choosePeer(this, "Send " + (uris.size() == 1 ? "file" : uris.size() + " files") + " to",
                p -> { startSend(this, uris, p.id); finish(); }, this::finish);
    }

    private void sendText(Hub hub, CharSequence t) {
        if (t == null || t.length() == 0) { finish(); return; }
        List<Peer> online = hub.onlinePeers();
        if (online.isEmpty()) {
            hub.toast("No devices online");
            finish();
            return;
        }
        byte[] data = t.toString().getBytes(StandardCharsets.UTF_8);
        hub.lastClipHash = Crypto.sha256(data);
        hub.sendClip("text/plain", data, online,
                n -> hub.toast(n > 0 ? "Sent to " + n + (n == 1 ? " device's" : " devices'") + " clipboard" : "Could not reach your devices"));
        finish();
    }

    /** Picks a device: skips the dialog when exactly one is online. */
    static void choosePeer(Activity a, String title, PeerChosen then, Runnable cancelled) {
        Hub hub = Hub.get(a);
        List<Peer> online = hub.onlinePeers();
        if (online.size() == 1) { then.chosen(online.get(0)); return; }
        List<Peer> all = hub.peers();
        if (all.isEmpty()) {
            hub.toast("No devices yet — set up FlowLink on your PC with the same key");
            if (cancelled != null) cancelled.run();
            return;
        }
        String[] names = new String[all.size()];
        for (int i = 0; i < all.size(); i++)
            names[i] = (all.get(i).online() ? "● " : "○ ") + all.get(i).name + (all.get(i).online() ? "" : "  (offline)");
        new AlertDialog.Builder(a).setTitle(title)
                .setItems(names, (d, w) -> then.chosen(all.get(w)))
                .setOnCancelListener(d -> { if (cancelled != null) cancelled.run(); })
                .show();
    }

    /** Hands the URIs (and our read permission on them) to the service, which outlives this screen. */
    static void startSend(Context c, List<Uri> uris, String peerId) {
        Intent i = new Intent(c, SyncService.class).setAction(SyncService.ACTION_SEND_URIS)
                .putExtra(SyncService.EXTRA_PEER, peerId)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        ClipData cd = null;
        for (Uri u : uris) {
            if (cd == null) cd = ClipData.newRawUri("files", u);
            else cd.addItem(new ClipData.Item(u));
        }
        i.setClipData(cd);
        c.startForegroundService(i);
    }
}

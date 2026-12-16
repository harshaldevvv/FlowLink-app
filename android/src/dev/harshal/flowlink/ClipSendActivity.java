package dev.harshal.flowlink;

import android.app.Activity;
import android.os.Bundle;

/**
 * Invisible screen used by the notification button and the Quick Settings tile.
 * Android 10+ only lets the focused app read the clipboard, so we briefly take focus, read, send, and close.
 */
public class ClipSendActivity extends Activity {
    static final String FROM_NOTIFICATION = "fromNotification";
    private boolean done;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Hub hub = Hub.get(this);
        if (!Gate.canSend(this)) {
            done = true;
            Gate.blocked(hub);
            finish();
            return;
        }
        if (getIntent().getBooleanExtra(FROM_NOTIFICATION, false)) Analytics.feature(this, "notification_send");
        SyncService.start(this);
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (!hasFocus || done) return;
        done = true;
        Hub.get(this).sendClipboardNow(this, false);
        finish();
        overridePendingTransition(0, 0);
    }
}

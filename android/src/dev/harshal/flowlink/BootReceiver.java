package dev.harshal.flowlink;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        Hub hub = Hub.get(c);
        if (hub.startOnBoot() && hub.flag("enabled", true) && hub.crypto() != null && Gate.canSend(c)) {
            try { SyncService.start(c); }
            catch (IllegalStateException e) { hub.log("Android did not allow the background start: " + e.getMessage()); }
        }
    }
}

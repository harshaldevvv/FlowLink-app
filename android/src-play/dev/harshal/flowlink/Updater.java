package dev.harshal.flowlink;

import android.app.Activity;
import android.content.Context;
import android.view.View;

/** Google Play build: updates come exclusively from Google Play. */
final class Updater {
    private Updater() { }

    interface Callback {
        void done(boolean updateAvailable, String error);
    }

    static boolean supported() {
        return false;
    }

    static void checkIfDue(Context c, boolean force, Callback cb) { }

    static View banner(Activity a) {
        return null;
    }

    static void snooze(Context c) { }
}

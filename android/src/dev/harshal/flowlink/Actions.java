package dev.harshal.flowlink;

import android.widget.TextView;
import android.widget.Switch;
import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.app.NotificationManager;
import android.app.StatusBarManager;
import android.appwidget.AppWidgetManager;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.InputType;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Collections;

/** Dialogs and system screens shared by the app's pages. */
final class Actions {
    private Actions() { }

    static final String PRIVACY_URL = "https://flowlink.harshal.dev/privacy";

    /** Shown at first run and next to the switch in Settings. */
    static final String CONSENT_TEXT = "Share usage data (screens, features, errors) to help improve FlowLink. " +
            "Never your clipboard or files.";
    /** The full list of what is collected lives in the privacy policy, not in the apps. */
    static final String ANALYTICS_URL = "https://flowlink.harshal.dev/privacy#analytics";

    /** Buttons that ask Android to add the Quick Settings tile (13+) and the home screen widget. */
    static void quickSendButtons(Activity a, LinearLayout box) {
        tileButton(a, box);
        widgetButton(a, box);
    }

    static void tileButton(Activity a, LinearLayout box) {
        if (Build.VERSION.SDK_INT >= 33)
            box.addView(Ui.button(a, "Add Quick Settings tile", Ui.SOFT, v -> addTile(a)), Ui.wrap(a, 10));
    }

    static void widgetButton(Activity a, LinearLayout box) {
        AppWidgetManager widgets = a.getSystemService(AppWidgetManager.class);
        if (widgets != null && widgets.isRequestPinAppWidgetSupported())
            box.addView(Ui.button(a, "Add home screen widget", Ui.SOFT,
                    v -> widgets.requestPinAppWidget(new ComponentName(a, ClipWidget.class), null, null)), Ui.wrap(a, 10));
    }

    @android.annotation.TargetApi(33)
    private static void addTile(Activity a) {
        a.getSystemService(StatusBarManager.class).requestAddTileService(new ComponentName(a, ClipTile.class),
                "Send clipboard", Icon.createWithResource(a, R.drawable.ic_stat_flowlink), a.getMainExecutor(), result -> {
                    if (result == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED)
                        Hub.get(a).toast("The tile is already in Quick Settings");
                });
    }

    static EditText keyField(Activity a) {
        EditText e = Ui.field(a, "XXXX-XXXX-XXXX");
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        e.setTypeface(Typeface.MONOSPACE);
        e.setTextSize(20);
        e.setContentDescription("Sync key");
        return e;
    }

    /** Stores the key off the main thread; returns false (and says why) if it is too short. */
    static boolean saveKey(Hub hub, String key, Runnable saved) {
        String k = key.trim().toUpperCase();
        if (Crypto.normalize(k).length() < 8) {
            hub.toast("Use at least 8 letters or digits");
            return false;
        }
        hub.pool.execute(() -> {
            try {
                hub.setKey(k);
                if (saved != null) hub.main.post(saved);
            } catch (Exception ex) {
                hub.toast("Could not set key: " + ex.getMessage());
            }
        });
        return true;
    }

    static void changeKey(Activity a) {
        Hub hub = Hub.get(a);
        EditText e = keyField(a);
        e.setText(hub.key());
        new AlertDialog.Builder(a)
                .setTitle("Change sync key")
                .setMessage("Every device must use the same key.")
                .setView(padded(a, e))
                .setPositiveButton("Save", (d, w) -> { if (!saveKey(hub, e.getText().toString(), null)) changeKey(a); })
                .setNeutralButton("New key", (d, w) -> saveKey(hub, Gate.newKey(a), null))
                .setNegativeButton("Cancel", null).show();
    }

    static void rename(Activity a) {
        Hub hub = Hub.get(a);
        EditText e = Ui.field(a, "Name");
        e.setText(hub.name());
        new AlertDialog.Builder(a).setTitle("Name of this phone").setView(padded(a, e))
                .setPositiveButton("Save", (d, w) -> {
                    String n = e.getText().toString().trim();
                    if (!n.isEmpty()) { hub.setName(n); hub.changed(); }
                })
                .setNegativeButton("Cancel", null).show();
    }

    static void addByIp(Activity a) {
        Hub hub = Hub.get(a);
        EditText e = Ui.field(a, "192.168.1.20");
        new AlertDialog.Builder(a).setTitle("Add device by IP")
                .setMessage("Use the IP address shown in FlowLink on the other device. Works over Tailscale too.")
                .setView(padded(a, e))
                .setPositiveButton("Connect", (d, w) -> {
                    String ip = e.getText().toString().trim();
                    if (!ip.isEmpty()) { SyncService.probe(ip); hub.log("Looking for FlowLink at " + ip + "…"); }
                })
                .setNegativeButton("Cancel", null).show();
    }

    // Opens the system list instead of asking for the exemption directly: Google Play restricts that permission.
    static void askBattery(Activity a) {
        new AlertDialog.Builder(a).setTitle("Keep FlowLink running")
                .setMessage("Open FlowLink's app info, tap Battery, then choose Unrestricted (or Don't optimize). " +
                        "This stops Android from pausing the connection to your devices.")
                .setPositiveButton("Open app info", (d, w) -> a.startActivity(
                        new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + a.getPackageName()))))
                .setNeutralButton("Optimization list", (d, w) -> {
                    try {
                        a.startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                    } catch (ActivityNotFoundException e) {
                        a.startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + a.getPackageName())));
                    }
                })
                .setNegativeButton("Cancel", null).show();
    }

    /** Asks for the Android 13+ permission; once Android stops showing its prompt, opens the app's settings. */
    static void askNotifications(Activity a) {
        Hub hub = Hub.get(a);
        String perm = Manifest.permission.POST_NOTIFICATIONS;
        if (Build.VERSION.SDK_INT >= 33 && (!hub.flag("askedNotif", false) || a.shouldShowRequestPermissionRationale(perm))) {
            hub.setFlag("askedNotif", true);
            a.requestPermissions(new String[]{perm}, 1);
        } else {
            a.startActivity(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, a.getPackageName()));
        }
    }

    static boolean batteryUnrestricted(Activity a) {
        return a.getSystemService(PowerManager.class).isIgnoringBatteryOptimizations(a.getPackageName());
    }

    /** 0 = allowed in the background, 1 = background use restricted, 2 = optimized (Android may pause us). */
    static int batteryState(Activity a) {
        if (batteryUnrestricted(a)) return 0;
        if (Build.VERSION.SDK_INT >= 28 && a.getSystemService(ActivityManager.class).isBackgroundRestricted()) return 1;
        return 2;
    }

    static boolean notificationsAllowed(Activity a) {
        return a.getSystemService(NotificationManager.class).areNotificationsEnabled();
    }

    static void openUrl(Activity a, String url) {
        try {
            a.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (ActivityNotFoundException e) {
            Hub.get(a).toast(url);
        }
    }

    static LinearLayout padded(Activity a, View v) {
        LinearLayout wrap = new LinearLayout(a);
        wrap.setPadding(Ui.dp(a, 22), Ui.dp(a, 10), Ui.dp(a, 22), 0);
        wrap.addView(v, new LinearLayout.LayoutParams(-1, -2));
        return wrap;
    }

    static String localIp() {
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (InetAddress i : Collections.list(ni.getInetAddresses()))
                    if (i instanceof Inet4Address && !i.isLinkLocalAddress()) return i.getHostAddress();
            }
        } catch (Exception ignored) { }
        return "no network";
    }

    /** Remote only works with a long key; offers to make one. */
    static View longKeyButton(Activity a) {
        Hub hub = Hub.get(a);
        return Ui.button(a, "Upgrade key for Remote", Ui.QUIET, v -> new AlertDialog.Builder(a)
                .setTitle("Upgrade your key?")
                .setMessage("Remote needs a stronger key. FlowLink makes it now. Your other devices need the new key once; until then they stop syncing with this phone.")
                .setPositiveButton("Upgrade", (d, w) -> saveKey(hub, Crypto.generateLong(), a::recreate))
                .setNegativeButton("Cancel", null).show());
    }

    /** Optional account: sign in or create one (email + password, or Google). done runs on the main thread once signed in. */
    static void signIn(Activity a, Runnable done) {
        AccountUi.form(a, false, "", done);
    }

    /** "Use FlowLink Remote" with its connection status. Needs a long key. */
    static void remoteSwitch(Activity a, LinearLayout card) {
        Hub hub = Hub.get(a);
        Switch use = new Switch(a);
        use.setText("Use FlowLink Remote");
        use.setTextColor(a.getColor(R.color.text));
        use.setMinHeight(Ui.dp(a, 48));
        use.setEnabled(hub.longCrypto() != null);
        use.setChecked(hub.longCrypto() != null && hub.useRemote());
        use.setOnCheckedChangeListener((v, on) -> {
            hub.setFlag("useRemote", on);
            hub.remoteChanged();
        });
        card.addView(use, Ui.below(a, 8));
        TextView status = Ui.body(a, "");
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        card.addView(status);
        Runnable show = () -> {
            String blocked = hub.remoteBlocked();
            status.setText(hub.longCrypto() == null ? "Upgrade your key to use Remote."
                    : blocked != null ? blocked : !hub.useRemote() ? "" : hub.relayStatus);
        };
        card.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
            @Override public void onViewAttachedToWindow(View v) {
                hub.addListener(show);
                show.run();
            }

            @Override public void onViewDetachedFromWindow(View v) { hub.removeListener(show); }
        });
    }

    /** The paywall's third way in: the QR code on a computer that already has FlowLink. */
    static android.view.View scanCard(Activity a) {
        android.widget.LinearLayout card = Ui.card(a);
        card.addView(Ui.title(a, "Scan from your computer"));
        card.addView(Ui.body(a, "Open Add a phone on your computer and point your camera at the code."), Ui.below(a, 4));
        return card;
    }
}

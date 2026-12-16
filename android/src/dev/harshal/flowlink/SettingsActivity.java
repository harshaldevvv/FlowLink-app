package dev.harshal.flowlink;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

public class SettingsActivity extends Activity {
    private Hub hub;
    private TextView keyText, nameText, notifText, batteryText, usageId, updateText;
    private boolean paidShown;
    private Button notifBtn, batteryBtn, updateBtn;
    private LinearLayout extra, updateBanner, account;
    private String accountShown;
    private final Runnable refresh = this::refresh;

    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(Ui.themed(base));
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        hub = Hub.get(this);
        Analytics.screen(this, "settings");
        LinearLayout root = Ui.page(this, 600);

        LinearLayout header = Ui.row(this);
        header.addView(Ui.iconButton(this, R.drawable.ic_back, "Back", R.color.text, 0, v -> finish()));
        TextView title = Ui.text(this, "Settings", 22, Ui.heavy(this), R.color.text);
        title.setPadding(Ui.dp(this, 6), 0, 0, 0);
        title.setAccessibilityHeading(true);
        header.addView(title);
        root.addView(header);

        LinearLayout key = Ui.card(this);
        key.setVisibility(View.GONE);
        key.addView(Ui.title(this, "Sync key"));
        keyText = Ui.text(this, "", 22, Typeface.MONOSPACE, R.color.text);
        keyText.setTextIsSelectable(true);
        key.addView(keyText, Ui.below(this, 12));
        LinearLayout keyButtons = Ui.row(this);
        keyButtons.addView(Ui.button(this, "Copy", Ui.SOFT, v -> copyKey()));
        keyButtons.addView(Ui.button(this, "Change key", Ui.QUIET, v -> Actions.changeKey(this)));
        key.addView(keyButtons, Ui.below(this, 10));
        root.addView(key, Ui.below(this, 14));
        root.addView(Ui.button(this, "Advanced", Ui.QUIET, v -> {
            boolean show = key.getVisibility() != View.VISIBLE;
            key.setVisibility(show ? View.VISIBLE : View.GONE);
            ((Button) v).setText(show ? "Hide advanced" : "Advanced");
        }), Ui.wrap(this, 4));

        account = Ui.column(this);
        root.addView(account);

        extra = Ui.column(this);
        root.addView(extra);

        LinearLayout sync = Ui.card(this);
        sync.addView(Ui.title(this, "Sync"));
        sync.addView(toggle("Put clipboard from other devices on this phone", "autoReceive"));
        sync.addView(toggle("Automatically send what I copy", "autoSend"));
        sync.addView(Ui.body(this, "Android only lets the app on screen read the clipboard."), Ui.below(this, 2));
        sync.addView(toggle("Start when the phone turns on", "boot"));
        root.addView(sync, Ui.below(this, 12));

        LinearLayout quick = Ui.card(this);
        quick.addView(Ui.title(this, "Quick send"));
        quick.addView(Ui.body(this, "After copying, send it with one tap."), Ui.below(this, 4));
        Switch pin = styled("Keep the notification pinned", hub.flag("pinNotification", false));
        pin.setOnCheckedChangeListener((b, on) -> {
            hub.setFlag("pinNotification", on);
            if (hub.flag("enabled", true) && Gate.canSend(this)) SyncService.repost(this);
        });
        quick.addView(pin);
        quick.addView(Ui.button(this, "Notification settings", Ui.QUIET, v -> startActivity(
                new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                        .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, getPackageName()))), Ui.wrap(this, 6));

        Actions.tileButton(this, quick);

        Actions.widgetButton(this, quick);
        root.addView(quick, Ui.below(this, 12));

        LinearLayout look = Ui.card(this);
        look.addView(Ui.title(this, "Appearance"));
        Switch dark = styled("Dark mode", Ui.isDark(this));
        dark.setOnCheckedChangeListener((b, on) -> Ui.setDark(this, on));
        look.addView(dark);
        root.addView(look, Ui.below(this, 12));

        LinearLayout device = Ui.card(this);
        device.addView(Ui.title(this, "This phone"));
        nameText = Ui.body(this, "");
        device.addView(nameText, Ui.below(this, 4));
        device.addView(Ui.button(this, "Rename", Ui.SOFT, v -> Actions.rename(this)), Ui.wrap(this, 10));
        root.addView(device, Ui.below(this, 12));

        if (Updater.supported()) {
            LinearLayout updates = Ui.card(this);
            updates.addView(Ui.title(this, "Updates: FlowLink " + version()));
            updateText = Ui.body(this, "");
            updateText.setVisibility(View.GONE);
            updates.addView(updateText, Ui.below(this, 4));
            updateBanner = Ui.column(this);
            updates.addView(updateBanner);
            updateBtn = Ui.button(this, "Check for updates", Ui.SOFT, v -> checkUpdates());
            updates.addView(updateBtn, Ui.wrap(this, 10));
            root.addView(updates, Ui.below(this, 12));
        }

        LinearLayout perms = Ui.card(this);
        perms.addView(Ui.title(this, "Permissions"));
        notifText = Ui.body(this, "");
        perms.addView(notifText, Ui.below(this, 8));
        notifBtn = Ui.button(this, "Allow notifications", Ui.SOFT, v -> Actions.askNotifications(this));
        perms.addView(notifBtn, Ui.wrap(this, 8));
        batteryText = Ui.body(this, "");
        perms.addView(batteryText, Ui.below(this, 14));
        batteryBtn = Ui.button(this, "Battery settings", Ui.SOFT, v -> Actions.askBattery(this));
        perms.addView(batteryBtn, Ui.wrap(this, 8));
        root.addView(perms, Ui.below(this, 12));


        LinearLayout usage = Ui.card(this);
        usage.addView(Ui.title(this, "Usage data"));
        Switch share = styled("Share usage data with harshal.dev", Analytics.enabled(this));
        share.setOnCheckedChangeListener((b, on) -> {
            if (on) Analytics.accept(this, "settings");
            else Analytics.decline(this, "settings");
            showUsageId();
        });
        usage.addView(share);
        usage.addView(Ui.body(this, Actions.CONSENT_TEXT), Ui.below(this, 4));
        usage.addView(Ui.button(this, "What is collected", Ui.QUIET, v -> Actions.openUrl(this, Actions.ANALYTICS_URL)), Ui.wrap(this, 4));
        usageId = Ui.body(this, "");
        usageId.setTextIsSelectable(true);
        usage.addView(usageId, Ui.below(this, 8));
        showUsageId();
        root.addView(usage, Ui.below(this, 12));

        root.addView(Ui.button(this, "Privacy policy", Ui.QUIET, v -> Actions.openUrl(this, Actions.PRIVACY_URL)), Ui.wrap(this, 12));
        TextView about = Ui.body(this, "FlowLink " + version());
        about.setTextSize(12);
        root.addView(about, Ui.below(this, 8));
        root.addView(Ui.body(this, "Made with love \u2764\uFE0F by Harshal"), Ui.below(this, 12));
        root.addView(Ui.button(this, "harshal.dev", Ui.QUIET, v -> Actions.openUrl(this, "https://harshal.dev")), Ui.wrap(this, 4));
    }

    private void checkUpdates() {
        if (!Updater.supported()) return;
        updateBtn.setEnabled(false);
        updateBtn.setText("Checking…");
        updateText.setText("Checking for updates…");
        updateText.setVisibility(View.VISIBLE);
        Updater.checkIfDue(this, true, (newer, err) -> {
            if (isFinishing()) return;
            updateBtn.setEnabled(true);
            updateBtn.setText("Check for updates");
            if (err != null) {
                updateText.setText(err);
                updateText.setVisibility(View.VISIBLE);
            } else if (newer) {
                updateText.setVisibility(View.GONE);
            } else {
                updateText.setText("You're up to date.");
                updateText.setVisibility(View.VISIBLE);
            }
            refresh();
        });
    }

    private String version() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception e) {
            return "";
        }
    }

    private void showUsageId() {
        String id = Analytics.installId(this); // empty unless sharing is on
        usageId.setText("Your analytics ID: " + id + " (quote it to get or delete your data)");
        usageId.setVisibility(id.isEmpty() ? View.GONE : View.VISIBLE);
    }

    /** The optional account: sign in or create one when signed out; email, password, devices and sign-out when in. */
    private View accountCard(String email) {
        LinearLayout card = Ui.card(this);
        card.addView(Ui.title(this, "Account"));
        if (email.isEmpty()) {
            card.addView(Ui.body(this, "Optional. For Remote and new devices."), Ui.below(this, 4));
            card.addView(Ui.button(this, "Sign in", Ui.SOFT, v -> AccountUi.form(this, false, "", null)), Ui.wrap(this, 10));
            card.addView(Ui.button(this, "Create account", Ui.QUIET, v -> AccountUi.form(this, true, "", null)), Ui.wrap(this, 6));
            card.addView(Ui.button(this, "Continue with Google", Ui.QUIET, v -> AccountUi.google(this, null)), Ui.wrap(this, 6));
        } else {
            card.addView(Ui.body(this, "Signed in as " + email), Ui.below(this, 4));
            card.addView(Ui.button(this, Account.hasPassword(this) ? "Change password" : "Set a password", Ui.SOFT,
                    v -> AccountUi.changePassword(this)), Ui.wrap(this, 10));
            card.addView(Ui.button(this, "Devices", Ui.SOFT, v -> AccountUi.devices(this)), Ui.wrap(this, 6));
            card.addView(Ui.button(this, "Sign out", Ui.QUIET, v -> hub.pool.execute(() -> Account.signOutAndRevoke(this))),
                    Ui.wrap(this, 6));
            card.addView(Ui.button(this, "Sign out everywhere", Ui.QUIET, v -> AccountUi.signOutEverywhere(this)), Ui.wrap(this, 6));
            card.addView(Ui.button(this, "Delete account", Ui.QUIET, v -> AccountUi.delete(this)), Ui.wrap(this, 6));
        }
        return card;
    }

    private TextView subtitle(String label) {
        TextView t = Ui.text(this, label, 16, Ui.bold(this), R.color.text);
        t.setAccessibilityHeading(true);
        return t;
    }

    private Switch toggle(String label, String key) {
        Switch s = styled(label, hub.flag(key, true));
        s.setOnCheckedChangeListener((b, v) -> hub.setFlag(key, v));
        return s;
    }

    private Switch styled(String label, boolean checked) {
        Switch s = new Switch(this);
        s.setText(label);
        s.setTextSize(15);
        s.setTypeface(Ui.medium(this));
        s.setTextColor(Ui.color(this, R.color.text));
        s.setMinHeight(Ui.dp(this, 52));
        s.setSwitchPadding(Ui.dp(this, 12));
        s.setChecked(checked);
        return s;
    }

    private void copyKey() {
        ClipData clip = ClipData.newPlainText("FlowLink sync key", hub.key());
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true); // keeps the key out of the clipboard preview
        clip.getDescription().setExtras(extras);
        getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        hub.toast("Sync key copied");
    }

    @Override
    protected void onResume() {
        super.onResume();
        hub.addListener(refresh);
        refresh();
    }

    @Override
    protected void onPause() {
        hub.removeListener(refresh);
        super.onPause();
    }

    @Override
    public void onRequestPermissionsResult(int req, String[] perms, int[] results) {
        refresh();
    }

    private void refresh() {
        keyText.setText(hub.key());
        nameText.setText(hub.name() + " · " + Actions.localIp());
        boolean notif = Actions.notificationsAllowed(this);
        notifText.setText(notif ? "✓ Notifications are on" : "Notifications are off: you will not see received files.");
        notifBtn.setVisibility(notif ? View.GONE : View.VISIBLE);
        int battery = Actions.batteryState(this);
        batteryText.setText(battery == 0 ? "✓ Allowed to run in the background"
                : battery == 1 ? "✗ Background use is restricted: FlowLink stops when the screen is off."
                : "Android may pause FlowLink in the background.");
        if (Updater.supported() && updateBanner != null) {
            updateBanner.removeAllViews();
            View ub = Updater.banner(this);
            if (ub != null) updateBanner.addView(ub, Ui.below(this, 8));
        }
        String who = Account.signedIn(this) ? Account.email(this) : "";
        if (!who.equals(accountShown)) {
            accountShown = who;
            account.removeAllViews();
            account.addView(accountCard(who), Ui.below(this, 12));
        }
        // Rebuilt only when it changes, so a half-typed license key is not lost.
        boolean paid = Gate.paid(this);
        if (paid != paidShown) extra.removeAllViews();
        paidShown = paid;
        if (extra.getChildCount() == 0) {
            View card = Gate.settingsCard(this, () -> { extra.removeAllViews(); refresh(); });
            if (card != null) extra.addView(card, Ui.below(this, 12));
        }
    }
}

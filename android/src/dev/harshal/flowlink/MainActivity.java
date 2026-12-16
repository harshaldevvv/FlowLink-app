package dev.harshal.flowlink;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

/** Home: sync status, the two send actions, devices and recent activity. */
public class MainActivity extends Activity {
    static final String ACTION_PICK_FILES = "dev.harshal.flowlink.PICK_FILES";
    private static final int REQ_FILES = 10;

    private Hub hub;
    private LinearLayout devices, logBox, extra;
    private TextView statusTitle, statusText;
    private View statusDot;
    private String pendingTarget; // peer id chosen before opening the file picker
    private final Runnable refresh = this::refresh;
    private ClipboardManager clipboard;
    private final ClipboardManager.OnPrimaryClipChangedListener clipListener = this::onClipChanged;
    private boolean resumed;
    private boolean builtAutoSend, builtDark;
    private final Runnable planChanged = () -> { if (resumed && !route()) refresh(); };

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(Ui.themed(base));
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        hub = Hub.get(this);
        builtDark = Ui.isDark(this);
        clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (route()) return;
        if (state != null) pendingTarget = state.getString("target");
        buildUi();
        SyncService.start(this);
        if (state == null) handleIntent(getIntent());
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putString("target", pendingTarget);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIntent(intent);
    }

    private void handleIntent(Intent i) {
        if (i != null && ACTION_PICK_FILES.equals(i.getAction())) pickFiles(null);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (isFinishing() || route() || devices == null) return;
        if (Updater.supported()) {
            Updater.checkIfDue(this, false, (newer, err) -> {
                if (!isFinishing() && extra != null) refresh();
            });
        }
        if (builtAutoSend != hub.autoSend()) { recreate(); return; } // Settings changed the Send clipboard text
        if (builtDark != Ui.isDark(Ui.themed(getApplicationContext()))) { recreate(); return; } // or Dark mode
        resumed = true;
        hub.addListener(refresh);
        clipboard.addPrimaryClipChangedListener(clipListener);
        refresh();
        Analytics.screen(this, "home");
        Gate.refresh(this, planChanged);
    }

    /** Leaves for the first-run steps, or for the paywall once the trial is over. True if it left. */
    private boolean route() {
        boolean setup = !Analytics.decided(this) || hub.key().isEmpty();
        if (!setup && Gate.canSend(this)) return false;
        Intent i = new Intent(this, OnboardingActivity.class);
        if (!setup) i.putExtra("paywall", "locked");
        startActivity(i);
        finish();
        return true;
    }

    @Override
    protected void onPause() {
        resumed = false;
        hub.removeListener(refresh);
        clipboard.removePrimaryClipChangedListener(clipListener);
        super.onPause();
    }

    private void onClipChanged() {
        if (!hub.autoSend() || System.currentTimeMillis() < hub.suppressUntil) return;
        hub.sendClipboardNow(this, true);
    }

    // ------------------------------------------------------------------ ui

    private boolean wide() {
        return getResources().getConfiguration().screenWidthDp >= 720;
    }

    private void buildUi() {
        builtAutoSend = hub.autoSend();
        LinearLayout root = Ui.page(this, wide() ? 960 : 600);

        LinearLayout header = Ui.row(this);
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        logo.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        header.addView(logo, new LinearLayout.LayoutParams(Ui.dp(this, 36), Ui.dp(this, 36)));
        TextView name = Ui.text(this, "FlowLink", 22, Ui.heavy(this), R.color.text);
        name.setLetterSpacing(-0.025f);
        name.setPadding(Ui.dp(this, 10), 0, 0, 0);
        name.setAccessibilityHeading(true);
        header.addView(name, new LinearLayout.LayoutParams(0, -2, 1));
        header.addView(Ui.iconButton(this, R.drawable.ic_settings, "Settings", R.color.text, 0,
                v -> startActivity(new Intent(this, SettingsActivity.class))));
        root.addView(header);

        // Tablets get two columns: actions and devices on the left, activity on the right.
        LinearLayout left = root, right = root;
        if (wide()) {
            LinearLayout cols = Ui.row(this);
            cols.setGravity(Gravity.TOP);
            cols.setBaselineAligned(false);
            left = Ui.column(this);
            right = Ui.column(this);
            cols.addView(left, new LinearLayout.LayoutParams(0, -2, 1));
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(0, -2, 1);
            rlp.setMarginStart(Ui.dp(this, 16));
            cols.addView(right, rlp);
            root.addView(cols);
        }

        left.addView(statusCard(), Ui.below(this, 14));

        LinearLayout actions = Ui.row(this);
        actions.setBaselineAligned(false);
        actions.addView(action(R.drawable.ic_clipboard, "Send clipboard", builtAutoSend ? "To every online device" : "Auto-send is off: tap to send what you copied", true,
                v -> {
                    Analytics.click(this, "send_clipboard", "home");
                    hub.sendClipboardNow(this, false);
                }), new LinearLayout.LayoutParams(0, -1, 1));
        LinearLayout.LayoutParams flp = new LinearLayout.LayoutParams(0, -1, 1);
        flp.setMarginStart(Ui.dp(this, 12));
        actions.addView(action(R.drawable.ic_files, "Send files", "Photos, videos, anything", false,
                v -> {
                    Analytics.click(this, "send_files", "home");
                    pickFiles(null);
                }), flp);
        left.addView(actions, Ui.below(this, 12));

        LinearLayout tutorial = Ui.column(this);
        left.addView(tutorial);
        Tutorial.attach(this, tutorial);
        extra = Ui.column(this);
        left.addView(extra);

        LinearLayout devCard = Ui.card(this);
        LinearLayout devHead = Ui.row(this);
        devHead.addView(Ui.title(this, "Your devices"), new LinearLayout.LayoutParams(0, -2, 1));
        devHead.addView(Ui.button(this, "Add by IP", Ui.QUIET, v -> Actions.addByIp(this)));
        devCard.addView(devHead);
        devices = Ui.column(this);
        devCard.addView(devices);
        left.addView(devCard, Ui.below(this, 12));

        LinearLayout logCard = Ui.card(this);
        logCard.addView(Ui.title(this, "Recent activity"));
        logBox = Ui.column(this);
        logCard.addView(logBox);
        right.addView(logCard, Ui.below(this, wide() ? 14 : 12));
    }

    private View statusCard() {
        LinearLayout hero = Ui.column(this);
        GradientDrawable bg = new GradientDrawable(GradientDrawable.Orientation.TL_BR, new int[]{0xFF4F6BFF, 0xFF2436C9});
        bg.setCornerRadius(Ui.dp(this, 24));
        hero.setBackground(bg);
        hero.setPadding(Ui.dp(this, 22), Ui.dp(this, 22), Ui.dp(this, 22), Ui.dp(this, 22));

        LinearLayout line = Ui.row(this);
        statusDot = new View(this);
        line.addView(statusDot, new LinearLayout.LayoutParams(Ui.dp(this, 12), Ui.dp(this, 12)));
        statusTitle = Ui.text(this, "", 24, Ui.heavy(this), R.color.on_primary);
        statusTitle.setLetterSpacing(-0.02f);
        statusTitle.setPadding(Ui.dp(this, 12), 0, 0, 0);
        statusTitle.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        line.addView(statusTitle);
        hero.addView(line);

        statusText = Ui.text(this, "", 14, Ui.medium(this), R.color.on_primary);
        statusText.setLineSpacing(0, 1.2f);
        hero.addView(statusText, Ui.below(this, 6));
        return hero;
    }

    private View action(int icon, String label, String sub, boolean primary, View.OnClickListener l) {
        LinearLayout b = Ui.column(this);
        b.setPadding(Ui.dp(this, 16), Ui.dp(this, 18), Ui.dp(this, 16), Ui.dp(this, 18));
        GradientDrawable bg = Ui.shape(this, Ui.color(this, primary ? R.color.primary : R.color.surface), 16);
        if (!primary) bg.setStroke(Ui.dp(this, 1), Ui.color(this, R.color.border));
        b.setBackground(Ui.ripple(this, bg, 16));
        b.addView(Ui.badge(this, icon, primary ? R.color.primary : R.color.link,
                primary ? R.color.on_primary : R.color.primary_soft, 44));
        b.addView(Ui.text(this, label, 16, Ui.bold(this), primary ? R.color.on_primary : R.color.text), Ui.below(this, 14));
        b.addView(Ui.text(this, sub, 12, Ui.medium(this), primary ? R.color.on_primary : R.color.text_muted), Ui.below(this, 2));
        b.setContentDescription(label + ". " + sub);
        b.setFocusable(true);
        b.setOnClickListener(l);
        b.setAccessibilityDelegate(new View.AccessibilityDelegate() {
            @Override
            public void onInitializeAccessibilityNodeInfo(View host, AccessibilityNodeInfo info) {
                super.onInitializeAccessibilityNodeInfo(host, info);
                info.setClassName("android.widget.Button");
            }
        });
        return b;
    }

    private void refresh() {
        List<Peer> all = hub.peers();
        int online = 0;
        for (Peer p : all) if (p.online()) online++;

        statusTitle.setText(online > 0 ? "Connected" : "Looking for devices");
        statusText.setText(online > 0
                ? online + " of " + all.size() + (all.size() == 1 ? " device" : " devices") + " online · encrypted with your key"
                : "Open FlowLink on your other devices.");
        statusDot.setBackground(Ui.shape(this, online > 0 ? 0xFF5EF2C8 : 0xFFFFC266, 6));

        extra.removeAllViews();
        if (Updater.supported()) {
            View update = Updater.banner(this);
            if (update != null) extra.addView(update, Ui.below(this, 12));
        }
        View banner = Gate.homeBanner(this);
        if (banner != null) extra.addView(banner, Ui.below(this, 12));
        if (!Actions.batteryUnrestricted(this) && !hub.flag("batteryHintDone", false))
            extra.addView(batteryHint(), Ui.below(this, 12));

        devices.removeAllViews();
        if (all.isEmpty()) {
            devices.addView(Ui.body(this, "No devices yet. On your computer: Add a phone."), Ui.below(this, 8));
        }
        for (Peer p : all) devices.addView(deviceRow(p), Ui.below(this, 10));

        logBox.removeAllViews();
        List<String> lines = hub.logLines();
        for (int i = 0; i < Math.min(lines.size(), wide() ? 20 : 8); i++) logBox.addView(logRow(lines.get(i)), Ui.below(this, 10));
        if (lines.isEmpty()) logBox.addView(Ui.body(this, "What you send and receive shows up here."), Ui.below(this, 8));
    }

    private View batteryHint() {
        LinearLayout c = Ui.card(this);
        c.addView(Ui.title(this, "Stay connected in your pocket"));
        c.addView(Ui.body(this, "Let FlowLink run in the background so Android does not pause it."), Ui.below(this, 4));
        LinearLayout r = Ui.row(this);
        r.addView(Ui.button(this, "Allow", Ui.SOFT, v -> Actions.askBattery(this)));
        r.addView(Ui.button(this, "Not now", Ui.QUIET, v -> { hub.setFlag("batteryHintDone", true); refresh(); }));
        c.addView(r, Ui.below(this, 10));
        return c;
    }

    private View deviceRow(Peer p) {
        LinearLayout r = Ui.row(this);
        boolean on = p.online();
        r.addView(Ui.badge(this, p.isPhone() ? R.drawable.ic_phone : R.drawable.ic_computer,
                on ? R.color.link : R.color.text_muted, on ? R.color.primary_soft : R.color.surface_2, 44));
        LinearLayout info = Ui.column(this);
        info.setPadding(Ui.dp(this, 12), 0, Ui.dp(this, 8), 0);
        TextView name = Ui.text(this, p.name, 15, Ui.bold(this), R.color.text);
        name.setMaxLines(1);
        name.setEllipsize(TextUtils.TruncateAt.END);
        info.addView(name);
        info.addView(Ui.text(this, (on ? "Online" : "Offline") + " · " + platformName(p.platform), 12, Ui.medium(this),
                on ? R.color.accent : R.color.text_muted));
        r.addView(info, new LinearLayout.LayoutParams(0, -2, 1));
        r.addView(Ui.iconButton(this, R.drawable.ic_files, "Send files to " + p.name, R.color.link, R.color.surface_2,
                v -> pickFiles(p.id)));
        View clip = Ui.iconButton(this, R.drawable.ic_clipboard, "Send clipboard to " + p.name, R.color.link, R.color.surface_2,
                v -> hub.sendClipboardNow(this, false, p));
        ((LinearLayout.LayoutParams) clip.getLayoutParams()).setMarginStart(Ui.dp(this, 8));
        r.addView(clip);
        r.setOnLongClickListener(v -> {
            new AlertDialog.Builder(this).setTitle("Forget " + p.name + "?")
                    .setMessage("Address: " + (p.ip == null || p.ip.isEmpty() ? "through FlowLink Remote" : p.ip) + "\n\nIt will come back if it is still on your network with the same key.")
                    .setPositiveButton("Forget", (d, w) -> hub.forget(p))
                    .setNegativeButton("Cancel", null).show();
            return true;
        });
        return r;
    }

    private static String platformName(String platform) {
        if (platform == null) return "Computer";
        switch (platform) {
            case "android": return "Android";
            case "windows": return "Windows";
            case "mac":
            case "macos": return "Mac";
            case "linux": return "Linux";
            default: return "Computer";
        }
    }

    /** Log lines are "HH:mm  message". */
    private View logRow(String line) {
        LinearLayout r = Ui.row(this);
        r.setGravity(Gravity.TOP);
        int split = line.indexOf("  ");
        TextView time = Ui.text(this, split > 0 ? line.substring(0, split) : "", 12, Ui.bold(this), R.color.text_muted);
        time.setMinWidth(Ui.dp(this, 46));
        r.addView(time);
        r.addView(Ui.text(this, split > 0 ? line.substring(split + 2) : line, 13, Ui.medium(this), R.color.text),
                new LinearLayout.LayoutParams(0, -2, 1));
        return r;
    }

    // ------------------------------------------------------------------ actions

    private void pickFiles(String peerId) {
        if (!Gate.canSend(this)) { Gate.blocked(hub); return; }
        pendingTarget = peerId;
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        startActivityForResult(i, REQ_FILES);
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != REQ_FILES || res != RESULT_OK || data == null) return;
        ArrayList<Uri> uris = new ArrayList<>();
        if (data.getClipData() != null)
            for (int i = 0; i < data.getClipData().getItemCount(); i++) uris.add(data.getClipData().getItemAt(i).getUri());
        else if (data.getData() != null) uris.add(data.getData());
        if (uris.isEmpty()) return;
        String target = pendingTarget;
        if (target != null) ShareActivity.startSend(this, uris, target);
        else ShareActivity.choosePeer(this, "Send to", p -> ShareActivity.startSend(this, uris, p.id), null);
    }
}

package dev.harshal.flowlink;

import android.app.Activity;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.TextView;
import android.window.OnBackInvokedDispatcher;

import java.util.ArrayList;
import java.util.Collections;

/**
 * First run: consent, three questions, trial or purchase, connect, notifications, background.
 * With the "paywall" extra (locked, home or settings) it is only the paywall.
 */
public class OnboardingActivity extends Activity {
    private static final int CONSENT = 0, USE = 1, DEVICES = 2, WHERE = 3, PAYWALL = 4, KEY = 5, NOTIFICATIONS = 6,
            BACKGROUND = 7;
    private static final String[] SCREENS = {"onboarding_consent", "onboarding_use", "onboarding_devices",
            "onboarding_network", "paywall", "onboarding_key", "onboarding_notifications", "onboarding_background"};

    private Hub hub;
    private String only; // paywall-only mode, else null
    private int step, logged = -1;
    private boolean needSetup, paidBefore;
    private String where;
    private ArrayList<String> uses = new ArrayList<>(), devices = new ArrayList<>();
    private ArrayList<Integer> history = new ArrayList<>();
    private final Runnable check = this::checkPaid;

    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(Ui.themed(base));
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        hub = Hub.get(this);
        only = getIntent().getStringExtra("paywall");
        if (state == null) {
            needSetup = hub.key().isEmpty();
            paidBefore = !"locked".equals(only) && Gate.paid(this); // a Remote subscriber may look at the plans
            step = only != null ? PAYWALL : from(CONSENT);
        } else {
            step = state.getInt("step");
            logged = state.getInt("logged", -1);
            needSetup = state.getBoolean("needSetup");
            paidBefore = state.getBoolean("paidBefore");
            where = state.getString("where");
            history = state.getIntegerArrayList("history");
            uses = state.getStringArrayList("uses");
            devices = state.getStringArrayList("devices");
        }
        // Android 13+ asks here; older versions call onBackPressed.
        if (Build.VERSION.SDK_INT >= 33)
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::back);
        if (step > BACKGROUND) finishFlow();
        else show();
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putInt("step", step);
        out.putInt("logged", logged);
        out.putBoolean("needSetup", needSetup);
        out.putBoolean("paidBefore", paidBefore);
        out.putString("where", where);
        out.putIntegerArrayList("history", history);
        out.putStringArrayList("uses", uses);
        out.putStringArrayList("devices", devices);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (isFinishing()) return;
        hub.addListener(check);
        // Back from a system screen or the permission prompt. The paywall is not rebuilt: a typed key would be lost.
        if (step == KEY && !hub.key().isEmpty()) next(); // the computer's code connected this phone
        else if (step == NOTIFICATIONS || step == BACKGROUND) show();
        checkPaid();
        Gate.refresh(this, check);
    }

    @Override
    protected void onPause() {
        hub.removeListener(check);
        super.onPause();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        back();
    }

    @Override
    public void onRequestPermissionsResult(int req, String[] perms, int[] results) {
        if (step == NOTIFICATIONS && Actions.notificationsAllowed(this)) next();
        else show();
    }

    // ------------------------------------------------------------------ steps

    private boolean skip(int s) {
        if (s == CONSENT) return Analytics.decided(this);
        if (s <= PAYWALL) return Trial.started(this) || Gate.paid(this);
        return !needSetup;
    }

    private int from(int s) {
        while (s <= BACKGROUND && skip(s)) s++;
        return s;
    }

    private void next() {
        if (isFinishing() || isDestroyed()) return;
        int to = from(step + 1);
        if (to > BACKGROUND) {
            finishFlow();
            return;
        }
        history.add(step);
        step = to;
        show();
    }

    /** One step back; leaves when there is none. From a locked paywall that leaves the app, never into it. */
    private void back() {
        while (!history.isEmpty()) {
            int to = history.remove(history.size() - 1);
            if (to == PAYWALL && Gate.paid(this)) continue;
            step = to;
            show();
            return;
        }
        finish();
    }

    private void finishFlow() {
        if (needSetup) hub.setFlag("batteryHintDone", true);
        if (Gate.canSend(this)) SyncService.start(this);
        startActivity(new Intent(this, MainActivity.class));
        finish();
    }

    /** Paid while the paywall is showing: move on by itself. */
    private void checkPaid() {
        if (!paidBefore && step == PAYWALL && Gate.paid(this)) unlocked();
    }

    private void unlocked() {
        if (isFinishing() || isDestroyed() || step != PAYWALL || !Gate.paid(this)) return;
        if (only == null) {
            next();
            return;
        }
        if (only.equals("locked")) startActivity(new Intent(this, MainActivity.class));
        finish();
    }

    // ------------------------------------------------------------------ screens

    private void show() {
        LinearLayout root = Ui.page(this, 520);

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        logo.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        root.addView(logo, new LinearLayout.LayoutParams(Ui.dp(this, 72), Ui.dp(this, 72)));

        if (only == null) {
            LinearLayout dots = Ui.row(this);
            for (int i = CONSENT; i <= BACKGROUND; i++) {
                View dot = new View(this);
                dot.setBackground(Ui.shape(this, Ui.color(this, i <= step ? R.color.primary : R.color.border), 3));
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, Ui.dp(this, 6), 1);
                lp.setMarginEnd(Ui.dp(this, 6));
                dots.addView(dot, lp);
            }
            dots.setContentDescription("Step " + (step + 1) + " of " + SCREENS.length);
            root.addView(dots, Ui.below(this, 24));
        }

        if (logged != step) {
            logged = step;
            Analytics.screen(this, SCREENS[step]);
            if (step == PAYWALL) Analytics.paywallView(this, only != null ? only : "onboarding");
        }

        switch (step) {
            case CONSENT:
                consentStep(root);
                break;
            case USE:
                multiStep(root, "What will you use FlowLink for?", "use_case", uses, new String[][]{
                        {"copy_paste", "Copy on one device, paste on another"}, {"files", "Move files and photos"},
                        {"links", "Send links to my computer"}, {"work", "Work"}});
                break;
            case DEVICES:
                multiStep(root, "Which devices do you want to link?", "devices", devices, new String[][]{
                        {"windows", "Windows PC"}, {"mac", "Mac"}, {"linux", "Linux computer"},
                        {"android", "Another Android phone or tablet"}});
                break;
            case WHERE:
                whereStep(root);
                break;
            case PAYWALL:
                paywallStep(root);
                break;
            case KEY:
                keyStep(root);
                break;
            case NOTIFICATIONS:
                permissionStep(root, "Know when something arrives",
                        "A quiet notification with a Send clipboard button.",
                        Actions.notificationsAllowed(this), "Allow notifications", () -> Actions.askNotifications(this));
                break;
            default:
                permissionStep(root, "Stay connected in your pocket",
                        "Let FlowLink run with the screen off.",
                        Actions.batteryUnrestricted(this), "Allow in background", () -> Actions.askBattery(this));
                Actions.quickSendButtons(this, root);
        }
    }

    private void heading(LinearLayout root, String title, String text) {
        TextView h = Ui.text(this, title, 28, Ui.heavy(this), R.color.text);
        h.setLetterSpacing(-0.025f);
        h.setAccessibilityHeading(true);
        root.addView(h, Ui.below(this, 24));
        if (text == null) return;
        TextView t = Ui.body(this, text);
        t.setTextSize(16);
        root.addView(t, Ui.below(this, 12));
    }

    /** Both answers look the same: neither is pushed. */
    private void consentStep(LinearLayout root) {
        heading(root, "Help improve FlowLink?", Actions.CONSENT_TEXT);
        root.addView(Ui.button(this, "What is collected", Ui.QUIET, v -> Actions.openUrl(this, Actions.ANALYTICS_URL)),
                Ui.below(this, 4));
        LinearLayout row = Ui.row(this);
        row.addView(Ui.button(this, "Decline", Ui.SOFT, v -> {
            Analytics.decline(this, "onboarding");
            next();
        }), new LinearLayout.LayoutParams(0, -2, 1));
        LinearLayout.LayoutParams second = new LinearLayout.LayoutParams(0, -2, 1);
        second.setMarginStart(Ui.dp(this, 12));
        row.addView(Ui.button(this, "Accept", Ui.SOFT, v -> {
            Analytics.accept(this, "onboarding");
            next();
        }), second);
        root.addView(row, Ui.below(this, 24));
    }

    private void choice(CompoundButton b, String label) {
        b.setText(label);
        b.setTextSize(16);
        b.setTypeface(Ui.medium(this));
        b.setTextColor(Ui.color(this, R.color.text));
        b.setMinHeight(Ui.dp(this, 48));
        b.setPadding(Ui.dp(this, 8), 0, 0, 0);
    }

    private void multiStep(LinearLayout root, String title, String question, ArrayList<String> picked, String[][] options) {
        heading(root, title, null);
        LinearLayout list = Ui.column(this);
        for (String[] option : options) {
            CheckBox box = new CheckBox(this);
            choice(box, option[1]);
            box.setChecked(picked.contains(option[0]));
            box.setOnCheckedChangeListener((b, on) -> {
                picked.remove(option[0]);
                if (on) picked.add(option[0]);
            });
            list.addView(box, Ui.below(this, 4));
        }
        root.addView(list, Ui.below(this, 16));
        root.addView(Ui.button(this, "Continue", Ui.PRIMARY, v -> {
            Analytics.answer(this, question, new ArrayList<>(picked));
            next();
        }), Ui.below(this, 20));
    }

    private void whereStep(LinearLayout root) {
        heading(root, "Where are your devices usually?", null);
        RadioGroup group = new RadioGroup(this);
        for (String[] option : new String[][]{{"same_network", "On the same Wi-Fi"},
                {"different_networks", "Often on different networks"}, {"unsure", "Not sure"}}) {
            RadioButton button = new RadioButton(this);
            choice(button, option[1]);
            button.setId(View.generateViewId());
            button.setTag(option[0]);
            group.addView(button, new RadioGroup.LayoutParams(-1, -2));
            if (option[0].equals(where)) group.check(button.getId());
        }
        group.setOnCheckedChangeListener((g, id) -> {
            View picked = g.findViewById(id);
            if (picked != null) where = (String) picked.getTag();
        });
        root.addView(group, Ui.below(this, 16));
        root.addView(Ui.button(this, "Continue", Ui.PRIMARY, v -> {
            if (where != null) Analytics.answer(this, "network", Collections.singletonList(where));
            next();
        }), Ui.below(this, 20));
    }

    private void paywallStep(LinearLayout root) {
        // First run: the free trial starts by itself, nothing is asked.
        if (only == null && Gate.LOCAL_TRIAL && !Trial.started(this)) {
            root.post(this::startTrial);
            return;
        }
        if (only == null && !Gate.LOCAL_TRIAL)
            heading(root, "Start your 14-day free trial",
                    "Free for 14 days on our website. Your license key arrives by email: enter it below.");
        else if (only == null)
            heading(root, "Try FlowLink free for 14 days",
                    "No payment needed. After 14 days FlowLink locks until you buy it.");
        else if (only.equals("locked") && !Trial.started(this))
            heading(root, "Unlock FlowLink on this phone",
                    "Sign in, enter a license key, or get a plan.");
        else if (only.equals("locked"))
            heading(root, "Your free trial has ended",
                    "FlowLink is locked until you buy it. Your data is kept.");
        else heading(root, "Choose your plan", null);

        LinearLayout options = Ui.column(this);
        root.addView(options, Ui.below(this, 24));
        Gate.paywall(this, options, this::unlocked);

        if (only != null && only.equals("locked") && !Trial.started(this)
                || only == null && !Gate.LOCAL_TRIAL)
            root.addView(Ui.button(this, "Start free trial", Ui.PRIMARY, v -> startTrial()), Ui.below(this, 20));
        if (only != null && only.equals("locked"))
            root.addView(Ui.button(this, "Settings", Ui.QUIET,
                    v -> startActivity(new Intent(this, SettingsActivity.class))), Ui.below(this, 12));
    }

    private void startTrial() {
        if (step != PAYWALL) return;
        Analytics.click(this, "start_trial", "paywall");
        if (!Gate.LOCAL_TRIAL && !Trial.started(this)) {
            Gate.openTrial(this);
            return;
        }
        if (!Trial.started(this)) {
            Trial.start(this);
            Analytics.trialStart(this);
        }
        next();
    }

    private void keyStep(LinearLayout root) {
        heading(root, "Connect your computer",
                "On your computer open FlowLink, Add a phone, and scan the code with your camera.");
        root.addView(Ui.button(this, "I have no other device yet", Ui.QUIET, v -> {
            if (Actions.saveKey(hub, Gate.newKey(this), () -> { if (step == KEY) next(); })) v.setEnabled(false);
        }), Ui.below(this, 24));
    }

    private void permissionStep(LinearLayout root, String title, String text, boolean granted, String ask, Runnable request) {
        heading(root, title, text);
        if (granted) {
            root.addView(Ui.text(this, "✓ Done", 16, Ui.bold(this), R.color.accent), Ui.below(this, 24));
            root.addView(Ui.button(this, "Continue", Ui.PRIMARY, v -> next()), Ui.below(this, 20));
        } else {
            root.addView(Ui.button(this, ask, Ui.PRIMARY, v -> request.run()), Ui.below(this, 32));
            root.addView(Ui.button(this, "Not now", Ui.QUIET, v -> next()), Ui.below(this, 8));
        }
    }
}

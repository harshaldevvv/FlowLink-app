package dev.harshal.flowlink;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.text.InputType;
import android.text.format.DateUtils;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.List;
import java.util.function.Consumer;

/**
 * Dialogs of the optional account (docs/ACCOUNTS.md): sign in, create account, email code, forgot password,
 * Google, and the settings actions. Nothing typed here is logged or kept after the call.
 */
final class AccountUi {
    private AccountUi() { }

    private interface Work { void run() throws Exception; }

    /** Run by AuthActivity after a Google sign-in finishes (set by the screen that asked for it). */
    static Runnable googleDone;

    /** Runs w off the main thread, then ok or fail(message) on the main thread. */
    private static void run(Activity a, Work w, Runnable ok, Consumer<String> fail) {
        Hub hub = Hub.get(a);
        hub.pool.execute(() -> {
            try {
                w.run();
                hub.main.post(() -> { if (!a.isFinishing()) ok.run(); });
            } catch (Exception ex) {
                String m = ex.getMessage() == null ? "Something went wrong. Try again." : ex.getMessage();
                hub.main.post(() -> { if (!a.isFinishing()) fail.accept(m); });
            }
        });
    }

    private static EditText emailField(Activity a, String preset) {
        EditText e = Ui.field(a, "Email");
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        e.setContentDescription("Email");
        e.setText(preset);
        return e;
    }

    private static EditText passwordField(Activity a, String hint) {
        EditText e = Ui.field(a, hint);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        e.setContentDescription(hint);
        return e;
    }

    private static EditText codeField(Activity a) {
        EditText e = Ui.field(a, "6-digit code");
        e.setInputType(InputType.TYPE_CLASS_NUMBER);
        e.setContentDescription("Code");
        return e;
    }

    private static TextView errorLine(Activity a) {
        TextView t = Ui.body(a, "");
        t.setTextColor(Ui.color(a, R.color.text));
        t.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        t.setVisibility(View.GONE);
        return t;
    }

    private static void say(TextView t, String m) {
        t.setText(m);
        t.setVisibility(m.isEmpty() ? View.GONE : View.VISIBLE);
    }

    private static LinearLayout column(Activity a, View... views) {
        LinearLayout col = Ui.column(a);
        for (int i = 0; i < views.length; i++) col.addView(views[i], Ui.below(a, i == 0 ? 0 : 8));
        return col;
    }

    /** Positive button that keeps the dialog open: the answer decides. */
    private static void onPositive(AlertDialog d, View.OnClickListener l) {
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(l);
    }

    private static void signedIn(Activity a, Runnable done) {
        Hub hub = Hub.get(a);
        hub.toast(Account.lifetime(a) ? "Signed in. FlowLink is unlocked." : "Signed in");
        Gate.refresh(a, null); // licenses bought or keyed before signing in join the account
        if (done != null) done.run();
    }

    // ------------------------------------------------------------------ sign in / create account

    /** Sign in (create false) or Create account (create true). done runs on the main thread once signed in. */
    static void form(Activity a, boolean create, String emailPreset, Runnable done) {
        EditText email = emailField(a, emailPreset);
        EditText password = passwordField(a, create ? "Password (at least 10 characters)" : "Password");
        TextView error = errorLine(a);
        LinearLayout body = column(a, email, password, error);
        body.addView(Ui.button(a, "Continue with Google", Ui.SOFT, v -> google(a, done)), Ui.below(a, 12));
        AlertDialog.Builder b = new AlertDialog.Builder(a).setTitle(create ? "Create account" : "Sign in")
                .setMessage("An account is for Remote and new devices.")
                .setView(Actions.padded(a, body))
                .setPositiveButton(create ? "Create account" : "Sign in", null)
                .setNeutralButton(create ? "I have an account" : "New account", null)
                .setNegativeButton("Cancel", null);
        AlertDialog d = b.show();
        if (!create) {
            body.addView(Ui.button(a, "Forgot password?", Ui.QUIET, v -> {
                d.dismiss();
                forgot(a, email.getText().toString().trim(), done);
            }), Ui.below(a, 4));
        }
        d.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
            d.dismiss();
            form(a, !create, email.getText().toString().trim(), done);
        });
        onPositive(d, v -> {
            String em = email.getText().toString().trim(), pw = password.getText().toString();
            if (!em.contains("@")) { say(error, "Enter your email address."); return; }
            if (pw.isEmpty()) { say(error, "Enter a password."); return; }
            if (create && pw.length() < 10) { say(error, "Use at least 10 characters."); return; }
            v.setEnabled(false);
            say(error, "");
            Hub hub = Hub.get(a);
            hub.pool.execute(() -> {
                try {
                    if (create) Account.signUp(em, pw);
                    else Account.login(a, em, pw);
                    hub.main.post(() -> {
                        if (a.isFinishing()) return;
                        d.dismiss();
                        if (create) verify(a, em, pw, done);
                        else signedIn(a, done);
                    });
                } catch (Exception ex) {
                    // Sign-in on an unconfirmed email: the relay mailed a fresh code, so go to the code step.
                    boolean unverified = ex instanceof Account.Refused && ((Account.Refused) ex).error.equals("email_unverified");
                    hub.main.post(() -> {
                        if (a.isFinishing()) return;
                        if (unverified) { d.dismiss(); verify(a, em, pw, done); }
                        else { v.setEnabled(true); say(error, ex.getMessage()); }
                    });
                }
            });
        });
    }

    /** The 6-digit code that confirms a new account (or an unconfirmed one). pw only serves "Send a new code". */
    private static void verify(Activity a, String email, String pw, Runnable done) {
        EditText code = codeField(a);
        TextView error = errorLine(a);
        AlertDialog d = new AlertDialog.Builder(a).setTitle("Confirm your email")
                .setMessage("We sent a 6-digit code to " + email + ". It works for 10 minutes.")
                .setView(Actions.padded(a, column(a, code, error)))
                .setPositiveButton("Confirm", null)
                .setNeutralButton("Send a new code", null)
                .setNegativeButton("Cancel", null).show();
        d.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
            v.setEnabled(false);
            Hub hub = Hub.get(a);
            hub.pool.execute(() -> {
                String m;
                try {
                    Account.login(a, email, pw); // not confirmed yet: the relay mails a fresh code (cooldown applies)
                    m = null;
                } catch (Account.Refused r) {
                    m = r.error.equals("email_unverified") ? "We sent a new code." : r.getMessage();
                } catch (Exception ex) {
                    m = ex.getMessage();
                }
                String msg = m;
                hub.main.post(() -> {
                    if (a.isFinishing()) return;
                    v.setEnabled(true);
                    if (msg == null) { d.dismiss(); signedIn(a, done); }
                    else say(error, msg);
                });
            });
        });
        onPositive(d, v -> {
            String c = code.getText().toString().trim();
            if (c.length() != 6) { say(error, "Enter the 6-digit code."); return; }
            v.setEnabled(false);
            run(a, () -> Account.verifyEmail(a, email, c), () -> { d.dismiss(); signedIn(a, done); }, m -> {
                v.setEnabled(true);
                say(error, m);
            });
        });
    }

    // ------------------------------------------------------------------ forgot password

    private static void forgot(Activity a, String emailPreset, Runnable done) {
        EditText email = emailField(a, emailPreset);
        TextView error = errorLine(a);
        AlertDialog d = new AlertDialog.Builder(a).setTitle("Forgot password")
                .setMessage("We email you a 6-digit code to choose a new password.")
                .setView(Actions.padded(a, column(a, email, error)))
                .setPositiveButton("Send code", null)
                .setNegativeButton("Cancel", null).show();
        onPositive(d, v -> {
            String em = email.getText().toString().trim();
            if (!em.contains("@")) { say(error, "Enter your email address."); return; }
            v.setEnabled(false);
            run(a, () -> Account.forgot(em), () -> { d.dismiss(); reset(a, em, done); }, m -> {
                v.setEnabled(true);
                say(error, m);
            });
        });
    }

    private static void reset(Activity a, String email, Runnable done) {
        EditText code = codeField(a);
        EditText password = passwordField(a, "New password (at least 10 characters)");
        TextView error = errorLine(a);
        AlertDialog d = new AlertDialog.Builder(a).setTitle("Choose a new password")
                .setMessage("If " + email + " has an account, we sent it a code. It works for 10 minutes. " +
                        "Changing the password signs out every other device.")
                .setView(Actions.padded(a, column(a, code, password, error)))
                .setPositiveButton("Change password", null)
                .setNegativeButton("Cancel", null).show();
        onPositive(d, v -> {
            String c = code.getText().toString().trim(), pw = password.getText().toString();
            if (c.length() != 6) { say(error, "Enter the 6-digit code."); return; }
            if (pw.length() < 10) { say(error, "Use at least 10 characters."); return; }
            v.setEnabled(false);
            run(a, () -> Account.resetPassword(email, c, pw), () -> {
                d.dismiss();
                Hub.get(a).toast("Password changed. Sign in with it now.");
                form(a, false, email, done);
            }, m -> {
                v.setEnabled(true);
                say(error, m);
            });
        });
    }

    // ------------------------------------------------------------------ Google

    /** Opens Google sign-in in the browser; flowlink://auth brings the user back to AuthActivity. */
    static void google(Activity a, Runnable done) {
        Hub hub = Hub.get(a);
        googleDone = done;
        hub.pool.execute(() -> {
            try {
                String url = Account.googleStart(a);
                hub.main.post(() -> {
                    try {
                        openInChosenBrowser(a, url);
                    } catch (Exception e) {
                        hub.toast("No browser found to sign in with Google.");
                    }
                });
            } catch (Exception ex) {
                hub.toast(ex.getMessage());
            }
        });
    }

    /** With two or more browsers, asks which one: the default may not be where the Google account is. */
    private static void openInChosenBrowser(Activity a, String url) {
        android.content.pm.PackageManager pm = a.getPackageManager();
        Intent probe = new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).addCategory(Intent.CATEGORY_BROWSABLE);
        java.util.LinkedHashMap<String, String> browsers = new java.util.LinkedHashMap<>();
        for (android.content.pm.ResolveInfo r : pm.queryIntentActivities(probe, android.content.pm.PackageManager.MATCH_ALL))
            browsers.put(r.activityInfo.packageName, r.loadLabel(pm).toString());
        if (browsers.size() < 2) {
            a.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
            return;
        }
        String[] packages = browsers.keySet().toArray(new String[0]);
        new AlertDialog.Builder(a).setTitle("Which browser has your Google account?")
                .setItems(browsers.values().toArray(new String[0]), (d, i) -> {
                    try {
                        a.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)).setPackage(packages[i]));
                    } catch (Exception e) {
                        Hub.get(a).toast("Could not open that browser.");
                    }
                })
                .setNegativeButton("Cancel", null).show();
    }

    // ------------------------------------------------------------------ settings actions

    static void changePassword(Activity a) {
        boolean has = Account.hasPassword(a);
        EditText current = passwordField(a, "Current password");
        EditText next = passwordField(a, "New password (at least 10 characters)");
        TextView error = errorLine(a);
        LinearLayout body = has ? column(a, current, next, error) : column(a, next, error);
        AlertDialog d = new AlertDialog.Builder(a).setTitle(has ? "Change password" : "Set a password")
                .setMessage(has ? "Your other devices are signed out." : "Your account signs in with Google. A password lets you also use email.")
                .setView(Actions.padded(a, body))
                .setPositiveButton("Save", null)
                .setNegativeButton("Cancel", null).show();
        onPositive(d, v -> {
            String cur = has ? current.getText().toString() : "", nw = next.getText().toString();
            if (has && cur.isEmpty()) { say(error, "Enter your current password."); return; }
            if (nw.length() < 10) { say(error, "Use at least 10 characters."); return; }
            v.setEnabled(false);
            run(a, () -> Account.changePassword(a, cur, nw), () -> {
                d.dismiss();
                Hub.get(a).toast("Password changed");
            }, m -> {
                v.setEnabled(true);
                say(error, m);
            });
        });
    }

    /** Lists the devices signed in to this account; each other one can be signed out. */
    static void devices(Activity a) {
        LinearLayout list = Ui.column(a);
        TextView status = Ui.body(a, "Loading…");
        list.addView(status);
        ScrollView scroll = new ScrollView(a);
        scroll.addView(list);
        AlertDialog d = new AlertDialog.Builder(a).setTitle("Your devices").setView(Actions.padded(a, scroll))
                .setPositiveButton("Close", null).show();
        loadDevices(a, d, list, status);
    }

    private static void loadDevices(Activity a, AlertDialog d, LinearLayout list, TextView status) {
        Hub hub = Hub.get(a);
        hub.pool.execute(() -> {
            try {
                List<Account.SessionInfo> all = Account.sessions(a);
                hub.main.post(() -> {
                    if (a.isFinishing() || !d.isShowing()) return;
                    list.removeAllViews();
                    if (all.isEmpty()) list.addView(status);
                    status.setText("No devices.");
                    for (Account.SessionInfo s : all) {
                        String when = s.current ? "this phone" : "active " + DateUtils.getRelativeTimeSpanString(
                                s.lastSeen, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS);
                        LinearLayout row = Ui.column(a);
                        row.addView(Ui.body(a, (s.device.isEmpty() ? "Unnamed device" : s.device) + " · " + when));
                        if (!s.current) {
                            row.addView(Ui.button(a, "Sign out this device", Ui.QUIET, v -> {
                                v.setEnabled(false);
                                run(a, () -> Account.revoke(a, s.id), () -> loadDevices(a, d, list, status), m -> {
                                    hub.toast(m);
                                    loadDevices(a, d, list, status);
                                });
                            }), Ui.wrap(a, 4));
                        }
                        list.addView(row, Ui.below(a, 10));
                    }
                });
            } catch (Exception ex) {
                String m = ex.getMessage();
                hub.main.post(() -> { if (!a.isFinishing() && d.isShowing()) status.setText(m); });
            }
        });
    }

    static void signOutEverywhere(Activity a) {
        new AlertDialog.Builder(a).setTitle("Sign out everywhere?")
                .setMessage("Every phone and computer signed in to this account, including this one, will need to sign in again. " +
                        "Licenses activated with a key stay unlocked.")
                .setPositiveButton("Sign out everywhere", (d, w) -> run(a, () -> Account.signOutEverywhere(a),
                        () -> Hub.get(a).toast("Signed out everywhere"), m -> Hub.get(a).toast(m)))
                .setNegativeButton("Cancel", null).show();
    }

    static void delete(Activity a) {
        boolean has = Account.hasPassword(a);
        if (has) deleteStep(a, null);
        else {
            // Google-only: the relay checks a reset code emailed to the account instead of a password.
            String em = Account.email(a);
            run(a, () -> Account.forgot(em), () -> deleteStep(a, em), m -> Hub.get(a).toast(m));
        }
    }

    private static void deleteStep(Activity a, String codeFor) {
        EditText secret = codeFor == null ? passwordField(a, "Password") : codeField(a);
        TextView error = errorLine(a);
        AlertDialog d = new AlertDialog.Builder(a).setTitle("Delete account")
                .setMessage("This permanently deletes your FlowLink account, its license links and every sign-in. It cannot be undone. " +
                        "Licenses you bought stay yours: you can sign up again and re-add them. " +
                        (codeFor == null ? "Enter your password to confirm." : "We emailed a 6-digit code to confirm."))
                .setView(Actions.padded(a, column(a, secret, error)))
                .setPositiveButton("Delete account", null)
                .setNegativeButton("Cancel", null).show();
        onPositive(d, v -> {
            String s = secret.getText().toString().trim();
            if (s.isEmpty()) { say(error, codeFor == null ? "Enter your password." : "Enter the code."); return; }
            if (codeFor == null) s = secret.getText().toString(); // passwords keep their spaces
            String value = s;
            v.setEnabled(false);
            run(a, () -> Account.deleteAccount(a, value, codeFor != null), () -> {
                d.dismiss();
                Hub.get(a).toast("Account deleted");
            }, m -> {
                v.setEnabled(true);
                say(error, m);
            });
        });
    }
}

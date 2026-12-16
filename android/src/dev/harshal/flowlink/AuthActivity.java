package dev.harshal.flowlink;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

/**
 * Landing point of Google sign-in: the relay's callback page sends the browser to flowlink://auth?ticket=... (or
 * ?error=...). Anyone can open this link, so a ticket only counts if this phone started a sign-in: the stored PKCE
 * code verifier must match the one the ticket was bound to. Nothing from the link is logged.
 */
public class AuthActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        handle(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handle(intent);
    }

    private void handle(Intent intent) {
        Hub hub = Hub.get(this);
        Uri uri = intent == null ? null : intent.getData();
        String ticket = uri == null ? null : uri.getQueryParameter("ticket");
        String error = uri == null ? null : uri.getQueryParameter("error");
        if (ticket == null || ticket.isEmpty() || ticket.length() > 200 || !Account.googlePending(this)) {
            if (error != null || ticket != null) hub.toast(Account.googleError(error));
            finish();
            return;
        }
        hub.toast("Signing in…");
        hub.pool.execute(() -> {
            try {
                Account.googleRedeem(this, ticket);
                hub.toast(Account.lifetime(this) ? "Signed in. FlowLink is unlocked." : "Signed in");
                Runnable done = AccountUi.googleDone;
                AccountUi.googleDone = null;
                hub.main.post(() -> {
                    Gate.refresh(this, null);
                    if (done != null) done.run();
                });
            } catch (Exception ex) {
                hub.toast(ex.getMessage());
            }
        });
        finish();
    }
}

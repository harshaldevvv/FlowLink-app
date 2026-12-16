package dev.harshal.flowlink;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.android.billingclient.api.AcknowledgePurchaseParams;
import com.android.billingclient.api.BillingClient;
import com.android.billingclient.api.BillingClientStateListener;
import com.android.billingclient.api.BillingFlowParams;
import com.android.billingclient.api.BillingResult;
import com.android.billingclient.api.PendingPurchasesParams;
import com.android.billingclient.api.ProductDetails;
import com.android.billingclient.api.Purchase;
import com.android.billingclient.api.PurchasesUpdatedListener;
import com.android.billingclient.api.QueryProductDetailsParams;
import com.android.billingclient.api.QueryPurchasesParams;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Google Play purchases: the one-time flowlink_lifetime unlock and the flowlink_remote subscription.
 * A yearly Remote subscription that was paid for includes Lifetime, kept after it ends.
 * Lifetime has no server, so Google Play's answer on this phone is the proof. It is cached, and only a
 * successful query that no longer lists a purchase locks the app again; errors and being offline never do.
 * Purchase tokens are never logged and never given to Analytics.
 */
final class Billing {
    private Billing() { }

    static final String LIFETIME = "flowlink_lifetime", REMOTE = "flowlink_remote";
    private static final long TIMEOUT_MS = 30_000;
    /** A subscription still owned after this long is past any refund: the same wait as the server's. */
    private static final long KEEP_AFTER_MS = 28L * 24 * 60 * 60 * 1000;

    private static int grants; // guarded by Billing.class

    /** answered: Google Play answered every query. Runs on the main thread. */
    interface Result { void done(boolean answered); }

    // ------------------------------------------------------------------ cache

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences("billing", Context.MODE_PRIVATE);
    }

    static boolean lifetime(Context c) {
        return prefs(c).getBoolean("lifetime", false) || prefs(c).getBoolean("kept", false);
    }

    static boolean remote(Context c) { return prefs(c).getBoolean("remote", false); }

    /** Kept for the relay, which checks it with Google. Private to the app and never logged. */
    static String remoteToken(Context c) { return remote(c) ? prefs(c).getString("remoteToken", null) : null; }

    private static void keepToken(Context c, String token) {
        if (token.equals(prefs(c).getString("remoteToken", null))) return;
        prefs(c).edit().putString("remoteToken", token).apply();
        Hub.get(c).remoteChanged();
    }

    private static synchronized int grants() { return grants; }

    private static synchronized void grant(Context c, String flag) {
        grants++;
        store(c, flag, true);
    }

    /** A query that started before a purchase completed must not take that purchase away again. */
    private static synchronized void settle(Context c, String flag, boolean owned, int since) {
        if (owned || since == grants) store(c, flag, owned);
    }

    private static synchronized void store(Context c, String flag, boolean owned) {
        SharedPreferences p = prefs(c);
        if (p.getBoolean(flag, false) == owned) return;
        p.edit().putBoolean(flag, owned).apply();
        if (flag.equals("remote")) Hub.get(c).remoteChanged();
        else Hub.get(c).changed();
    }

    // ------------------------------------------------------------------ purchases

    /**
     * Remembers what a buy button asked for ("lifetime" or "remote_yearly"). Saved, because the
     * app can be killed while Google Play is on screen and a Purchase does not say which Remote plan it is.
     */
    static void buying(Context c, String plan) {
        prefs(c).edit().putString("buying", plan).apply();
    }

    /** Records a purchase made with a buy button, once, whether the listener or a later query reports it. */
    private static synchronized void record(Context c, Purchase p, boolean life) {
        String plan = prefs(c).getString("buying", null);
        if (plan == null || life != plan.equals("lifetime")) return; // a restore, not a new purchase
        prefs(c).edit().remove("buying").apply();
        Analytics.purchase(c, plan, "play");
        Analytics.identify(c, null, null, "play", p.getOrderId());
    }

    private static boolean ok(BillingResult r) {
        return r.getResponseCode() == BillingClient.BillingResponseCode.OK;
    }

    /** PENDING purchases own nothing. */
    private static boolean owns(Purchase p, String product) {
        return p.getPurchaseState() == Purchase.PurchaseState.PURCHASED && p.getProducts().contains(product);
    }

    private static PendingPurchasesParams pending() {
        return PendingPurchasesParams.newBuilder().enableOneTimeProducts().build();
    }

    /** Re-reads what this Google account owns. */
    static void refresh(Context c, Result done) {
        Session.run(c, s -> {
            query(s, BillingClient.ProductType.INAPP, LIFETIME, "lifetime");
            query(s, BillingClient.ProductType.SUBS, REMOTE, "remote");
        }, done);
    }

    private static void query(Session s, String type, String product, String flag) {
        int since = grants();
        s.expect();
        s.client.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(type).build(), (result, purchases) -> {
            if (ok(result)) {
                boolean owned = false;
                for (Purchase p : purchases) {
                    if (!owns(p, product)) continue;
                    owned = true;
                    record(s.app, p, product.equals(LIFETIME));
                    link(s.app, p);
                    if (product.equals(LIFETIME)) acknowledge(s, p);
                    else {
                        keepToken(s.app, p.getPurchaseToken());
                        report(s.app, p);
                        if (System.currentTimeMillis() - p.getPurchaseTime() > KEEP_AFTER_MS) store(s.app, "kept", true);
                    }
                }
                settle(s.app, flag, owned, since);
            } else {
                s.failed = true;
            }
            s.answered();
        });
    }

    /** Google refunds a purchase that is not acknowledged in three days. A failure is retried by the next refresh. */
    private static void acknowledge(Session s, Purchase p) {
        if (p.isAcknowledged()) return;
        s.expect();
        s.client.acknowledgePurchase(AcknowledgePurchaseParams.newBuilder().setPurchaseToken(p.getPurchaseToken()).build(),
                result -> s.answered());
    }

    /** An unacknowledged Remote purchase is the relay's to check and acknowledge; it needs a long sync key. */
    private static void report(Context c, Purchase p) {
        Hub hub = Hub.get(c);
        if (!PlayConfig.REMOTE_UI || p.isAcknowledged() || hub.longCrypto() == null) return;
        String token = p.getPurchaseToken();
        hub.pool.execute(() -> Remote.report(hub, token));
    }

    /** For a PurchasesUpdatedListener: unlocks, acknowledges Lifetime and records the purchase once. */
    static boolean purchased(Context c, Purchase p) {
        Context app = c.getApplicationContext();
        boolean life = owns(p, LIFETIME);
        if (!life && !owns(p, REMOTE)) return false;
        if (!life) keepToken(app, p.getPurchaseToken());
        grant(app, life ? "lifetime" : "remote");
        // On its own client: the screen that sold it may close its client right away.
        if (life && !p.isAcknowledged()) Session.run(app, s -> acknowledge(s, p), null);
        record(app, p, life);
        link(app, p);
        return true;
    }

    /** Signed in: a purchase or restore joins the account in the background (once: see Account.linkLicense). */
    private static void link(Context app, Purchase p) {
        if (!Account.signedIn(app)) return;
        String token = p.getPurchaseToken();
        Hub.get(app).pool.execute(() -> Account.linkLicense(app, "play", token));
    }

    /** A short-lived client of its own, closed when its calls are answered, when it fails, or after a timeout. */
    private static final class Session implements BillingClientStateListener {
        final Context app;
        final BillingClient client;
        volatile boolean failed;
        private final Hub hub;
        private final Consumer<Session> work;
        private final Result done;
        private final AtomicInteger open = new AtomicInteger(1);
        private final AtomicBoolean started = new AtomicBoolean(), closed = new AtomicBoolean();

        private Session(Context c, Consumer<Session> work, Result done) {
            app = c.getApplicationContext();
            hub = Hub.get(app);
            this.work = work;
            this.done = done;
            client = BillingClient.newBuilder(app).setListener((r, p) -> { }).enablePendingPurchases(pending()).build();
        }

        static void run(Context c, Consumer<Session> work, Result done) {
            Session s = new Session(c, work, done);
            s.hub.main.postDelayed(s::close, TIMEOUT_MS);
            s.client.startConnection(s);
        }

        @Override
        public void onBillingSetupFinished(BillingResult result) {
            if (closed.get() || !started.compareAndSet(false, true)) return;
            if (!ok(result)) {
                failed = true;
                close();
                return;
            }
            work.accept(this);
            answered();
        }

        @Override
        public void onBillingServiceDisconnected() { close(); }

        void expect() { open.incrementAndGet(); }

        void answered() {
            if (open.decrementAndGet() == 0) close();
        }

        private void close() {
            if (!closed.compareAndSet(false, true)) return;
            boolean complete = !failed && open.get() == 0;
            client.endConnection();
            if (done != null) hub.main.post(() -> done.done(complete));
        }
    }

    // ------------------------------------------------------------------ paywall

    static void paywall(Activity a, LinearLayout into, Runnable unlocked) {
        into.addView(new Paywall(a, unlocked).box);
    }

    /** The buy options. Its client lives as long as its views are on screen; every price comes from Google Play. */
    private static final class Paywall implements PurchasesUpdatedListener {
        private static final String LOADING = "Checking Google Play…",
                UNAVAILABLE = "Plans are not available right now.",
                PENDING = "Your payment is pending in Google Play. FlowLink unlocks when it completes.",
                FAILED = "The purchase did not go through.";

        final LinearLayout box;
        private final Activity activity;
        private final Hub hub;
        private final Runnable unlocked;
        private final LinearLayout lifetime;
        private LinearLayout remote; // null when Remote is not on offer
        private final TextView status;
        private BillingClient client;

        Paywall(Activity a, Runnable unlocked) {
            activity = a;
            hub = Hub.get(a);
            this.unlocked = unlocked;
            box = Ui.column(a);

            LinearLayout card = Ui.card(a);
            card.addView(Ui.title(a, "Lifetime"));
            card.addView(Ui.body(a, "One payment. Sync between your devices on your local network."), Ui.below(a, 4));
            lifetime = Ui.column(a);
            card.addView(lifetime);
            box.addView(card);

            if (PlayConfig.REMOTE_UI) {
                LinearLayout r = Ui.card(a);
                r.addView(Ui.title(a, "Remote"));
                r.addView(Ui.body(a, "Sync on different networks. Includes Lifetime."),
                        Ui.below(a, 4));
                // No long key, no sale: the relay could not acknowledge it and Google would refund it after three days.
                if (!Seal.longKey(hub.key())) {
                    r.addView(Ui.body(a, hub.key().isEmpty() ? "Finish setting up first, then get Remote in Settings."
                                    : "Upgrade your key in Settings first, then get Remote."),
                            Ui.below(a, 8));
                }
                remote = Ui.column(a); // the price always shows; the buy button only with a long key
                r.addView(remote);
                box.addView(r, Ui.below(a, 12));
            }

            status = Ui.body(a, "");
            status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            box.addView(status, Ui.below(a, 8));
            box.addView(Ui.button(a, "Restore purchases", Ui.QUIET, v -> {
                Analytics.click(a, "restore", "paywall");
                restore();
            }), Ui.below(a, 4));

            LinearLayout account = Ui.card(a);
            account.addView(Ui.title(a, "Sign in"));
            if (Account.signedIn(a))
                account.addView(Ui.body(a, "Signed in as " + Account.email(a) + ". No plan on this account yet."), Ui.below(a, 4));
            account.addView(Ui.button(a, "Sign in", Ui.SOFT, v -> Actions.signIn(a, () -> {
                if (Gate.paid(a)) unlocked.run();
            })), Ui.wrap(a, 10));
            box.addView(account, Ui.below(a, 12));

            box.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
                @Override public void onViewAttachedToWindow(View v) { connect(); }

                @Override public void onViewDetachedFromWindow(View v) {
                    if (client != null) client.endConnection();
                    client = null;
                }
            });
        }

        private void say(String text) {
            hub.main.post(() -> status.setText(text));
        }

        private void connect() {
            if (client != null) return;
            status.setText(LOADING);
            client = BillingClient.newBuilder(activity)
                    .setListener(this)
                    .enablePendingPurchases(pending())
                    .enableAutoServiceReconnection()
                    .build();
            client.startConnection(new BillingClientStateListener() {
                @Override public void onBillingSetupFinished(BillingResult result) {
                    if (ok(result)) hub.main.post(Paywall.this::load);
                    else say("Google Play billing is not available on this phone right now.");
                }

                @Override public void onBillingServiceDisconnected() { }
            });
        }

        private void load() {
            BillingClient c = client;
            if (c == null) return;
            for (String type : new String[]{BillingClient.ProductType.INAPP, BillingClient.ProductType.SUBS}) {
                c.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(type).build(), (result, purchases) -> {
                    if (!ok(result)) return;
                    for (Purchase p : purchases)
                        if (p.getPurchaseState() == Purchase.PurchaseState.PENDING) say(PENDING);
                });
            }
            details(c, LIFETIME, BillingClient.ProductType.INAPP, found -> {
                lifetime.removeAllViews();
                for (ProductDetails d : found) {
                    ProductDetails.OneTimePurchaseOfferDetails offer = d.getOneTimePurchaseOfferDetails();
                    if (offer == null) continue;
                    lifetime.addView(Ui.button(activity, "Buy Lifetime · " + offer.getFormattedPrice(), Ui.PRIMARY,
                            v -> buy("lifetime", "buy_lifetime", d, offer.getOfferToken())), Ui.below(activity, 12));
                }
                loaded(lifetime.getChildCount() > 0);
            });
            if (remote != null) details(c, REMOTE, BillingClient.ProductType.SUBS, found -> {
                remote.removeAllViews();
                for (ProductDetails d : found) {
                    List<ProductDetails.SubscriptionOfferDetails> offers = d.getSubscriptionOfferDetails();
                    if (offers == null) continue;
                    for (String plan : new String[]{"yearly"}) {
                        for (ProductDetails.SubscriptionOfferDetails offer : offers) {
                            if (!plan.equals(offer.getBasePlanId()) || offer.getOfferId() != null) continue;
                            List<ProductDetails.PricingPhase> phases = offer.getPricingPhases().getPricingPhaseList();
                            if (phases.isEmpty()) continue;
                            String label = phases.get(phases.size() - 1).getFormattedPrice()
                                    + " a year";
                            remote.addView(Seal.longKey(hub.key()) ? Ui.button(activity, label, Ui.PRIMARY,
                                    v -> buy("remote_" + plan, "buy_" + plan, d, offer.getOfferToken()))
                                    : Ui.title(activity, label), Ui.below(activity, 8));
                        }
                    }
                }
                loaded(remote.getChildCount() > 0);
            });
        }

        private void details(BillingClient c, String product, String type, Consumer<List<ProductDetails>> show) {
            QueryProductDetailsParams.Product wanted = QueryProductDetailsParams.Product.newBuilder()
                    .setProductId(product).setProductType(type).build();
            c.queryProductDetailsAsync(QueryProductDetailsParams.newBuilder()
                            .setProductList(Collections.singletonList(wanted)).build(),
                    (result, found) -> hub.main.post(() -> show.accept(found.getProductDetailsList())));
        }

        /** Only replaces the loading text, so a pending or failed message stays. */
        private void loaded(boolean any) {
            String now = status.getText().toString();
            if (any && (now.equals(LOADING) || now.equals(UNAVAILABLE))) status.setText("");
            else if (!any && now.equals(LOADING)) status.setText(UNAVAILABLE);
        }

        private void buy(String plan, String click, ProductDetails details, String offerToken) {
            Analytics.click(activity, click, "paywall");
            BillingClient c = client;
            if (c == null) return;
            buying(activity, plan);
            BillingFlowParams.ProductDetailsParams.Builder item =
                    BillingFlowParams.ProductDetailsParams.newBuilder().setProductDetails(details);
            if (offerToken != null && !offerToken.isEmpty()) item.setOfferToken(offerToken);
            BillingResult result = c.launchBillingFlow(activity, BillingFlowParams.newBuilder()
                    .setProductDetailsParamsList(Collections.singletonList(item.build())).build());
            if (!ok(result)) problem(result);
        }

        private void problem(BillingResult result) {
            if (result.getResponseCode() == BillingClient.BillingResponseCode.ITEM_ALREADY_OWNED) restore();
            else if (result.getResponseCode() != BillingClient.BillingResponseCode.USER_CANCELED) say(FAILED);
        }

        @Override
        public void onPurchasesUpdated(BillingResult result, List<Purchase> purchases) {
            if (!ok(result)) {
                problem(result);
                return;
            }
            if (purchases == null) return;
            boolean bought = false;
            for (Purchase p : purchases) {
                if (p.getPurchaseState() == Purchase.PurchaseState.PENDING) {
                    say(PENDING);
                } else if (purchased(activity, p)) {
                    if (owns(p, REMOTE)) report(activity, p);
                    bought = true;
                }
            }
            if (bought) hub.main.post(unlocked);
        }

        private void restore() {
            hub.main.post(() -> {
                status.setText(LOADING);
                refresh(activity, answered -> {
                    if (Gate.paid(activity)) {
                        unlocked.run();
                        return;
                    }
                    status.setText(answered ? "No purchase was found for this Google account."
                            : "Google Play did not answer. Try again.");
                    load(); // shows the pending message if that is the reason
                });
            });
        }
    }
}

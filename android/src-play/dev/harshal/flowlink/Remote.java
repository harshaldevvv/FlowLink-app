package dev.harshal.flowlink;

import android.app.Activity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.android.billingclient.api.BillingClient;
import com.android.billingclient.api.BillingClientStateListener;
import com.android.billingclient.api.BillingFlowParams;
import com.android.billingclient.api.BillingResult;
import com.android.billingclient.api.PendingPurchasesParams;
import com.android.billingclient.api.ProductDetails;
import com.android.billingclient.api.Purchase;
import com.android.billingclient.api.QueryProductDetailsParams;
import com.android.billingclient.api.QueryPurchasesParams;

import org.json.JSONObject;

import java.util.Collections;
import java.util.List;

/**
 * "Remote sync" card of the Google Play build: the flowlink_remote subscription (base plan yearly).
 * The app unlocks on Google Play's answer (Billing.java), but Remote sync itself is the relay's decision: it gets
 * the purchase token, checks it with Google, acknowledges the purchase and answers. See "Remote / relay" in PROTOCOL.md.
 */
final class Remote {
    private static final String PRODUCT = "flowlink_remote";

    private final Activity activity;
    private final Hub hub;
    private final LinearLayout card, plans;
    private final TextView status;
    private BillingClient billing;

    static View card(Activity a) {
        return new Remote(a).card;
    }

    private Remote(Activity a) {
        activity = a;
        hub = Hub.get(a);
        card = Ui.card(a);
        card.addView(Ui.title(a, "Remote sync"));
        card.addView(Ui.body(a, "Sync on different networks. Yearly, billed by Google Play."), Ui.below(a, 4));
        status = Ui.body(a, "");
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        card.addView(status, Ui.below(a, 8));
        plans = Ui.column(a);
        card.addView(plans);
        card.addView(Ui.button(a, "Manage subscription", Ui.QUIET, v -> Actions.openUrl(a,
                "https://play.google.com/store/account/subscriptions?sku=" + PRODUCT + "&package=" + a.getPackageName())),
                Ui.wrap(a, 4));

        Actions.remoteSwitch(a, card);
        if (hub.longCrypto() == null) {
            plans.addView(Actions.longKeyButton(a), Ui.wrap(a, 8));
            return;
        }
        card.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
            @Override public void onViewAttachedToWindow(View v) { connect(); }

            @Override public void onViewDetachedFromWindow(View v) {
                if (billing != null) billing.endConnection();
                billing = null;
            }
        });
    }

    private void say(String text) {
        hub.main.post(() -> status.setText(text));
    }

    private void connect() {
        if (billing != null) return;
        say("Checking Google Play…");
        billing = BillingClient.newBuilder(activity)
                .setListener(this::purchasesUpdated)
                .enablePendingPurchases(PendingPurchasesParams.newBuilder().enableOneTimeProducts().build())
                .enableAutoServiceReconnection()
                .build();
        billing.startConnection(new BillingClientStateListener() {
            @Override public void onBillingSetupFinished(BillingResult result) {
                if (result.getResponseCode() == BillingClient.BillingResponseCode.OK) findPurchase();
                else say("Google Play billing is not available on this phone right now.");
            }

            @Override public void onBillingServiceDisconnected() { }
        });
    }

    private void findPurchase() {
        BillingClient b = billing;
        if (b == null) return;
        b.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(BillingClient.ProductType.SUBS).build(),
                (result, purchases) -> {
                    if (result.getResponseCode() != BillingClient.BillingResponseCode.OK) {
                        say("Google Play did not answer. Open this screen again to retry.");
                    } else if (!handle(purchases)) {
                        showPlans();
                    }
                });
    }

    private void purchasesUpdated(BillingResult result, List<Purchase> purchases) {
        if (result.getResponseCode() == BillingClient.BillingResponseCode.OK && purchases != null) {
            for (Purchase p : purchases) if (p.getProducts().contains(PRODUCT)) Billing.purchased(activity, p);
            handle(purchases);
        }
        else if (result.getResponseCode() == BillingClient.BillingResponseCode.ITEM_ALREADY_OWNED) findPurchase();
        else if (result.getResponseCode() != BillingClient.BillingResponseCode.USER_CANCELED)
            say("The purchase did not go through. If you were charged, open this screen again to restore it.");
    }

    /** True when there is a Remote purchase to act on. */
    private boolean handle(List<Purchase> purchases) {
        for (Purchase p : purchases) {
            if (!p.getProducts().contains(PRODUCT)) continue;
            hub.main.post(plans::removeAllViews);
            if (p.getPurchaseState() == Purchase.PurchaseState.PURCHASED) report(p.getPurchaseToken());
            else say("Your payment is pending in Google Play.");
            return true;
        }
        return false;
    }

    private void showPlans() {
        BillingClient b = billing;
        if (b == null) return;
        QueryProductDetailsParams.Product product = QueryProductDetailsParams.Product.newBuilder()
                .setProductId(PRODUCT).setProductType(BillingClient.ProductType.SUBS).build();
        b.queryProductDetailsAsync(QueryProductDetailsParams.newBuilder()
                .setProductList(Collections.singletonList(product)).build(), (result, found) -> hub.main.post(() -> {
            plans.removeAllViews();
            for (ProductDetails details : found.getProductDetailsList()) {
                List<ProductDetails.SubscriptionOfferDetails> offers = details.getSubscriptionOfferDetails();
                if (offers == null) continue;
                for (String plan : new String[]{"yearly"}) {
                    for (ProductDetails.SubscriptionOfferDetails offer : offers) {
                        if (!plan.equals(offer.getBasePlanId()) || offer.getOfferId() != null) continue;
                        List<ProductDetails.PricingPhase> phases = offer.getPricingPhases().getPricingPhaseList();
                        if (phases.isEmpty()) continue;
                        String price = phases.get(phases.size() - 1).getFormattedPrice();
                        String label = price + " a year";
                        plans.addView(Ui.button(activity, label, Ui.PRIMARY, v -> buy(plan, details, offer.getOfferToken())),
                                Ui.below(activity, 8));
                    }
                }
            }
            status.setText(plans.getChildCount() > 0 ? "" : "Subscriptions are not available yet.");
        }));
    }

    private void buy(String plan, ProductDetails details, String offerToken) {
        Analytics.click(activity, "buy_" + plan, "settings");
        BillingClient b = billing;
        if (b == null) return;
        Billing.buying(activity, "remote_" + plan);
        b.launchBillingFlow(activity, BillingFlowParams.newBuilder().setProductDetailsParamsList(Collections.singletonList(
                BillingFlowParams.ProductDetailsParams.newBuilder().setProductDetails(details).setOfferToken(offerToken).build()))
                .build());
    }

    private void report(String purchaseToken) {
        say("Confirming your subscription…");
        hub.pool.execute(() -> say(report(hub, purchaseToken)));
    }

    /** Hands the purchase to the relay and returns what to tell the user. Blocks. The token is never logged. */
    static String report(Hub hub, String purchaseToken) {
        Crypto crypto = hub.longCrypto();
        if (crypto == null) return "Upgrade your key to use Remote.";
        try {
            RelayClient.requestSession(PlayConfig.RELAY_URL, hub.deviceId, new Seal(crypto).groupSecret,
                    license(purchaseToken));
            hub.remoteChanged();
            return "✓ Your Remote subscription is confirmed.";
        } catch (RelayClient.Refused e) {
            return e.getMessage() + ". Open this screen again to retry.";
        } catch (Exception e) {
            return "Could not reach the FlowLink relay to confirm your subscription. Open this screen again to retry.";
        }
    }

    static JSONObject license(String purchaseToken) throws org.json.JSONException {
        return new JSONObject().put("kind", "play").put("purchaseToken", purchaseToken);
    }
}

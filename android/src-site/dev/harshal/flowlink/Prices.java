package dev.harshal.flowlink;

import android.content.Context;
import android.telephony.TelephonyManager;

import java.text.NumberFormat;
import java.util.Currency;
import java.util.Locale;

/** What the website checkout charges in this phone's country. Must match site/src/prices.json. */
final class Prices {
    final String currency;
    final int lifetime, was, year;

    private Prices(String currency, int lifetime, int was, int year) {
        this.currency = currency;
        this.lifetime = lifetime;
        this.was = was;
        this.year = year;
    }

    static Prices of(Context c) {
        TelephonyManager phone = (TelephonyManager) c.getSystemService(Context.TELEPHONY_SERVICE);
        String country = phone == null ? "" : phone.getNetworkCountryIso();
        if (country == null || country.isEmpty()) country = Locale.getDefault().getCountry();
        country = country.toUpperCase(Locale.ROOT);
        if (country.equals("PL")) return new Prices("PLN", 49, 75, 69);
        if (country.equals("MX")) return new Prices("MXN", 229, 350, 299);
        if (country.equals("BR")) return new Prices("BRL", 49, 75, 65);
        if (country.equals("TR")) return new Prices("TRY", 399, 609, 499);
        if (country.equals("ZA")) return new Prices("ZAR", 159, 243, 199);
        if (country.equals("IN")) return new Prices("INR", 599, 914, 699);
        if (country.equals("ID")) return new Prices("IDR", 99000, 151000, 129000);
        if (country.equals("VN")) return new Prices("VND", 159000, 243000, 199000);
        if (country.equals("PH")) return new Prices("PHP", 349, 533, 449);
        if (country.equals("PK")) return new Prices("USD", 7, 11, 8);
        if (country.equals("BD")) return new Prices("USD", 7, 11, 8);
        if (country.equals("EG")) return new Prices("USD", 7, 11, 8);
        if (country.equals("NG")) return new Prices("USD", 7, 11, 8);
        return new Prices("USD", 19, 29, 24);
    }

    String show(int amount) {
        if (currency.equals("USD")) return "US$" + amount;
        NumberFormat f = NumberFormat.getCurrencyInstance();
        f.setCurrency(Currency.getInstance(currency));
        f.setMinimumFractionDigits(0);
        f.setMaximumFractionDigits(0);
        return f.format(amount);
    }
}

package dev.harshal.flowlink;

import android.app.Activity;
import android.app.UiModeManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.os.Build;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** The brand look (brand/tokens.json) built from plain views, so the app stays small. */
final class Ui {
    private Ui() { }

    static final int PRIMARY = 0, SOFT = 1, QUIET = 2;

    static int dp(Context c, float v) {
        return Math.round(v * c.getResources().getDisplayMetrics().density);
    }

    /** Applies the Dark mode switch. Until it is touched, the app follows the phone. */
    static Context themed(Context base) {
        SharedPreferences p = base.getSharedPreferences("flowlink", Context.MODE_PRIVATE);
        if (!p.contains("dark")) return base;
        Configuration c = new Configuration(base.getResources().getConfiguration());
        c.uiMode = c.uiMode & ~Configuration.UI_MODE_NIGHT_MASK
                | (p.getBoolean("dark", false) ? Configuration.UI_MODE_NIGHT_YES : Configuration.UI_MODE_NIGHT_NO);
        return base.createConfigurationContext(c);
    }

    static boolean isDark(Context c) {
        return (c.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
    }

    static void setDark(Activity a, boolean on) {
        Hub.get(a).setFlag("dark", on);
        if (Build.VERSION.SDK_INT >= 31) // also themes the splash screen
            a.getSystemService(UiModeManager.class)
                    .setApplicationNightMode(on ? UiModeManager.MODE_NIGHT_YES : UiModeManager.MODE_NIGHT_NO);
        a.recreate();
    }

    static int color(Context c, int id) {
        return c.getColor(id);
    }

    static Typeface medium(Context c) { return c.getResources().getFont(R.font.manrope_medium); }

    static Typeface bold(Context c) { return c.getResources().getFont(R.font.manrope_bold); }

    static Typeface heavy(Context c) { return c.getResources().getFont(R.font.manrope_heavy); }

    static TextView text(Context c, CharSequence s, float sp, Typeface face, int colorId) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(sp);
        t.setTypeface(face);
        t.setTextColor(color(c, colorId));
        return t;
    }

    static TextView title(Context c, CharSequence s) {
        TextView t = text(c, s, 17, bold(c), R.color.text);
        t.setAccessibilityHeading(true);
        return t;
    }

    static TextView body(Context c, CharSequence s) {
        TextView t = text(c, s, 14, medium(c), R.color.text_muted);
        t.setLineSpacing(0, 1.2f);
        return t;
    }

    static GradientDrawable shape(Context c, int fill, float radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(c, radiusDp));
        return g;
    }

    static Drawable ripple(Context c, Drawable content, float radiusDp) {
        return new RippleDrawable(ColorStateList.valueOf((color(c, R.color.text) & 0x00FFFFFF) | 0x22000000),
                content, shape(c, 0xFFFFFFFF, radiusDp));
    }

    static Button button(Context c, String label, int style, View.OnClickListener l) {
        Button b = new Button(c);
        b.setText(label);
        b.setAllCaps(false);
        b.setTypeface(bold(c));
        b.setTextSize(15);
        b.setTextColor(color(c, style == PRIMARY ? R.color.on_primary : R.color.link));
        int fill = style == PRIMARY ? color(c, R.color.primary) : style == SOFT ? color(c, R.color.primary_soft) : 0;
        b.setBackground(ripple(c, shape(c, fill, 10), 10));
        b.setMinHeight(dp(c, 48));
        b.setMinimumHeight(dp(c, 48));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setPadding(dp(c, 18), dp(c, 8), dp(c, 18), dp(c, 8));
        b.setStateListAnimator(null);
        b.setOnClickListener(l);
        return b;
    }

    /** A 48dp icon-only button; the label is what screen readers say. */
    static ImageButton iconButton(Context c, int icon, String label, int tint, int fill, View.OnClickListener l) {
        ImageButton b = new ImageButton(c);
        b.setImageResource(icon);
        b.setImageTintList(ColorStateList.valueOf(color(c, tint)));
        b.setContentDescription(label);
        b.setTooltipText(label);
        b.setScaleType(ImageView.ScaleType.CENTER);
        b.setBackground(ripple(c, shape(c, fill == 0 ? 0 : color(c, fill), 24), 24));
        b.setLayoutParams(new LinearLayout.LayoutParams(dp(c, 48), dp(c, 48)));
        b.setOnClickListener(l);
        return b;
    }

    /** An icon in a soft rounded tile (decoration only). */
    static ImageView badge(Context c, int icon, int tint, int fill, int sizeDp) {
        ImageView v = new ImageView(c);
        v.setImageResource(icon);
        v.setImageTintList(ColorStateList.valueOf(color(c, tint)));
        v.setScaleType(ImageView.ScaleType.CENTER);
        v.setBackground(shape(c, color(c, fill), 12));
        v.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(c, sizeDp), dp(c, sizeDp)));
        return v;
    }

    static EditText field(Context c, String hint) {
        EditText e = new EditText(c);
        e.setHint(hint);
        e.setSingleLine(true);
        e.setTextColor(color(c, R.color.text));
        e.setHintTextColor(color(c, R.color.text_muted));
        GradientDrawable bg = shape(c, color(c, R.color.surface), 6);
        bg.setStroke(dp(c, 1), color(c, R.color.border_strong));
        e.setBackground(bg);
        e.setPadding(dp(c, 14), dp(c, 14), dp(c, 14), dp(c, 14));
        return e;
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    static LinearLayout row(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    static LinearLayout card(Context c) {
        LinearLayout l = column(c);
        l.setPadding(dp(c, 18), dp(c, 16), dp(c, 18), dp(c, 16));
        GradientDrawable bg = shape(c, color(c, R.color.surface), 16);
        bg.setStroke(dp(c, 1), color(c, R.color.border));
        l.setBackground(bg);
        return l;
    }

    /** Full width, with space above. */
    static LinearLayout.LayoutParams below(Context c, int topDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(c, topDp);
        return lp;
    }

    /** As wide as the content, with space above. */
    static LinearLayout.LayoutParams wrap(Context c, int topDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
        lp.topMargin = dp(c, topDp);
        return lp;
    }

    /** Sets a scrolling page with a centred column no wider than maxDp, and returns that column. */
    static LinearLayout page(Activity a, int maxDp) {
        ScrollView scroll = new ScrollView(a);
        scroll.setFillViewport(true);
        scroll.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets.consumeSystemWindowInsets();
        });
        LinearLayout outer = column(a);
        outer.setGravity(Gravity.CENTER_HORIZONTAL);
        LinearLayout col = column(a);
        col.setPadding(dp(a, 20), dp(a, 12), dp(a, 20), dp(a, 28));
        int width = a.getResources().getConfiguration().screenWidthDp > maxDp ? dp(a, maxDp) : -1;
        outer.addView(col, new LinearLayout.LayoutParams(width, -2));
        scroll.addView(outer);
        a.setContentView(scroll);
        return col;
    }
}

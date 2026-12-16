package dev.harshal.flowlink;

import android.net.Uri;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.MediaController;
import android.widget.VideoView;

/**
 * The setup video, streamed from the website (not bundled). A new user sees it playing on the home screen; once it
 * ended, was closed or failed to load, it collapses to a small "Watch setup video" button.
 */
final class Tutorial {
    private static final String URL = "https://flowlink.harshal.dev/tutorial/android.mp4";
    private static final String SEEN = "tutorialSeen";

    private Tutorial() {}

    /** Puts the video (first run) or its button into box. Safe to call once; the box is left alone afterwards. */
    static void attach(android.app.Activity a, LinearLayout box) {
        Hub hub = Hub.get(a);
        if (hub.flag(SEEN, false)) button(a, box);
        else player(a, box, hub);
    }

    private static void button(android.app.Activity a, LinearLayout box) {
        box.removeAllViews();
        box.addView(Ui.button(a, "Watch setup video", Ui.QUIET, v -> {
            player(a, box, Hub.get(a));
        }), Ui.below(a, 8));
    }

    private static void player(android.app.Activity a, LinearLayout box, Hub hub) {
        box.removeAllViews();
        LinearLayout card = Ui.card(a);
        LinearLayout head = Ui.row(a);
        head.addView(Ui.title(a, "Setup video"), new LinearLayout.LayoutParams(0, -2, 1));
        Runnable done = () -> {
            hub.setFlag(SEEN, true);
            button(a, box);
        };
        head.addView(Ui.button(a, "Close", Ui.QUIET, v -> done.run()));
        card.addView(head);
        VideoView video = new VideoView(a);
        MediaController controls = new MediaController(a);
        controls.setAnchorView(video);
        video.setMediaController(controls);
        video.setOnCompletionListener(m -> done.run());
        video.setOnErrorListener((m, what, extra) -> {
            box.removeAllViews(); // offline or unreachable: show nothing, try again next start
            return true;
        });
        video.setVideoURI(Uri.parse(URL));
        video.setOnPreparedListener(m -> video.start());
        card.addView(video, new LinearLayout.LayoutParams(-1, Ui.dp(a, 220)));
        box.addView(card, Ui.below(a, 12));
    }
}

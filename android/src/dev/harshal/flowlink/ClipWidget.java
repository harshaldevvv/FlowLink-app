package dev.harshal.flowlink;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.Context;
import android.content.Intent;
import android.widget.RemoteViews;

/** Home screen widget: one "Send clipboard" button. */
public class ClipWidget extends AppWidgetProvider {
    @Override
    public void onUpdate(Context c, AppWidgetManager manager, int[] ids) {
        PendingIntent send = PendingIntent.getActivity(c, 4,
                new Intent(c, ClipSendActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        RemoteViews views = new RemoteViews(c.getPackageName(), R.layout.widget_send);
        views.setOnClickPendingIntent(R.id.widget_send, send);
        manager.updateAppWidget(ids, views);
    }
}

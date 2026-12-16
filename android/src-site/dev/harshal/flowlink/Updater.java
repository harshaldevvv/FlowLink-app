package dev.harshal.flowlink;

import android.app.Activity;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.view.View;
import android.widget.LinearLayout;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import javax.net.ssl.HttpsURLConnection;

/**
 * In-app updater for the website direct-APK flavour only.
 * Verifies size, SHA-256, package identity, versionCode and signing certificate before opening PackageInstaller.
 */
final class Updater {
    private Updater() { }

    static final String VERIFY_FAILED = "Update could not be verified";

    private static final long DAY_MS = 24L * 60 * 60 * 1000L;
    /** Automatic checks run at most this often, so a new release shows up the next time the app is opened. */
    private static final long CHECK_EVERY_MS = 15L * 60 * 1000L;
    private static final int CONNECT_TIMEOUT_MS = 15_000;
    private static final int READ_TIMEOUT_MS = 30_000;
    private static final int NOTIF_UPDATE = 2;

    private static final String PREF_LAST_CHECK = "updLastCheck";
    private static final String PREF_SNOOZE_UNTIL = "updSnoozeUntil";
    private static final String PREF_NOTIFIED_VER = "updNotifiedVer";
    private static final String PREF_CACHED_JSON = "updCachedJson";

    private static final int STATE_IDLE = 0, STATE_DOWNLOADING = 1, STATE_INSTALLING = 2;

    private static final Object LOCK = new Object();
    private static UpdateRules.Info available;
    private static boolean loadedCache;
    private static boolean checking;
    private static int state = STATE_IDLE;
    private static int progressPct;
    private static long installingSince;
    private static String bannerError;

    interface Callback {
        void done(boolean updateAvailable, String error);
    }

    interface ProgressCallback {
        void onProgress(int percent);
    }

    private static final class VerifyException extends Exception {
        VerifyException() { super(VERIFY_FAILED); }
    }

    static boolean supported() {
        return true;
    }

    static void snooze(Context c) {
        if (c == null) return;
        Hub hub = Hub.get(c);
        long until = System.currentTimeMillis() + DAY_MS;
        synchronized (LOCK) {
            bannerError = null;
            hub.prefs.edit().putLong(PREF_SNOOZE_UNTIL, until).apply();
        }
        hub.changed();
    }

    static void checkIfDue(Context c, boolean force, Callback cb) {
        if (c == null) return;
        Context app = c.getApplicationContext();
        Hub hub = Hub.get(app);
        hub.pool.execute(() -> {
            long now = System.currentTimeMillis();
            synchronized (LOCK) {
                loadCachedLocked(app, hub);
                if (!force) {
                    long last = hub.prefs.getLong(PREF_LAST_CHECK, 0);
                    long snooze = hub.prefs.getLong(PREF_SNOOZE_UNTIL, 0);
                    boolean throttled = (now >= last && now - last < CHECK_EVERY_MS) || now < snooze;
                    if (throttled || checking) {
                        boolean has = available != null && now >= snooze;
                        postCallback(hub, cb, has, null);
                        return;
                    }
                    checking = true;
                } else {
                    bannerError = null;
                    hub.prefs.edit().putLong(PREF_SNOOZE_UNTIL, 0).apply();
                }
            }
            UpdateRules.Info found = null;
            String err = null;
            try {
                String body = fetchManifest();
                UpdateRules.Info parsed = UpdateRules.parse(body);
                if (parsed == null) {
                    err = VERIFY_FAILED;
                } else if (isNewerThanInstalled(app, parsed)) {
                    found = parsed;
                }
            } catch (VerifyException e) {
                err = VERIFY_FAILED;
            } catch (IOException e) {
                err = "Could not check for updates. Check your internet connection.";
            } catch (Exception e) {
                err = VERIFY_FAILED;
            } finally {
                long doneAt = System.currentTimeMillis();
                boolean notify = false;
                synchronized (LOCK) {
                    if (!force) checking = false;
                    hub.prefs.edit().putLong(PREF_LAST_CHECK, doneAt).apply();
                    if (err == null) {
                        available = found;
                        if (found != null) {
                            hub.prefs.edit().putString(PREF_CACHED_JSON, toJson(found)).apply();
                            notify = true;
                        } else {
                            hub.prefs.edit().remove(PREF_CACHED_JSON).apply();
                        }
                    }
                }
                if (notify && found != null) {
                    notifyOnce(app, hub, found);
                }
                if (err == null || force) {
                    hub.changed();
                }
                boolean hasUpdate;
                synchronized (LOCK) {
                    hasUpdate = available != null;
                }
                postCallback(hub, cb, hasUpdate, force ? err : null);
            }
        });
    }

    static View banner(Activity a) {
        if (a == null) return null;
        Context app = a.getApplicationContext();
        Hub hub = Hub.get(app);
        UpdateRules.Info info;
        int curState;
        int pct;
        String err;
        long now = System.currentTimeMillis();
        synchronized (LOCK) {
            loadCachedLocked(app, hub);
            if (available != null && !isNewerThanInstalled(app, available)) {
                available = null;
                bannerError = null;
                state = STATE_IDLE;
                hub.prefs.edit().remove(PREF_CACHED_JSON).apply();
            }
            if (state == STATE_INSTALLING && now - installingSince > 60_000L) {
                state = STATE_IDLE;
            }
            long snoozeUntil = hub.prefs.getLong(PREF_SNOOZE_UNTIL, 0);
            if (available == null) return null;
            if (state == STATE_IDLE && now < snoozeUntil) return null;
            info = available;
            curState = state;
            pct = progressPct;
            err = bannerError;
        }

        LinearLayout card = Ui.card(a);
        card.addView(Ui.title(a, "FlowLink " + info.version + " is available"));
        if (curState == STATE_DOWNLOADING) {
            card.addView(Ui.body(a, "Downloading " + pct + "%"), Ui.below(a, 4));
            return card;
        }
        if (curState == STATE_INSTALLING) {
            card.addView(Ui.body(a, "Opening installer"), Ui.below(a, 4));
            return card;
        }
        if (err != null && !err.isEmpty()) {
            card.addView(Ui.text(a, err, 14, Ui.medium(a), R.color.danger), Ui.below(a, 4));
        } else if (!info.notes.isEmpty()) {
            card.addView(Ui.body(a, info.notes), Ui.below(a, 4));
        }
        LinearLayout buttons = Ui.row(a);
        buttons.addView(Ui.button(a, "Download now", Ui.PRIMARY, v -> download(a, info, null)));
        buttons.addView(Ui.button(a, "Later", Ui.QUIET, v -> snooze(a)));
        card.addView(buttons, Ui.below(a, 10));
        return card;
    }

    static void download(Context c, UpdateRules.Info info, ProgressCallback progress) {
        if (c == null || info == null) return;
        Context app = c.getApplicationContext();
        Hub hub = Hub.get(app);
        synchronized (LOCK) {
            if (state == STATE_DOWNLOADING || state == STATE_INSTALLING) return;
            state = STATE_DOWNLOADING;
            progressPct = 0;
            bannerError = null;
        }
        hub.changed();
        if (progress != null) hub.main.post(() -> progress.onProgress(0));

        hub.pool.execute(() -> {
            File dir = new File(app.getCacheDir(), "updates");
            if (!dir.exists() && !dir.mkdirs()) {
                failDownload(hub, "Not enough storage space for the update.");
                return;
            }
            cleanDir(dir);
            File apkFile = new File(dir, "update-" + info.versionCode + ".apk");
            try {
                if (info.size < 1 || info.size > UpdateRules.MAX_APK_BYTES || !UpdateRules.validDownloadUrl(info.url)) {
                    throw new VerifyException();
                }
                String streamedSha = streamApk(info, apkFile, hub, progress);
                verifyApk(app, info, apkFile, streamedSha);
                synchronized (LOCK) {
                    state = STATE_INSTALLING;
                    installingSince = System.currentTimeMillis();
                    bannerError = null;
                }
                hub.changed();
                openInstaller(app, hub, info, apkFile);
            } catch (VerifyException e) {
                apkFile.delete();
                failDownload(hub, VERIFY_FAILED);
            } catch (IOException e) {
                apkFile.delete();
                failDownload(hub, "Download failed. Check your internet connection.");
            } catch (Exception e) {
                apkFile.delete();
                failDownload(hub, "Could not open the installer.");
            } finally {
                apkFile.delete();
            }
        });
    }

    static void onInstallResult(Context c, boolean ok, String msg) {
        if (c == null) return;
        Hub hub = Hub.get(c);
        synchronized (LOCK) {
            state = STATE_IDLE;
            progressPct = 0;
            bannerError = ok ? null : msg;
        }
        if (ok) {
            hub.log("Update installed");
        } else if (msg != null && !msg.isEmpty()) {
            hub.log(msg);
        }
        hub.changed();
    }

    private static void failDownload(Hub hub, String msg) {
        synchronized (LOCK) {
            state = STATE_IDLE;
            progressPct = 0;
            bannerError = msg;
        }
        hub.log("Update failed: " + msg);
        hub.changed();
    }

    private static void postCallback(Hub hub, Callback cb, boolean hasUpdate, String error) {
        if (cb != null) hub.main.post(() -> cb.done(hasUpdate, error));
    }

    private static void loadCachedLocked(Context app, Hub hub) {
        if (loadedCache) return;
        loadedCache = true;
        String json = hub.prefs.getString(PREF_CACHED_JSON, null);
        if (json == null) return;
        UpdateRules.Info parsed = UpdateRules.parse(json);
        if (parsed != null && isNewerThanInstalled(app, parsed)) {
            available = parsed;
        } else {
            hub.prefs.edit().remove(PREF_CACHED_JSON).apply();
        }
    }

    private static boolean isNewerThanInstalled(Context app, UpdateRules.Info info) {
        if (info == null) return false;
        try {
            PackageInfo self = app.getPackageManager().getPackageInfo(app.getPackageName(), 0);
            String curName = self.versionName != null ? self.versionName : "0.0.0";
            long curCode = self.getLongVersionCode();
            return UpdateRules.newerCode(curCode, info.versionCode)
                    && UpdateRules.isNewer(curName, info.version);
        } catch (Exception e) {
            return false;
        }
    }

    private static HttpsURLConnection openHttps(String urlStr, boolean isManifest) throws IOException, VerifyException {
        if (isManifest) {
            if (!UpdateRules.MANIFEST_URL.equals(urlStr)) throw new VerifyException();
        } else {
            if (!UpdateRules.validDownloadUrl(urlStr)) throw new VerifyException();
        }
        URL url = new URL(urlStr);
        if (!"https".equals(url.getProtocol()) || !UpdateRules.HOST.equals(url.getHost())
                || url.getUserInfo() != null || url.getPort() != -1) {
            throw new VerifyException();
        }
        URLConnection raw = url.openConnection();
        if (!(raw instanceof HttpsURLConnection)) {
            throw new VerifyException();
        }
        HttpsURLConnection con = (HttpsURLConnection) raw;
        con.setInstanceFollowRedirects(false);
        con.setConnectTimeout(CONNECT_TIMEOUT_MS);
        con.setReadTimeout(READ_TIMEOUT_MS);
        con.setUseCaches(false);
        con.setRequestMethod("GET");
        int code = con.getResponseCode();
        if (code >= 300 && code < 400) {
            con.disconnect();
            throw new VerifyException();
        }
        if (code != 200) {
            con.disconnect();
            throw new IOException("HTTP " + code);
        }
        URL actual = con.getURL();
        if (actual == null || !"https".equals(actual.getProtocol()) || !UpdateRules.HOST.equals(actual.getHost())) {
            con.disconnect();
            throw new VerifyException();
        }
        return con;
    }

    private static String fetchManifest() throws IOException, VerifyException {
        HttpsURLConnection con = openHttps(UpdateRules.MANIFEST_URL, true);
        try {
            long len = con.getContentLengthLong();
            if (len > UpdateRules.MAX_MANIFEST_BYTES) throw new VerifyException();
            try (InputStream in = con.getInputStream()) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    if (out.size() > UpdateRules.MAX_MANIFEST_BYTES) throw new VerifyException();
                }
                return new String(out.toByteArray(), StandardCharsets.UTF_8);
            }
        } finally {
            con.disconnect();
        }
    }

    private static String streamApk(UpdateRules.Info info, File dst, Hub hub, ProgressCallback progress)
            throws Exception {
        HttpsURLConnection con = openHttps(info.url, false);
        try {
            long declared = con.getContentLengthLong();
            if (declared > 0 && declared != info.size) throw new VerifyException();
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            long total = 0;
            int lastPct = 0;
            try (InputStream in = con.getInputStream();
                 FileOutputStream out = new FileOutputStream(dst)) {
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = in.read(buf)) != -1) {
                    total += n;
                    if (total > info.size || total > UpdateRules.MAX_APK_BYTES) {
                        throw new VerifyException();
                    }
                    md.update(buf, 0, n);
                    out.write(buf, 0, n);
                    int pct = (int) ((total * 100L) / info.size);
                    if (pct != lastPct) {
                        lastPct = pct;
                        synchronized (LOCK) {
                            progressPct = pct;
                        }
                        hub.changed();
                        if (progress != null) {
                            final int report = pct;
                            hub.main.post(() -> progress.onProgress(report));
                        }
                    }
                }
                out.flush();
                out.getFD().sync();
            }
            if (total != info.size) throw new VerifyException();
            return UpdateRules.hex(md.digest());
        } finally {
            con.disconnect();
        }
    }

    private static void verifyApk(Context app, UpdateRules.Info info, File apkFile, String streamedSha)
            throws Exception {
        // (1) exact byte count
        if (!apkFile.isFile() || apkFile.length() != info.size) {
            throw new VerifyException();
        }
        // (2) streamed SHA-256 constant-time match
        if (!UpdateRules.sameHash(streamedSha, info.sha256)) {
            throw new VerifyException();
        }
        // (3) archive package name and versionCode
        PackageManager pm = app.getPackageManager();
        PackageInfo archive = pm.getPackageArchiveInfo(
                apkFile.getAbsolutePath(), PackageManager.GET_SIGNING_CERTIFICATES);
        if (archive == null || !app.getPackageName().equals(archive.packageName)) {
            throw new VerifyException();
        }
        PackageInfo installed = pm.getPackageInfo(
                app.getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
        long installedCode = installed.getLongVersionCode();
        long archiveCode = archive.getLongVersionCode();
        if (archiveCode != info.versionCode || !UpdateRules.newerCode(installedCode, archiveCode)) {
            throw new VerifyException();
        }
        // (4) signing certificate SHA-256 matches both the installed app and manifest cert_sha256
        String installedCert = singleSignerSha256(installed);
        String archiveCert = singleSignerSha256(archive);
        if (installedCert == null || archiveCert == null
                || !UpdateRules.sameHash(archiveCert, installedCert)
                || !UpdateRules.sameHash(archiveCert, info.certSha256)) {
            throw new VerifyException();
        }
    }

    private static String singleSignerSha256(PackageInfo pkg) throws Exception {
        if (pkg == null || pkg.signingInfo == null) return null;
        SigningInfo si = pkg.signingInfo;
        if (si.hasMultipleSigners()) return null;
        Signature[] signers = si.getApkContentsSigners();
        if (signers == null || signers.length != 1 || signers[0] == null) return null;
        byte[] cert = signers[0].toByteArray();
        if (cert == null || cert.length == 0) return null;
        return UpdateRules.hex(MessageDigest.getInstance("SHA-256").digest(cert));
    }

    private static void openInstaller(Context app, Hub hub, UpdateRules.Info info, File apkFile) throws Exception {
        PackageInstaller installer = app.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(app.getPackageName());
        params.setSize(info.size);

        int sessionId = installer.createSession(params);
        boolean committed = false;
        try (PackageInstaller.Session session = installer.openSession(sessionId)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            long written = 0;
            try (InputStream in = new FileInputStream(apkFile);
                 OutputStream out = session.openWrite("base.apk", 0, info.size)) {
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = in.read(buf)) != -1) {
                    written += n;
                    if (written > info.size) throw new VerifyException();
                    md.update(buf, 0, n);
                    out.write(buf, 0, n);
                }
                if (written != info.size || !UpdateRules.sameHash(UpdateRules.hex(md.digest()), info.sha256)) {
                    throw new VerifyException();
                }
                session.fsync(out);
            }
            Intent callback = new Intent(app, UpdateStatusReceiver.class).setPackage(app.getPackageName());
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= 31) {
                flags |= PendingIntent.FLAG_MUTABLE;
            }
            PendingIntent pi = PendingIntent.getBroadcast(app, sessionId, callback, flags);
            session.commit(pi.getIntentSender());
            committed = true;
        } finally {
            if (!committed) {
                try {
                    installer.abandonSession(sessionId);
                } catch (Exception e) {
                    hub.log("Could not clean up installer session: " + e.getMessage());
                }
            }
        }
    }

    private static void notifyOnce(Context app, Hub hub, UpdateRules.Info info) {
        synchronized (LOCK) {
            if (info.version.equals(hub.prefs.getString(PREF_NOTIFIED_VER, ""))) return;
        }
        NotificationManager nm = app.getSystemService(NotificationManager.class);
        if (nm == null || !nm.areNotificationsEnabled()) return;
        try {
            PendingIntent open = PendingIntent.getActivity(app, NOTIF_UPDATE,
                    new Intent(app, MainActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            Notification notif = new Notification.Builder(app, Hub.CH_TRANSFER)
                    .setSmallIcon(R.drawable.ic_stat_flowlink)
                    .setColor(app.getColor(R.color.primary))
                    .setContentTitle("FlowLink " + info.version + " is available")
                    .setContentText("Tap to open FlowLink and update")
                    .setContentIntent(open)
                    .setAutoCancel(true)
                    .build();
            nm.notify(NOTIF_UPDATE, notif);
            synchronized (LOCK) {
                hub.prefs.edit().putString(PREF_NOTIFIED_VER, info.version).apply();
            }
        } catch (RuntimeException e) {
            hub.log("Could not post update notification: " + e.getMessage());
        }
    }

    private static void cleanDir(File dir) {
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) f.delete();
    }

    private static String toJson(UpdateRules.Info info) {
        try {
            JSONObject a = new JSONObject()
                    .put("version", info.version)
                    .put("versionCode", info.versionCode)
                    .put("url", info.url)
                    .put("sha256", info.sha256)
                    .put("size", info.size)
                    .put("cert_sha256", info.certSha256)
                    .put("notes", info.notes);
            return new JSONObject().put("android", a).toString();
        } catch (Exception e) {
            return "";
        }
    }
}

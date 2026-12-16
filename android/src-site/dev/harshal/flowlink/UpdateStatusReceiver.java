package dev.harshal.flowlink;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;

/** Handles PackageInstaller session callbacks for the direct-APK website flavour. */
public class UpdateStatusReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        if (c == null || intent == null) return;
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
            if (confirm == null) {
                Updater.onInstallResult(c, false, "Could not open the installer.");
                return;
            }
            try {
                confirm.removeFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                        | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                        | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
                        | Intent.FLAG_GRANT_PREFIX_URI_PERMISSION);
                confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                c.startActivity(confirm);
            } catch (Exception e) {
                Updater.onInstallResult(c, false, "Could not open the installer.");
            }
            return;
        }
        if (status == PackageInstaller.STATUS_SUCCESS) {
            Updater.onInstallResult(c, true, null);
            return;
        }
        if (status == PackageInstaller.STATUS_FAILURE_ABORTED) {
            Updater.onInstallResult(c, false, "Update cancelled.");
            return;
        }
        if (status == PackageInstaller.STATUS_FAILURE_STORAGE) {
            Updater.onInstallResult(c, false, "Not enough storage space for the update.");
            return;
        }
        if (status == PackageInstaller.STATUS_FAILURE_BLOCKED) {
            Updater.onInstallResult(c, false, "Installation was blocked by Android settings.");
            return;
        }
        if (status == PackageInstaller.STATUS_FAILURE_CONFLICT
                || status == PackageInstaller.STATUS_FAILURE_INCOMPATIBLE
                || status == PackageInstaller.STATUS_FAILURE_INVALID) {
            Updater.onInstallResult(c, false, Updater.VERIFY_FAILED);
            return;
        }
        Updater.onInstallResult(c, false, "Update could not be installed.");
    }
}

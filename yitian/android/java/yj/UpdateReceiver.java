package yj;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** PackageInstaller 会话状态广播 → 拉起系统确认界面/回报结果。 */
public final class UpdateReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        Updater.onInstallStatus(c, i);
    }
}

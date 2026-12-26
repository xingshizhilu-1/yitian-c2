package yj;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;
import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.HashMap;
import java.util.Map;

/** F1 Android 热更新：manifest 验签、HTTPS 下载或带内分块、sha256 校验、PackageInstaller 会话。 */
public final class Updater {
    private static final HashMap<String, ByteArrayOutputStream> BUFS = new HashMap<String, ByteArrayOutputStream>();
    private static final HashMap<String, Map<Object, Object>> META = new HashMap<String, Map<Object, Object>>();
    private static final HashMap<String, Long> SEQ = new HashMap<String, Long>();

    private Updater() { }

    static void status(String uid, String stage, String err) {
        Map<Object, Object> b = new HashMap<Object, Object>();
        b.put("event", "update_status");
        b.put("update_id", uid);
        b.put("stage", stage);
        b.put("err", err == null ? "" : err);
        try {
            Agent.Transport t = Agent.transport;
            if (t != null) t.send(Proto.envelope(Proto.MSG_EVENT, b, 0));
        } catch (Throwable ignored) { }
    }

    private static boolean verify(Map<Object, Object> m) {
        try {
            byte[] psk = Proto.derivePsk(Crypto.unhex(Cfg.SERVER_PUB_HEX), Crypto.unhex(Cfg.BUILD_TOKEN_HEX));
            byte[] key = Crypto.hkdfSha256(psk, new byte[0], "yitian-update-v1".getBytes("UTF-8"), 32);
            long size = Agent.toLong(m.get("size"), 0);
            String text = Agent.str(m.get("update_id")) + "|" + Agent.str(m.get("target_build_id")) + "|" +
                    Agent.str(m.get("lang")) + "|" + Agent.str(m.get("platform")) + "|" +
                    Agent.str(m.get("arch")) + "|" + Agent.str(m.get("sha256")) + "|" + size;
            byte[] mac = Crypto.hmacSha256(key, text.getBytes("UTF-8"));
            byte[] got = Crypto.unhex(Agent.str(m.get("sig")));
            return java.security.MessageDigest.isEqual(mac, got);
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean valid(Map<Object, Object> m) {
        if (m == null) return false;
        String target = Agent.str(m.get("target_build_id")).toLowerCase();
        if (!target.equals(Cfg.BUILD_ID_HEX.toLowerCase())) return false;
        if (!"apk".equals(Agent.str(m.get("lang"))) || !"android".equals(Agent.str(m.get("platform")))) return false;
        return verify(m);
    }

    public static void handleUpdate(Map<Object, Object> body) {
        final Map<Object, Object> m = Agent.asMap(body.get("manifest"));
        final String uid = Agent.str(m.get("update_id"));
        if (!valid(m)) {
            status(uid, "rejected", "target mismatch");
            return;
        }
        boolean inband = Agent.toLong(body.get("inband"), 0) != 0 || Boolean.TRUE.equals(body.get("inband"));
        if (inband) {
            synchronized (BUFS) {
                BUFS.put(uid, new ByteArrayOutputStream());
                META.put(uid, m);
                SEQ.put(uid, 0L);
            }
            status(uid, "downloading", "");
            return;
        }
        final String base = Agent.str(body.get("url_base"));
        final String ticket = Agent.str(m.get("ticket_path"));
        if (base.length() == 0 || ticket.length() == 0) {
            status(uid, "rejected", "missing url");
            return;
        }
        new Thread(new Runnable() { public void run() { download(base + ticket, uid, m); } }).start();
    }

    private static void download(String url, String uid, Map<Object, Object> m) {
        status(uid, "downloading", "");
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(15000);
            c.setReadTimeout(15000);
            c.setRequestProperty("User-Agent", Cfg.USER_AGENT);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            InputStream in = c.getInputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            in.close();
            install(uid, m, out.toByteArray());
        } catch (Throwable t) {
            status(uid, "failed", "download: " + t.getMessage());
        }
    }

    public static void handleChunk(Map<Object, Object> body) {
        String uid = Agent.str(body.get("update_id"));
        long seq = Agent.toLong(body.get("seq"), -1);
        byte[] data = body.get("data") instanceof byte[] ? (byte[]) body.get("data") : new byte[0];
        Map<Object, Object> m;
        ByteArrayOutputStream out;
        synchronized (BUFS) {
            Long want = SEQ.get(uid);
            if (want == null || want.longValue() != seq) {
                BUFS.remove(uid); META.remove(uid); SEQ.remove(uid);
                status(uid, "failed", "inband seq");
                return;
            }
            out = BUFS.get(uid);
            m = META.get(uid);
            out.write(data, 0, data.length);
            SEQ.put(uid, seq + 1);
            if (!Boolean.TRUE.equals(body.get("last")) && Agent.toLong(body.get("last"), 0) == 0) return;
            BUFS.remove(uid); META.remove(uid); SEQ.remove(uid);
        }
        final byte[] apk = out.toByteArray();
        final Map<Object, Object> fm = m;
        new Thread(new Runnable() { public void run() { install(uid, fm, apk); } }).start();
    }

    private static void install(String uid, Map<Object, Object> m, byte[] apk) {
        status(uid, "verifying", "");
        long size = Agent.toLong(m.get("size"), 0);
        if (apk.length != size || !Crypto.hex(Crypto.sha256(apk)).equalsIgnoreCase(Agent.str(m.get("sha256"))) || !verify(m)) {
            status(uid, "verify_failed", "size/sha256/sig mismatch");
            return;
        }
        try {
            Context ctx = Agent.ctx();
            PackageInstaller pi = ctx.getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams sp = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            sp.setAppPackageName(ctx.getPackageName());
            int sid = pi.createSession(sp);
            PackageInstaller.Session session = pi.openSession(sid);
            try {
                OutputStream os = session.openWrite("base.apk", 0, apk.length);
                os.write(apk);
                session.fsync(os);
                os.close();
                SharedPreferences pref = ctx.getSharedPreferences("yj_update", Context.MODE_PRIVATE);
                pref.edit().putString("pending_uid", uid).commit();
                status(uid, "restarting", "");
                Intent intent = new Intent("yj.UPDATE_STATUS").setPackage(ctx.getPackageName());
                int flags = PendingIntent.FLAG_UPDATE_CURRENT;
                if (Build.VERSION.SDK_INT >= 31) flags |= 0x02000000;
                PendingIntent sender = PendingIntent.getBroadcast(ctx, sid, intent, flags);
                session.commit(sender.getIntentSender());
            } finally {
                session.close();
            }
        } catch (Throwable t) {
            status(uid, "failed", "installer: " + t.getMessage());
        }
    }

    public static void onInstallStatus(Context ctx, Intent intent) {
        try {
            int st = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
            SharedPreferences pref = ctx.getSharedPreferences("yj_update", Context.MODE_PRIVATE);
            String uid = pref.getString("pending_uid", "");
            if (st == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    ctx.startActivity(confirm);
                }
                return;
            }
            if (st == PackageInstaller.STATUS_SUCCESS) {
                if (uid.length() > 0) status(uid, "done", "");
            } else if (uid.length() > 0) {
                status(uid, "failed", "installer status " + st);
                pref.edit().remove("pending_uid").commit();
            }
        } catch (Throwable ignored) { }
    }
}

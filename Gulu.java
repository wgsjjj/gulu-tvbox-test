package com.github.catvod.spider;

import android.content.Context;

import com.github.catvod.crawler.Spider;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 咕噜咕噜 TVBox csp spider —— v2 协议完整复刻（最终版）
 *
 * 【协议栈】
 *  1) 握手  POST /app/bn/v2
 *      X-Handshake-Key: 32 字符 hex（它本身作为 AES-256 key 的 ASCII）
 *      body = base64( iv(16) + AES-256-CBC-PKCS5( zlib( protobuf{f1=pub65, f2="1.0.0", f3=caps} ) ) )
 *      caps = {f1=1, f2=1, f3=1}
 *      响应 = base64( iv(16) + ct ) → AES-CBC 解 → zlib 解 → {f1=sid, f2=服务端公钥(65B非压缩点)}
 *  2) 会话  ECDH(priv, srvPub) → prk = HMAC-SHA256(key=sid, msg=shared)
 *      → HKDF-Expand(prk, info="v2-session", 32) = KEY
 *  3) 业务  inner = protobuf{f1=ts, f2=api, f3=op, f4=aid, f5=token, f6=payload, f7=ts}
 *      → raw deflate(level 6) → AES-256-GCM(nonce 12B)
 *      → outer = protobuf{f1=ts, f2=nonce||cipher}
 *      header: X-Session-Id
 *      响应 outer{f2} → GCM 解 → raw inflate → {f1=seq, f2=code, f3=msg, f4=data}
 *  4) 身份  包名 com.jymqfh.xee（TV端）+ versionCode 230/240/280 循环试
 *
 * 【接口】
 *   api=1 op=0   boot（f4=24条线路, f7=20个解析器）
 *   api=3 op=66  分类列表  {f1=模块ID, f2=页码}          响应 f66=影片列表, f65=分页
 *   api=3 op=61  搜索     {f1=关键词, f2=页码, f5={f1:1}} 响应 f1=影片列表
 *   api=3 op=60  首页推荐  空
 *   api=3 op=62  详情     {f1=影片ID, f4="APP_PLATFORM_ANDROID_TV", f5=0}
 *   api=3 op=69  播放解析  {f1=解析器ID, f2=playUrl}       响应 f2=真实地址
 *
 * 【播放链路】
 *   详情线路名(disp) → FLAG/DISP 映射 → 解析器名 → PARSERS[名] = 接口URL
 *   → GET 接口URL + urlencode(playUrl) → 从 JSON 取 url 字段
 *   → ★ 必须排除含 "djvod.ndcimgs" 的假阳性（咖啡系接口的通病）
 *   → 失败则回退 op=69
 */
public class Gulu extends Spider {

    // ================= 基础常量 =================
    private static final String BASE = "http://103.45.132.22:19987/app/bn";
    private static final String APP_NAME = "咕噜咕噜";
    private static final String PKG = "com.jymqfh.xee";
    private static final String UA = "Dalvik/2.1.0 (Linux; U; Android 11; Pixel 4)";
    private static final String PROTO_VER = "1.0.0";
    private static final String HKDF_INFO = "v2-session";
    private static final String BAD_HOST = "djvod.ndcimgs";
    // ★ 登录 token（wgsjjj 账号，op=30 登录取得，实测 op=32 用户信息 178 字节成功）
    private static final String API_TOKEN = "51159c8dacbef30efbebe9ceddba035e20b99f0f60294f0585a851b3e6b31ac7";
    private static final String[][] VERS = {
            {"2.3.0", "230"}, {"2.4.0", "240"}, {"2.8.0", "280"}
    };
    private static final String HEXCH = "0123456789abcdef";
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final SecureRandom RND = new SecureRandom();
    private static final String SEP = "$$$";

    // ================= 解析器表（boot f7，20 项） =================
    private static final Object[][] PARSERS = {
            {43, "橘汁TOS4K", "https://jzjxbf.hzhcbkj.cn/imgurl.php?url="},
            {42, "咖啡VIP", "https://coffee.1ljx.com:32000/api/?key=a6e68ade-8d4b-4ef3-8cb3-753a5e01d5fa&url="},
            {41, "橘汁口子", "http://jzjxnb.hzhcbkj.cn/KZNBJX.php?url="},
            {38, "新咕噜4K", "http://172.247.189.48:7788/dsxt/api.php?user=xt&key=969632c8da19b3ef8c56e5b51011d5e0&j=19227eae77225a30&url="},
            {37, "咕噜4K总接口", "https://xfyvideochandi.online/p.php?id="},
            {36, "咖啡全球接口", "https://coffee-api.1ljx.com/api/?key=a6e68ade-8d4b-4ef3-8cb3-753a5e01d5fa&url="},
            {33, "量子去广告", "http://111.170.58.215:7788/qgg.php?zy=lz&url="},
            {34, "暴风去广告", "http://111.170.58.215:7788/qgg.php?zy=bf&url="},
            {35, "非凡去广告", "http://111.170.58.215:7788/qgg.php?zy=ff&url="},
            {21, "花旗官解+切片", "https://api.huaqi.pro/api?key=3e7fb9be17a154b76b04e0ca991dc56f&url="},
            {28, "咕噜金牌", "http://111.170.58.215:4470/api.php?id="},
            {22, "咖啡", "https://coffee.1ljx.com:32000/api/?key=a6e68ade-8d4b-4ef3-8cb3-753a5e01d5fa&url="},
            {29, "旋风红果+漫剧", "http://172.247.44.102:7788/dsxt/api.php?user=xt&key=118066f4cea9d46ce2187c136ffc77a6&j=f96409e57ad0db3e&url="},
            {23, "咖啡4K", "https://co4k.1ljx.com:32010/api/?key=6db7285d-c228-4cee-918e-67a01ef7c3f8&url="},
            {30, "旋风金牌", "http://111.170.58.215:4470/api.php?id="},
            {32, "鲸澜解析", "https://jiexi.jdyx.pro/api/?key=8a94da668d980bae94fbc8dd3fd115ce&url="},
            {26, "熊出没", "https://jf.hxx2023.cc/api?key=Uw5rZokFSAywqcLN&url="},
            {27, "咕噜4K", "http://172.247.189.48:7788/dsxt/api.php?user=xt&key=e1234a9df0358c6d78f20721a1b7b055&j=b8582063bca37121&url="},
            {25, "蚂蚁", "https://api.nbyjson.top:7788/api/?key=8LJohkjTZHC2F9ct48&url="},
            {39, "橘汁TOS", "http://glgl.hzhcbkj.cn/tos.php?url="},
    };

    // ================= 线路 code → LINE_NAMES 显示名 =================
    private static final String[][] LINE_NAMES = {
            {"newxfyun", "咕噜4K"}, {"xfyun", "咕噜4K二线"}, {"CO4K", "咖啡4K超清"},
            {"rose", "玫瑰4K"}, {"jplink", "金牌极速"}, {"NBY", "蚂蚁资源"},
            {"qsvip", "旋风VIP"}, {"qingshan", "青山资源"}, {"pylg", "片源LG"},
            {"covip", "咖啡VIP"}, {"dyttm3u8", "电影天堂"}, {"lzm3u8", "量子资源"},
            {"bfzym3u8", "暴风资源"}, {"ffm3u8", "非凡资源"}, {"qq", "腾讯视频"},
            {"qiyi", "爱奇艺"}, {"youku", "优酷"}, {"mgtv", "芒果TV"},
            {"bilibili", "哔哩哔哩"}, {"cctv", "CCTV直播"}, {"zhibo", "直播"},
            {"zhibo2", "地方卫视合集"}, {"beiyong", "备用线路"},
            {"tocyyds", "TOS4K"}, {"JD4K", "鲸宝4K"}, {"zydj", "旋风红果"},
    };

    // ================= 显示名/线路名 → 解析器名（含 disp 直连） =================
    // 用户实际看到的线路名（boot f4 的 disp 字段）优先，其次 LINE_NAMES 值
    private static final String[][] FLAG_API = {
            // disp（用户可见名字，实测验证）
            {"新咕噜4K", "新咕噜4K"},
            {"极速蓝光", "橘汁TOS"},
            {"片源LG", "橘汁TOS"},
            {"咕噜金牌", "橘汁TOS"},
            {"咕噜4K-2", "橘汁TOS4K"},
            {"鲸宝4K", "咕噜4K总接口"},
            {"鲸宝4K2", "鲸澜解析"},
            {"短剧2K", "旋风红果+漫剧"},
            {"菲乐4K", "咖啡4K"},
            {"菲乐2K", "咖啡VIP"},
            {"菲乐2K2", "咖啡4K"},
            {"精品2K", "旋风金牌"},
            {"咖啡", "咖啡"},
            {"蚂蚁", "蚂蚁"},
            {"神话", "熊出没"},
            {"天堂", "暴风去广告"},
            {"暴风", "暴风去广告"},
            {"量子", "量子去广告"},
            {"非凡", "非凡去广告"},
            {"CCTV直播", "橘汁TOS4K"},
            {"直播", "橘汁TOS4K"},
            {"地方卫视合集", "橘汁TOS4K"},
            {"备用线路", "橘汁TOS4K"},
            {"☆奇趣☆", "橘汁TOS4K"},
            {"☆讯飞☆", "橘汁TOS4K"},
            {"☆酷萌☆", "橘汁TOS4K"},
            {"☆果汁☆", "橘汁TOS4K"},
            {"☆哔狸☆", "橘汁TOS4K"},
            // LINE_NAMES 值（兼容 666.jar 风格的 flag）
            {"咕噜4K", "新咕噜4K"},
            {"咕噜4K二线", "咕噜4K总接口"},
            {"咖啡4K超清", "咖啡4K"},
            {"玫瑰4K", "咖啡4K"},
            {"金牌极速", "旋风金牌"},
            {"蚂蚁资源", "蚂蚁"},
            {"旋风VIP", "熊出没"},
            {"青山资源", "熊出没"},
            {"片源LG", "咕噜金牌"},
            {"咖啡VIP", "咖啡VIP"},
            {"电影天堂", "暴风去广告"},
            {"量子资源", "量子去广告"},
            {"暴风资源", "暴风去广告"},
            {"非凡资源", "非凡去广告"},
    };

    // ================= 线路 code 前缀 → 解析器名（playUrl 前缀） =================
    private static final String[][] CIPHER_API = {
            {"CO4K_", "咖啡4K"}, {"rose_", "咖啡4K"}, {"xfy-", "新咕噜4K"},
            {"JP-", "旋风金牌"}, {"NBY-", "蚂蚁"}, {"qsvip-", "熊出没"},
            {"qingshan-", "熊出没"}, {"pylg-", "咕噜金牌"}, {"tocyyds-", "橘汁TOS4K"},
    };

    // ================= 分类 → 模块ID =================
    private static final String[][][] CONF = {
            {{"1", "推荐"}, {"48", "今日最受欢迎"}},
            {{"2", "电影"}, {"2", "全部"}, {"50", "今日热门"}, {"79", "海外上升榜"}, {"65", "豆瓣Top250"}},
            {{"3", "剧集"}, {"3", "全部"}, {"55", "今日热门"}, {"67", "美剧人气榜"},
                    {"68", "韩剧热播榜"}, {"69", "日剧热度榜"}},
            {{"5", "短剧"}, {"61", "今日热门"}},
            {{"6", "动漫"}, {"59", "今日热门"}, {"72", "日漫人气榜"}, {"73", "少儿必看榜"}},
            {{"7", "综艺"}, {"57", "今日热门"}, {"75", "海外综艺榜"}},
    };

    // ================= 运行时状态 =================
    private byte[] aid = null;
    private String sid = null;
    private byte[] key = null;
    private byte[] myPub = null;
    private String[] ver = VERS[0];
    private boolean booted = false;
    // boot 动态解析出来的映射（优先于硬编码）
    private final Map<String, String> apiUrls = new LinkedHashMap<String, String>();   // 解析器名 → URL
    private final Map<String, Integer> apiIds = new LinkedHashMap<String, Integer>();   // 解析器名 → ID
    private final Map<String, String> lineDisp = new LinkedHashMap<String, String>();   // 线路code → disp

    // =====================================================================
    //  protobuf
    // =====================================================================
    private static byte[] vint(long n) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        while (true) {
            int b = (int) (n & 0x7F);
            n >>>= 7;
            if (n != 0) {
                o.write(b | 0x80);
            } else {
                o.write(b);
                return o.toByteArray();
            }
        }
    }

    private static void pNum(ByteArrayOutputStream o, int f, long v) {
        byte[] k = vint(((long) f << 3));
        o.write(k, 0, k.length);
        byte[] b = vint(v);
        o.write(b, 0, b.length);
    }

    private static void pBuf(ByteArrayOutputStream o, int f, byte[] v) {
        if (v == null) v = new byte[0];
        byte[] k = vint(((long) f << 3) | 2);
        o.write(k, 0, k.length);
        byte[] l = vint(v.length);
        o.write(l, 0, l.length);
        o.write(v, 0, v.length);
    }

    private static void pStr(ByteArrayOutputStream o, int f, String s) {
        pBuf(o, f, s == null ? new byte[0] : s.getBytes(UTF8));
    }

    private static ByteArrayOutputStream newPb() {
        return new ByteArrayOutputStream();
    }

    private static Map<Integer, List<Object[]>> pbParse(byte[] d) {
        Map<Integer, List<Object[]>> out = new LinkedHashMap<Integer, List<Object[]>>();
        int i = 0, n = d.length;
        while (i < n) {
            long k = 0;
            int sh = 0;
            while (i < n) {
                int b = d[i++] & 0xFF;
                k |= (long) (b & 0x7F) << sh;
                sh += 7;
                if ((b & 0x80) == 0) break;
            }
            int f = (int) (k >>> 3), wt = (int) (k & 7);
            if (f == 0) break;
            List<Object[]> lst = out.get(f);
            if (lst == null) {
                lst = new ArrayList<Object[]>();
                out.put(f, lst);
            }
            if (wt == 0) {
                long v = 0;
                sh = 0;
                while (i < n) {
                    int b = d[i++] & 0xFF;
                    v |= (long) (b & 0x7F) << sh;
                    sh += 7;
                    if ((b & 0x80) == 0) break;
                }
                lst.add(new Object[]{0, v});
            } else if (wt == 2) {
                long ln = 0;
                sh = 0;
                while (i < n) {
                    int b = d[i++] & 0xFF;
                    ln |= (long) (b & 0x7F) << sh;
                    sh += 7;
                    if ((b & 0x80) == 0) break;
                }
                if (ln < 0 || ln > n - i) break;
                byte[] v = new byte[(int) ln];
                System.arraycopy(d, i, v, 0, (int) ln);
                i += (int) ln;
                lst.add(new Object[]{2, v});
            } else if (wt == 1) {
                if (i + 8 > n) break;
                byte[] v = new byte[8];
                System.arraycopy(d, i, v, 0, 8);
                i += 8;
                lst.add(new Object[]{1, v});
            } else if (wt == 5) {
                if (i + 4 > n) break;
                byte[] v = new byte[4];
                System.arraycopy(d, i, v, 0, 4);
                i += 4;
                lst.add(new Object[]{5, v});
            } else {
                break;
            }
        }
        return out;
    }

    private static Map<Integer, List<Object[]>> sp(byte[] d) {
        if (d == null || d.length == 0) return new LinkedHashMap<Integer, List<Object[]>>();
        try {
            return pbParse(d);
        } catch (Throwable t) {
            return new LinkedHashMap<Integer, List<Object[]>>();
        }
    }

    private static long fNum(Map<Integer, List<Object[]>> m, int f, long dflt) {
        List<Object[]> l = m.get(f);
        if (l == null) return dflt;
        for (Object[] o : l) if (((Integer) o[0]) == 0) return (Long) o[1];
        return dflt;
    }

    private static byte[] fBuf(Map<Integer, List<Object[]>> m, int f) {
        List<Object[]> l = m.get(f);
        if (l == null) return null;
        for (Object[] o : l) if (((Integer) o[0]) == 2) return (byte[]) o[1];
        return null;
    }

    private static String fStr(Map<Integer, List<Object[]>> m, int f) {
        byte[] b = fBuf(m, f);
        if (b == null) return "";
        try {
            String s = new String(b, UTF8);
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0xFFFD) return "";
            }
            return s;
        } catch (Throwable t) {
            return "";
        }
    }

    // =====================================================================
    //  加解密
    // =====================================================================
    private static byte[] aesCbc(byte[] k, byte[] iv, byte[] d, boolean enc) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(enc ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                new SecretKeySpec(k, "AES"), new IvParameterSpec(iv));
        return c.doFinal(d);
    }

    private static byte[] gcm(byte[] k, byte[] nonce, byte[] d, boolean enc) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(enc ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, nonce));
        return c.doFinal(d);
    }

    private static byte[] hmac(byte[] k, byte[] d) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(k, "HmacSHA256"));
        return m.doFinal(d);
    }

    private static byte[] hkdfExpand(byte[] prk, byte[] info, int len) throws Exception {
        byte[] out = new byte[len];
        byte[] t = new byte[0];
        int pos = 0, ctr = 1;
        while (pos < len) {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            o.write(t, 0, t.length);
            o.write(info, 0, info.length);
            o.write(ctr & 0xFF);
            t = hmac(prk, o.toByteArray());
            int n = Math.min(t.length, len - pos);
            System.arraycopy(t, 0, out, pos, n);
            pos += n;
            ctr++;
        }
        return out;
    }

    private static byte[] deflate(byte[] d, int level, boolean nowrap) {
        Deflater df = new Deflater(level, nowrap);
        df.setInput(d);
        df.finish();
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        while (!df.finished()) {
            int n = df.deflate(buf);
            if (n > 0) o.write(buf, 0, n);
            else if (df.needsInput()) break;
        }
        df.end();
        return o.toByteArray();
    }

    private static byte[] inflate(byte[] d, boolean nowrap) {
        Inflater f = new Inflater(nowrap);
        f.setInput(d);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        try {
            while (!f.finished()) {
                int n = f.inflate(buf);
                if (n == 0) {
                    if (f.needsInput() || f.needsDictionary()) break;
                }
                o.write(buf, 0, n);
            }
        } catch (Throwable t) {
            // 部分数据仍可用
        }
        f.end();
        return o.toByteArray();
    }

    private static byte[] rand(int n) {
        byte[] b = new byte[n];
        RND.nextBytes(b);
        return b;
    }

    private static byte[] rhex(int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = (byte) HEXCH.charAt(RND.nextInt(16));
        return b;
    }

    private static byte[] b64e(byte[] d) {
        return android.util.Base64.encode(d, android.util.Base64.NO_WRAP);
    }

    private static byte[] b64d(String s) {
        try {
            String t = s.replace("\r", "").replace("\n", "").replace(" ", "").trim();
            while (t.length() % 4 != 0) t = t + "=";
            return android.util.Base64.decode(t, android.util.Base64.DEFAULT);
        } catch (Throwable t) {
            return new byte[0];
        }
    }

    private static byte[] pub65(PublicKey pub) {
        byte[] der = pub.getEncoded();
        if (der.length >= 65 && der[der.length - 65] == 0x04) {
            byte[] p = new byte[65];
            System.arraycopy(der, der.length - 65, p, 0, 65);
            return p;
        }
        for (int i = der.length - 65; i >= 0; i--) {
            if (der[i] == 0x04) {
                byte[] p = new byte[65];
                System.arraycopy(der, i, p, 0, 65);
                return p;
            }
        }
        return der;
    }

    private static PublicKey fromPoint(byte[] pt) throws Exception {
        byte[] prefix = new byte[]{
                0x30, (byte) 0x59, 0x30, 0x13,
                0x06, 0x07, 0x2A, (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x02, 0x01,
                0x06, 0x08, 0x2A, (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x03, 0x01, 0x07,
                0x03, 0x42, 0x00
        };
        if (pt.length == 65 && pt[0] == 0x04) {
            byte[] der = new byte[prefix.length + 65];
            System.arraycopy(prefix, 0, der, 0, prefix.length);
            System.arraycopy(pt, 0, der, prefix.length, 65);
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
        }
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(pt));
    }

    // =====================================================================
    //  HTTP
    // =====================================================================
    private static byte[] httpPost(byte[] body, Map<String, String> headers) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(BASE + "/v2").openConnection();
        c.setRequestMethod("POST");
        c.setConnectTimeout(15000);
        c.setReadTimeout(60000);
        c.setDoOutput(true);
        c.setUseCaches(false);
        c.setRequestProperty("User-Agent", UA);
        c.setRequestProperty("Content-Type", "application/x-protobuf");
        // ★★★ 关键！666.jar 无条件加这个头，缺了详情会被挡
        c.setRequestProperty("X-Player-Page-Protection", "1");
        if (headers != null) {
            for (Map.Entry<String, String> e : headers.entrySet()) {
                if (e.getValue() != null) c.setRequestProperty(e.getKey(), e.getValue());
            }
        }
        c.setFixedLengthStreamingMode(body.length);
        OutputStream os = c.getOutputStream();
        os.write(body);
        os.close();
        int code = c.getResponseCode();
        InputStream is = code >= 400 ? c.getErrorStream() : c.getInputStream();
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        if (is != null) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) bo.write(buf, 0, n);
            is.close();
        }
        c.disconnect();
        return bo.toByteArray();
    }

    /** GET，返回文本（第三方解析用） */
    private static String httpGet(String url, int timeoutMs) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setRequestMethod("GET");
            c.setConnectTimeout(timeoutMs);
            c.setReadTimeout(timeoutMs);
            c.setUseCaches(false);
            c.setInstanceFollowRedirects(true);   // ★ 跟随 302
            c.setRequestProperty("User-Agent", UA);
            int code = c.getResponseCode();
            InputStream is = code >= 400 ? c.getErrorStream() : c.getInputStream();
            if (is == null) return "";
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) bo.write(buf, 0, n);
            is.close();
            return new String(bo.toByteArray(), UTF8);
        } catch (Throwable t) {
            return "";
        } finally {
            if (c != null) c.disconnect();
        }
    }

    // =====================================================================
    //  握手 / boot
    // =====================================================================
    private boolean handshake() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"), RND);
            KeyPair kp = kpg.generateKeyPair();
            myPub = pub65(kp.getPublic());

            ByteArrayOutputStream caps = newPb();
            pNum(caps, 1, 1);
            pNum(caps, 2, 1);
            pNum(caps, 3, 1);

            ByteArrayOutputStream req = newPb();
            pBuf(req, 1, myPub);
            pStr(req, 2, PROTO_VER);
            pBuf(req, 3, caps.toByteArray());

            byte[] hk = rhex(32);
            byte[] iv = rand(16);
            byte[] ct = aesCbc(hk, iv, deflate(req.toByteArray(), 5, false), true);
            byte[] raw = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, raw, 0, iv.length);
            System.arraycopy(ct, 0, raw, iv.length, ct.length);

            Map<String, String> h = new LinkedHashMap<String, String>();
            h.put("X-Handshake-Key", new String(hk, UTF8));
            byte[] resp = httpPost(b64e(raw), h);
            if (resp == null || resp.length < 100) return false;

            byte[] r = b64d(new String(resp, UTF8));
            if (r.length < 32) return false;
            byte[] riv = new byte[16];
            System.arraycopy(r, 0, riv, 0, 16);
            byte[] rct = new byte[r.length - 16];
            System.arraycopy(r, 16, rct, 0, rct.length);
            byte[] msg = inflate(aesCbc(hk, riv, rct, false), false);

            Map<Integer, List<Object[]>> f = sp(msg);
            String s = fStr(f, 1);
            byte[] srv = fBuf(f, 2);
            if (s == null || s.length() == 0 || srv == null) return false;
            sid = s;

            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(kp.getPrivate());
            ka.doPhase(fromPoint(srv), true);
            byte[] shared = ka.generateSecret();
            byte[] prk = hmac(sid.getBytes(UTF8), shared);
            key = hkdfExpand(prk, HKDF_INFO.getBytes(UTF8), 32);
            return key != null && key.length == 32;
        } catch (Throwable t) {
            return false;
        }
    }

    private byte[] call(int api, int op, byte[] payload) {
        if (key == null) return null;
        try {
            long ts = System.currentTimeMillis();
            ByteArrayOutputStream inner = newPb();
            pNum(inner, 1, ts);
            pNum(inner, 2, api);
            pNum(inner, 3, op);
            pBuf(inner, 4, aid);
            pBuf(inner, 5, new byte[0]);   // ★ 必须为空！666.jar 也是空
            pBuf(inner, 6, payload == null ? new byte[0] : payload);
            pNum(inner, 7, ts);

            byte[] nonce = rand(12);
            byte[] enc = gcm(key, nonce, deflate(inner.toByteArray(), 6, true), true);
            byte[] blob = new byte[nonce.length + enc.length];
            System.arraycopy(nonce, 0, blob, 0, nonce.length);
            System.arraycopy(enc, 0, blob, nonce.length, enc.length);

            ByteArrayOutputStream outer = newPb();
            pNum(outer, 1, ts);
            pBuf(outer, 2, blob);

            Map<String, String> h = new LinkedHashMap<String, String>();
            h.put("X-Session-Id", sid == null ? "" : sid);
            byte[] resp = httpPost(outer.toByteArray(), h);
            Map<Integer, List<Object[]>> of = sp(resp);
            byte[] bv = fBuf(of, 2);
            if (bv == null || bv.length < 28) return null;

            byte[] rn = new byte[12];
            System.arraycopy(bv, 0, rn, 0, 12);
            byte[] rc = new byte[bv.length - 12];
            System.arraycopy(bv, 12, rc, 0, rc.length);
            byte[] rp = inflate(gcm(key, rn, rc, false), true);
            Map<Integer, List<Object[]>> rf = sp(rp);
            long code = fNum(rf, 2, -1);
            byte[] data = fBuf(rf, 4);
            if (code != 0 && data == null) return null;
            return data;
        } catch (Throwable t) {
            return null;
        }
    }

    /** 解析 boot 的 f4（24 线路）和 f7（20 解析器） */
    private void parseBoot(byte[] bootData) {
        if (bootData == null) return;
        Map<Integer, List<Object[]>> bd = sp(bootData);
        // f7 = 解析器表
        for (Object[] o : bd.get(7) == null ? new ArrayList<Object[]>() : bd.get(7)) {
            if (((Integer) o[0]) != 2) continue;
            Map<Integer, List<Object[]>> pm = sp((byte[]) o[1]);
            long id = fNum(pm, 1, -1);
            String nm = fStr(pm, 2);
            String url = fStr(pm, 3);
            if (nm.length() > 0 && url.length() > 0) {
                apiUrls.put(nm, url);
                if (id >= 0) apiIds.put(nm, (int) id);
            }
        }
        // f4 = 线路表（code → disp）
        for (Object[] o : bd.get(4) == null ? new ArrayList<Object[]>() : bd.get(4)) {
            if (((Integer) o[0]) != 2) continue;
            Map<Integer, List<Object[]>> lm = sp((byte[]) o[1]);
            String code = fStr(lm, 3);
            String disp = fStr(lm, 4);
            if (code.length() > 0 && disp.length() > 0) lineDisp.put(code, disp);
        }
    }

    private boolean boot() {
        for (String[] v : VERS) {
            ver = v;
            String aidStr = new String(aid, UTF8);
            ByteArrayOutputStream app = newPb();
            pStr(app, 1, APP_NAME);
            pStr(app, 2, v[0]);
            pStr(app, 3, PKG);
            pStr(app, 4, aidStr);
            pStr(app, 5, v[1]);

            ByteArrayOutputStream dev = newPb();
            pStr(dev, 1, aidStr);
            pNum(dev, 2, 0);
            pStr(dev, 3, "11");
            pStr(dev, 4, "Pixel 4");
            pStr(dev, 5, "google/redfin/redfin:11/RQ3A.211001.001");
            pStr(dev, 6, "google");
            pStr(dev, 7, "redfin");
            pNum(dev, 8, 0);
            pStr(dev, 9, "unknown");
            pStr(dev, 10, "unknown");
            pNum(dev, 11, 0);
            pNum(dev, 12, 30);

            ByteArrayOutputStream p = newPb();
            pStr(p, 1, "v1");
            pStr(p, 2, "Android 11");
            pStr(p, 3, "gulu");
            pBuf(p, 4, app.toByteArray());
            pBuf(p, 5, dev.toByteArray());

            byte[] bd = call(1, 0, p.toByteArray());
            if (bd == null) continue;
            parseBoot(bd);

            ByteArrayOutputStream t = newPb();
            pNum(t, 1, 48);
            pNum(t, 2, 1);
            byte[] check = call(3, 66, t.toByteArray());
            if (check != null && check.length > 100) {
                booted = true;
                return true;
            }
        }
        return false;
    }

    private boolean ensure() {
        if (booted && key != null) return true;
        synchronized (Gulu.class) {
            if (booted && key != null) return true;
            try {
                aid = rhex(16);
                if (!handshake()) return false;
                return boot();
            } catch (Throwable t) {
                return false;
            }
        }
    }

    // =====================================================================
    //  JSON 工具
    // =====================================================================

    /** 把单字段 bytes 包一层 protobuf{f1: bytes}，方便复用 fStr */
    private static byte[] single(byte[] v) {
        ByteArrayOutputStream o = newPb();
        pBuf(o, 1, v);
        return o.toByteArray();
    }

    private static String je(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String encUrl(String s) {
        try {
            return URLEncoder.encode(s, "UTF-8");
        } catch (Throwable t) {
            return s;
        }
    }

    private static boolean isDirect(String v) {
        if (v == null || !v.startsWith("http")) return false;
        String l = v.toLowerCase();
        String[] ext = {".m3u8", ".mp4", ".flv", ".ts", ".mkv", ".avi"};
        for (String e : ext) if (l.contains(e)) return true;
        return false;
    }

    /** 从第三方返回的 JSON/文本里提取 url 字段 */
    private static String pickUrl(String body) {
        if (body == null || body.length() == 0) return "";
        for (String key : new String[]{"\"url\"", "\"main_url\"", "\"play_url\"", "\"data\""}) {
            int i = body.indexOf(key);
            if (i < 0) continue;
            int colon = body.indexOf(':', i);
            if (colon < 0) continue;
            int q1 = body.indexOf('"', colon + 1);
            if (q1 < 0) continue;
            int q2 = body.indexOf('"', q1 + 1);
            if (q2 <= q1) continue;
            String v = body.substring(q1 + 1, q2).replace("\\/", "/").trim();
            if (v.startsWith("http") && !v.contains(BAD_HOST)) return v;
        }
        return "";
    }

    private static String mapOf(String[][] table, String k) {
        if (k == null) return null;
        for (String[] r : table) {
            if (r[0].equals(k)) return r[1];
        }
        return null;
    }

    /** 解析器名 → 接口 URL（先查 boot 动态表，再查硬编码） */
    private String parserUrl(String parserName) {
        if (parserName == null) return null;
        String u = apiUrls.get(parserName);
        if (u != null && u.length() > 0) return u;
        for (Object[] p : PARSERS) {
            if (parserName.equals(p[1])) return (String) p[2];
        }
        return null;
    }

    private int parserId(String parserName) {
        Integer i = apiIds.get(parserName);
        if (i != null) return i;
        for (Object[] p : PARSERS) {
            if (parserName.equals(p[1])) return (Integer) p[0];
        }
        return 22;
    }

    // =====================================================================
    //  影片项 JSON
    // =====================================================================
    private static String itemJson(byte[] item) {
        Map<Integer, List<Object[]>> m = sp(item);
        long id = fNum(m, 1, 0);
        String name = fStr(m, 3);
        if (id == 0 || name.length() == 0) return null;
        StringBuilder sb = new StringBuilder();
        sb.append("{\"vod_id\":\"").append(id).append("\"");
        sb.append(",\"vod_name\":\"").append(je(name)).append("\"");
        long year = fNum(m, 2, 0);
        if (year > 0) sb.append(",\"vod_year\":\"").append(year).append("\"");
        String pic = fStr(m, 6);
        if (pic.length() == 0) pic = fStr(m, 7);
        if (pic.length() > 0) sb.append(",\"vod_pic\":\"").append(je(pic)).append("\"");
        String remark = fStr(m, 11);
        if (remark.length() > 0) sb.append(",\"vod_remarks\":\"").append(je(remark)).append("\"");
        String area = fStr(m, 16);
        if (area.length() > 0) sb.append(",\"vod_area\":\"").append(je(area)).append("\"");
        sb.append("}");
        return sb.toString();
    }

    private static List<byte[]> findList(Map<Integer, List<Object[]>> m, int prefer) {
        List<byte[]> out = new ArrayList<byte[]>();
        List<Object[]> l = m.get(prefer);
        if (l != null) {
            for (Object[] o : l) {
                if (((Integer) o[0]) != 2) continue;
                byte[] b = (byte[]) o[1];
                if (b.length <= 20) continue;
                Map<Integer, List<Object[]>> sub = sp(b);
                if (fStr(sub, 3).length() > 0) out.add(b);
            }
            if (!out.isEmpty()) return out;
        }
        for (Map.Entry<Integer, List<Object[]>> e : m.entrySet()) {
            if (!out.isEmpty()) break;
            for (Object[] o : e.getValue()) {
                if (((Integer) o[0]) != 2) continue;
                byte[] b = (byte[]) o[1];
                if (b.length <= 20) continue;
                Map<Integer, List<Object[]>> sub = sp(b);
                if (fStr(sub, 3).length() > 0 && fNum(sub, 1, 0) > 0) out.add(b);
            }
        }
        return out;
    }

    // =====================================================================
    //  TVBox 接口
    // =====================================================================
    public void init(Context context, String extend) {
    }

    public String getName() {
        return "咕噜咕噜";
    }

    public String homeContent(boolean filter) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"class\":[");
        boolean first = true;
        for (String[][] grp : CONF) {
            for (int i = 1; i < grp.length; i++) {
                if (!first) sb.append(",");
                first = false;
                String tid = grp[0][0] + (i == 1 ? "" : ("_" + grp[i][0]));
                sb.append("{\"type_id\":\"").append(tid)
                        .append("\",\"type_name\":\"").append(je(grp[i][1])).append("\"}");
            }
        }
        sb.append("],\"filters\":{},\"list\":[]}");
        return sb.toString();
    }

    public String homeVideoContent() {
        // ★ 诊断条目（id=1 是特殊标记，点进去显示 op=62 原始响应）
        StringBuilder dbg = new StringBuilder("{\"list\":[");
        dbg.append("{\"vod_id\":\"1\",\"vod_name\":\"🔧诊断(点我)\",");
        dbg.append("\"vod_pic\":\"\",\"vod_remarks\":\"");
        if (!ensure()) {
            dbg.append("初始化失败(boot/verOk不通)\"}");
        } else {
            dbg.append("OK ver=").append(ver[0]).append("/").append(ver[1]);
            dbg.append(" aid=").append(new String(aid, UTF8).substring(0, 6)).append("..\")");
        }
        // 再追加诊断影片 999251
        dbg.append(",{\"vod_id\":\"999251\",\"vod_name\":\"🔧诊断影片999251\",\"vod_pic\":\"\",\"vod_remarks\":\"点我看详情\"}");
        byte[] d = call(3, 60, new byte[0]);
        if (d == null) return "{\"list\":[]}";
        List<byte[]> items = d == null ? new ArrayList<byte[]>() : findList(sp(d), 5);
        int c = 2;   // 已有 2 个诊断条目
        for (byte[] b : items) {
            String j = itemJson(b);
            if (j == null) continue;
            dbg.append(",").append(j);
            c++;
        }
        dbg.append("]}");
        return dbg.toString();
    }

    public String categoryContent(String tid, String pg, boolean filter, HashMap<String, String> extend) {
        if (!ensure()) return emptyPage(pg);
        String moduleId = tid;
        int us = tid.indexOf('_');
        if (us > 0) moduleId = tid.substring(us + 1);
        int page;
        try {
            page = Integer.parseInt(pg);
        } catch (Throwable t) {
            page = 1;
        }
        ByteArrayOutputStream p = newPb();
        try {
            pNum(p, 1, Long.parseLong(moduleId));
        } catch (Throwable t) {
            return emptyPage(pg);
        }
        pNum(p, 2, page);
        byte[] d = call(3, 66, p.toByteArray());
        if (d == null) return emptyPage(pg);

        Map<Integer, List<Object[]>> m = sp(d);
        List<byte[]> items = findList(m, 66);

        long total = 0, perPage = items.size();
        byte[] pgBuf = fBuf(m, 65);
        if (pgBuf != null) {
            Map<Integer, List<Object[]>> pm = sp(pgBuf);
            perPage = fNum(pm, 2, perPage);
            total = fNum(pm, 3, 0);
        }

        StringBuilder sb = new StringBuilder();
        sb.append("{\"page\":").append(page);
        sb.append(",\"pagecount\":").append(total > 0 && perPage > 0 ? (total + perPage - 1) / perPage : 9999);
        sb.append(",\"limit\":").append(perPage > 0 ? perPage : 21);
        sb.append(",\"total\":").append(total > 0 ? total : 99999);
        sb.append(",\"list\":[");
        int c = 0;
        for (byte[] b : items) {
            String j = itemJson(b);
            if (j == null) continue;
            if (c > 0) sb.append(",");
            sb.append(j);
            c++;
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String emptyPage(String pg) {
        return "{\"page\":" + pg + ",\"pagecount\":1,\"limit\":21,\"total\":0,\"list\":[]}";
    }

    public String searchContent(String key, boolean quick) {
        if (!ensure()) return "{\"list\":[]}";
        ByteArrayOutputStream nested = newPb();
        pNum(nested, 1, 1);
        ByteArrayOutputStream p = newPb();
        pStr(p, 1, key);
        pNum(p, 2, 1);
        pBuf(p, 5, nested.toByteArray());
        byte[] d = call(3, 61, p.toByteArray());
        if (d == null || d.length < 30) {
            try {
                Thread.sleep(5600);
            } catch (Throwable t) {
            }
            d = call(3, 61, p.toByteArray());
        }
        if (d == null) return "{\"list\":[]}";
        List<byte[]> items = findList(sp(d), 1);
        StringBuilder sb = new StringBuilder("{\"list\":[");
        int c = 0;
        for (byte[] b : items) {
            String j = itemJson(b);
            if (j == null) continue;
            if (c > 0) sb.append(",");
            sb.append(j);
            c++;
        }
        sb.append("]}");
        return sb.toString();
    }

    public String detailContent(List<String> ids) {
        if (!ensure() || ids == null || ids.isEmpty()) return "{\"list\":[]}";
        long vid;
        try {
            vid = Long.parseLong(ids.get(0).trim());
        } catch (Throwable t) {
            return "{\"list\":[]}";
        }

        ByteArrayOutputStream p = newPb();
        pNum(p, 1, vid);
        pStr(p, 4, "APP_PLATFORM_ANDROID_TV");
        pNum(p, 5, 0);
        byte[] d = call(3, 62, p.toByteArray());
        if (d == null || d.length == 0) return "{\"list\":[]}";

        Map<Integer, List<Object[]>> m = sp(d);
        String name = fStr(m, 5);
        String intro = fStr(m, 21);
        String pic = fStr(m, 13);

        // ===== 诊断信息（方便定位服务端返回了什么）=====
        StringBuilder diag = new StringBuilder();
        diag.append("[诊断] 原始响应 ").append(d.length).append(" 字节; 字段: ");
        List<Integer> keys = new ArrayList<Integer>(m.keySet());
        java.util.Collections.sort(keys);
        for (Integer k : keys) {
            List<Object[]> vs = m.get(k);
            diag.append("f").append(k).append("(").append(vs == null ? 0 : vs.size()).append(") ");
        }
        diag.append("; f75=").append(m.get(75) == null ? "无" : (m.get(75).size() + "块"));
        if (d.length < 1000) {
            diag.append("; 疑似兜底数据");
        }
        if (intro.length() > 0) intro = intro + "\n\n" + diag.toString();
        else intro = diag.toString();
        // 识别"版本失效"兜底
        if (fBuf(m, 4) == null
                && (intro.contains("glgl.tv") || name.contains("glgl.tv")
                || intro.contains("版本") || name.contains("下载地址"))) {
            return "{\"list\":[]}";
        }

        LinkedHashMap<String, List<String[]>> lines = new LinkedHashMap<String, List<String[]>>();

        // ★ 精确结构：f75 = 线路块，f75.f1 = 线路名，f75.f2[] = 剧集(f1=序号 f3=playUrl f4=集名)
        List<Object[]> f75list = m.get(75);
        if (f75list != null) {
            for (Object[] o : f75list) {
                if (((Integer) o[0]) != 2) continue;
                byte[] lineBlock = (byte[]) o[1];
                if (lineBlock.length < 8) continue;
                Map<Integer, List<Object[]>> lm = sp(lineBlock);
                String lname = fStr(lm, 1);
                List<String[]> eps = new ArrayList<String[]>();
                List<Object[]> epList = lm.get(2);
                if (epList != null) {
                    for (Object[] eo : epList) {
                        if (((Integer) eo[0]) != 2) continue;
                        byte[] eb = (byte[]) eo[1];
                        if (eb.length < 6) continue;
                        Map<Integer, List<Object[]>> em = sp(eb);
                        String pu = fStr(em, 3);              // playUrl
                        if (pu.length() == 0) continue;
                        String nm = fStr(em, 4);              // 集名
                        if (nm.length() == 0) {
                            long idx = fNum(em, 1, -1);
                            nm = idx > 0 ? ("第" + idx + "集") : "正片";
                        }
                        eps.add(new String[]{nm, pu});
                    }
                }
                if (eps.isEmpty()) continue;
                // 线路名映射：boot 的 disp 优先
                String disp = lineDisp.get(lname);
                String show = (disp != null && disp.length() > 0) ? disp : mapOf(LINE_NAMES, lname);
                if (show == null || show.length() == 0) show = lname;
                if (show.length() == 0) show = "线路" + (lines.size() + 1);
                String key2 = show;
                int dup = 2;
                while (lines.containsKey(key2)) {
                    key2 = show + dup;
                    dup++;
                }
                lines.put(key2, eps);
            }
        }

        // 兜底：如果 f75 没解析出东西，用通用探测
        if (lines.isEmpty()) {
        for (Map.Entry<Integer, List<Object[]>> e : m.entrySet()) {
            List<byte[]> vals = new ArrayList<byte[]>();
            for (Object[] o : e.getValue()) {
                if (((Integer) o[0]) == 2 && ((byte[]) o[1]).length > 10) vals.add((byte[]) o[1]);
            }
            if (vals.isEmpty()) continue;

            // 情况 A：每个元素直接是剧集 {f1=idx, f3=playUrl, f4=集名}
            List<String[]> eps = new ArrayList<String[]>();
            String lineCode = null;
            boolean nested = false;

            for (byte[] blk : vals) {
                Map<Integer, List<Object[]>> bm = sp(blk);
                String pu = fStr(bm, 3);
                if (pu.length() > 0 && (pu.startsWith("http") || pu.length() >= 16)) {
                    String nm = fStr(bm, 4);
                    if (nm.length() == 0) {
                        long idx = fNum(bm, 1, -1);
                        nm = idx > 0 ? ("第" + idx + "集") : "正片";
                    }
                    if (lineCode == null) {
                        String lc = fStr(bm, 5);   // 偶发带线路 code
                        if (lc.length() > 0) lineCode = lc;
                    }
                    eps.add(new String[]{nm, pu});
                    continue;
                }
                // 情况 B：元素是线路容器，里面还有一层剧集
                for (Map.Entry<Integer, List<Object[]>> e2 : bm.entrySet()) {
                    for (Object[] o2 : e2.getValue()) {
                        if (((Integer) o2[0]) != 2) continue;
                        byte[] v2 = (byte[]) o2[1];
                        if (v2.length < 10) continue;
                        Map<Integer, List<Object[]>> bm2 = sp(v2);
                        String pu2 = fStr(bm2, 3);
                        if (pu2.length() == 0) continue;
                        String nm2 = fStr(bm2, 4);
                        if (nm2.length() == 0) {
                            long idx = fNum(bm2, 1, -1);
                            nm2 = idx > 0 ? ("第" + idx + "集") : "正片";
                        }
                        if (lineCode == null) {
                            String lc = fStr(bm, 3);
                            if (lc.length() > 0 && !lc.startsWith("http")) lineCode = lc;
                        }
                        eps.add(new String[]{nm2, pu2});
                        nested = true;
                    }
                }
            }
            if (eps.isEmpty()) continue;

            // 线路名：优先 boot 的 disp，其次 code，其次 LINE_NAMES
            String lname = null;
            if (lineCode != null && lineCode.length() > 0) {
                lname = lineDisp.get(lineCode);
                if (lname == null || lname.length() == 0) lname = mapOf(LINE_NAMES, lineCode);
                if (lname == null || lname.length() == 0) lname = lineCode;
            }
            if (lname == null || lname.length() == 0) {
                lname = "线路" + (lines.size() + 1);
            }
            String key2 = lname;
            int dup = 2;
            while (lines.containsKey(key2)) {
                key2 = lname + dup;
                dup++;
            }
            lines.put(key2, eps);
        }
        }   // ← 兜底块结束

        // ★★★ 只保留实测能播的线路（不通的直接隐藏，不让用户点进去看到失败）
        String[] PLAYABLE = {
                "新咕噜4K", "极速蓝光", "咕噜4K-2", "蚂蚁", "神话", "天堂",
                "量子", "非凡", "精品2K", "旋风VIP", "CCTV直播", "直播",
                "地方卫视合集", "备用线路", "TOS4K"
        };
        // 明确排除的（接口已死或官方也播不了）
        String[] DEAD = {
                "咖啡", "菲乐4K", "菲乐2K", "☆奇趣☆", "☆讯飞☆", "☆酷萌☆", "鲸宝4K",
                "☆果汁☆", "☆哔狸☆", "爱奇艺", "腾讯视频", "优酷", "芒果TV",
                "哔哩哔哩", "电影天堂", "量子资源", "暴风资源", "非凡资源"
        };
        LinkedHashMap<String, List<String[]>> filtered = new LinkedHashMap<String, List<String[]>>();
        for (Map.Entry<String, List<String[]>> e : lines.entrySet()) {
            String nm = e.getKey();
            String base = nm;
            int par = base.indexOf(" (");
            if (par > 0) base = base.substring(0, par);
            boolean dead = false;
            for (String d2 : DEAD) {
                if (base.equals(d2) || base.startsWith(d2)) { dead = true; break; }
            }
            if (dead) continue;
            boolean ok = false;
            for (String p2 : PLAYABLE) {
                if (base.equals(p2) || base.startsWith(p2)) { ok = true; break; }
            }
            // 直链线路一律保留（m3u8/mp4 不需要解析）
            if (!ok) {
                List<String[]> eps0 = e.getValue();
                if (!eps0.isEmpty() && isDirect(eps0.get(0)[1])) ok = true;
            }
            if (ok) filtered.put(nm, e.getValue());
        }
        if (!filtered.isEmpty()) lines = filtered;

        StringBuilder pf = new StringBuilder(), pu = new StringBuilder();
        int li = 0;
        for (Map.Entry<String, List<String[]>> e : lines.entrySet()) {
            if (li > 0) {
                pf.append(SEP);
                pu.append(SEP);
            }
            List<String[]> eps = e.getValue();
            pf.append(e.getKey()).append(" (").append(eps.size()).append("集)");
            for (int i = 0; i < eps.size(); i++) {
                if (i > 0) pu.append("#");
                String nm = eps.get(i)[0].replace('#', ' ').replace('$', ' ');
                pu.append(nm).append("$").append(eps.get(i)[1]);
            }
            li++;
        }

        StringBuilder sb = new StringBuilder();
        sb.append("{\"list\":[{");
        sb.append("\"vod_id\":\"").append(vid).append("\"");
        sb.append(",\"vod_name\":\"").append(je(name)).append("\"");
        if (pic.length() > 0) sb.append(",\"vod_pic\":\"").append(je(pic)).append("\"");
        String area = fStr(m, 28);                 // ★ 地区是 f28，f15 是横版封面
        if (area.length() > 0) sb.append(",\"vod_area\":\"").append(je(area)).append("\"");
        if (intro.length() > 0) sb.append(",\"vod_content\":\"").append(je(intro)).append("\"");
        String remark = fStr(m, 22);
        if (remark.length() > 0) sb.append(",\"vod_remarks\":\"").append(je(remark)).append("\"");
        long year2 = fNum(m, 30, 0);
        if (year2 > 0) sb.append(",\"vod_year\":\"").append(year2).append("\"");
        // 演员 f17 用 、 连接，导演 f12 用 / 连接
        StringBuilder actors = new StringBuilder(), dirs2 = new StringBuilder();
        for (Object[] oo : (m.get(17) == null ? new ArrayList<Object[]>() : m.get(17))) {
            if (((Integer) oo[0]) != 2) continue;
            String s1 = fStr(sp(single((byte[]) oo[1])), 1);
            if (s1.length() == 0) { try { s1 = new String((byte[]) oo[1], UTF8); } catch (Throwable t2) { continue; } }
            if (actors.length() > 0) actors.append("、");
            actors.append(s1);
        }
        for (Object[] oo : (m.get(18) == null ? new ArrayList<Object[]>() : m.get(18))) {   // ★ 导演是 f18，f12 是类型
            if (((Integer) oo[0]) != 2) continue;
            String s1 = fStr(sp(single((byte[]) oo[1])), 1);
            if (s1.length() == 0) { try { s1 = new String((byte[]) oo[1], UTF8); } catch (Throwable t2) { continue; } }
            if (dirs2.length() > 0) dirs2.append("/");
            dirs2.append(s1);
        }
        // 类型标签 f12 用 / 连接
        StringBuilder tags2 = new StringBuilder();
        for (Object[] oo : (m.get(12) == null ? new ArrayList<Object[]>() : m.get(12))) {
            if (((Integer) oo[0]) != 2) continue;
            String s1 = fStr(sp(single((byte[]) oo[1])), 1);
            if (s1.length() == 0) { try { s1 = new String((byte[]) oo[1], UTF8); } catch (Throwable t2) { continue; } }
            if (tags2.length() > 0) tags2.append("/");
            tags2.append(s1);
        }
        if (tags2.length() > 0) sb.append(",\"type_name\":\"").append(je(tags2.toString())).append("\"");
        if (actors.length() > 0) sb.append(",\"vod_actor\":\"").append(je(actors.toString())).append("\"");
        if (dirs2.length() > 0) sb.append(",\"vod_director\":\"").append(je(dirs2.toString())).append("\"");
        // 横版封面 f15 作为背景图
        String heng = fStr(m, 15);
        if (heng.length() > 0) sb.append(",\"vod_pic_thumb\":\"").append(je(heng)).append("\"");
        if (li > 0) {
            sb.append(",\"vod_play_from\":\"").append(je(pf.toString())).append("\"");
            sb.append(",\"vod_play_url\":\"").append(je(pu.toString())).append("\"");
        }
        sb.append("}]}");
        return sb.toString();
    }

    public String playerContent(String flag, String id, List<String> vipFlags) {
        String u = id == null ? "" : id.trim();
        if (u.length() == 0) return emptyPlay();
        if (isDirect(u)) return direct(u);

        if (!ensure()) return emptyPlay();

        String f = flag == null ? "" : flag.trim();
        // 去掉 "(N集)" 后缀
        int sp2 = f.indexOf(" (");
        if (sp2 > 0) f = f.substring(0, sp2).trim();

        List<String> tryNames = new ArrayList<String>();
        // ① flag 直查（disp 或 LINE_NAMES 值）
        String n1 = mapOf(FLAG_API, f);
        if (n1 != null) tryNames.add(n1);
        // ② 前缀规则
        String pfx = prefixOf(u);
        if (pfx != null) {
            String n2 = mapOf(CIPHER_API, pfx);
            if (n2 != null && !tryNames.contains(n2)) tryNames.add(n2);
        }
        // ③ 兜底：实测能播的优先
        for (String alt : new String[]{"新咕噜4K", "蚂蚁", "旋风金牌", "咕噜金牌", "熊出没",
                "橘汁TOS4K", "咕噜4K总接口", "咖啡4K", "咖啡", "咕噜4K"}) {
            if (!tryNames.contains(alt)) tryNames.add(alt);
        }

        // ① 第三方接口 GET
        for (String nm : tryNames) {
            String base = parserUrl(nm);
            if (base == null || base.length() == 0) continue;
            for (int attempt = 0; attempt < 2; attempt++) {
                String body = httpGet(base + encUrl(u), 12000);
                String url = pickUrl(body);
                if (url.length() > 0) return direct(url);
                try {
                    Thread.sleep(400);
                } catch (Throwable t) {
                }
            }
        }

        // ② 回退 op=69
        for (String nm : tryNames) {
            int pid = parserId(nm);
            ByteArrayOutputStream p = newPb();
            pNum(p, 1, pid);
            pStr(p, 2, u);
            byte[] d = call(3, 69, p.toByteArray());
            if (d == null || d.length <= 4) continue;
            String url = fStr(sp(d), 2);
            if (url.length() > 0 && url.startsWith("http") && !url.contains(BAD_HOST)) {
                return direct(url);
            }
        }
        return emptyPlay();
    }

    private static String prefixOf(String s) {
        int i1 = s.indexOf('-');
        int i2 = s.indexOf('_');
        int i = i1 < 0 ? i2 : (i2 < 0 ? i1 : Math.min(i1, i2));
        if (i <= 0) return null;
        return s.substring(0, i + 1);
    }

    private static String direct(String url) {
        return "{\"parse\":0,\"playUrl\":\"\",\"url\":\"" + je(url)
                + "\",\"header\":{\"User-Agent\":\"" + je(UA) + "\"}}";
    }

    private static String emptyPlay() {
        return "{\"parse\":0,\"playUrl\":\"\",\"url\":\"\"}";
    }

    public boolean isVideoFormat(String url) {
        return isDirect(url);
    }
}

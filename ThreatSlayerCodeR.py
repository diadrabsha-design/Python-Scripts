import html
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import struct
import threading
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime
from urllib.parse import quote_plus, urljoin, urlparse

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.uix.label import Label

from android.runnable import run_on_ui_thread
from jnius import PythonJavaClass, autoclass, cast, java_method

try:
    from publicsuffix2 import get_sld
    PSL_AVAILABLE = True
except ImportError:
    PSL_AVAILABLE = False


# =========================================================
# 1. JNI HELPERS & SAFE JAVA INTERFACE BRIDGES
# =========================================================

JavaString = autoclass("java.lang.String")


def jstr(text):
    return cast("java.lang.CharSequence", JavaString(str(text)))


def jcolor(argb):
    return argb - 0x100000000 if argb >= 0x80000000 else argb


class ClickListener(PythonJavaClass):
    __javainterfaces__ = ["android/view/View$OnClickListener"]
    __javacontext__ = "app"

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    @java_method("(Landroid/view/View;)V")
    def onClick(self, view):
        try:
            self.callback()
        except Exception:
            print(traceback.format_exc())


class DialogClickListener(PythonJavaClass):
    __javainterfaces__ = ["android/content/DialogInterface$OnClickListener"]
    __javacontext__ = "app"

    def __init__(self, callback=None):
        super().__init__()
        self.callback = callback

    @java_method("(Landroid/content/DialogInterface;I)V")
    def onClick(self, dialog, which):
        try:
            if self.callback:
                self.callback()
        except Exception:
            print(traceback.format_exc())


class EditorActionListener(PythonJavaClass):
    __javainterfaces__ = ["android/widget/TextView$OnEditorActionListener"]
    __javacontext__ = "app"

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    @java_method("(Landroid/widget/TextView;ILandroid/view/KeyEvent;)Z")
    def onEditorAction(self, view, action_id, event):
        try:
            EditorInfo = autoclass("android.view.inputmethod.EditorInfo")
            KeyEvent = autoclass("android.view.KeyEvent")
            is_action = action_id in (
                EditorInfo.IME_ACTION_GO,
                EditorInfo.IME_ACTION_DONE,
                EditorInfo.IME_ACTION_SEARCH,
            )
            is_enter = (
                event is not None
                and event.getAction() == KeyEvent.ACTION_DOWN
                and event.getKeyCode() == KeyEvent.KEYCODE_ENTER
            )
            if is_action or is_enter:
                self.callback()
                return True
        except Exception:
            print(traceback.format_exc())
        return False


class JsCallback(PythonJavaClass):
    __javainterfaces__ = ["android/webkit/ValueCallback"]
    __javacontext__ = "app"

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    @java_method("(Ljava/lang/Object;)V")
    def onReceiveValue(self, value):
        try:
            self.callback(str(value) if value is not None else "")
        except Exception:
            print(traceback.format_exc())


class BlockDownloadListener(PythonJavaClass):
    __javainterfaces__ = ["android/webkit/DownloadListener"]
    __javacontext__ = "app"

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    @java_method("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;J)V")
    def onDownloadStart(self, url, user_agent, content_disp, mimetype, content_len):
        try:
            self.callback(str(url or ""), str(mimetype or ""))
        except Exception:
            print(traceback.format_exc())


# =========================================================
# 2. SECURITY POLICY & THREAD-SAFE MONITOR
# =========================================================

class SecurityPolicy:
    MODES = ("STRICT", "PARANOID", "COMPAT")

    def __init__(self):
        self.privacy_mode = "STRICT"
        self.https_only = True
        self.pre_scan_enabled = True
        self.cloudflare_dns_enabled = True
        self.phishing_db_enabled = True
        self.fail_closed_prescan = True
        self.auto_wipe_on_exit = False
        self.js_enabled = True
        self.locked_target = None
        self.lock_mode = "EXACT"
        self.panic_active = False


class SecurityMonitor:
    def __init__(self, max_events=100):
        self._lock = threading.RLock()
        self._max_events = max_events
        self.stats = {
            "phishing_db": 0,
            "cloudflare_sec": 0,
            "pre_scan": 0,
            "ssrf_lan": 0,
            "http_scheme": 0,
            "ssl": 0,
            "downloads": 0,
            "redirects": 0,
            "ads_traps": 0,
            "bot_blocks": 0,
            "storage": 0,
            "errors": 0,
        }
        self.events = []

    def log(self, category, detail, increment=1):
        with self._lock:
            if category in self.stats and increment > 0:
                self.stats[category] += increment
            stamp = datetime.now().strftime("%H:%M:%S")
            self.events.append(f"[{stamp}] [{category}] {detail}")
            if len(self.events) > self._max_events:
                del self.events[:-self._max_events]

    def total_blocked(self):
        with self._lock:
            return sum(
                self.stats[k]
                for k in (
                    "phishing_db", "cloudflare_sec", "pre_scan", "ssrf_lan",
                    "http_scheme", "ssl", "downloads", "redirects", "ads_traps"
                )
            )

    def build_report(self, policy, real_ua, db_info):
        with self._lock:
            recent = list(reversed(self.events[-15:]))
            s = dict(self.stats)

        lock_desc = f"{policy.locked_target} ({policy.lock_mode})" if policy.locked_target else "غير مفعل"
        lines = [
            "=== بنية CodeRFortressV3 وقيود الملف الواحد ===",
            "• قيود PyJNIus: وراثة WebViewClient غير ممكنة في ملف Python واحد دون Java مضمّن في APK؛",
            "  لذا تُفرض الحماية المسبقة عبر: Phishing.Database + Cloudflare 1.1.1.2 + TLS Pre-Scan + Safe View.",
            "• درع JS: طبقة تخفيف مساعدة بعد التحميل (Post-Load).",
            f"• وضع الخصوصية: {policy.privacy_mode}",
            f"• قاعدة Phishing.Database: {db_info['count']} نطاق | التحديث: {db_info['last_sync_str']}",
            f"• قائمة الحظر المخصصة: {len(CUSTOM_BLOCKED_LINKS)} عنصر",
            f"• فحص Cloudflare 1.1.1.2: {'ON' if policy.cloudflare_dns_enabled else 'OFF'}",
            f"• الفحص المسبق الصارم: {'ON' if policy.pre_scan_enabled else 'OFF'}",
            f"• قفل النطاق: {lock_desc}",
            f"• المسح المجدول: {'ON' if policy.auto_wipe_on_exit else 'OFF'}",
            f"• User-Agent الأصلي: {real_ua[:70]}...",
            "",
            "=== الإحصائيات ===",
            f"• حظر Phishing.Database (SQLite): {s['phishing_db']}",
            f"• حظر Cloudflare Security (0.0.0.0): {s['cloudflare_sec']}",
            f"• حظر الفحص المسبق (Pre-Scan): {s['pre_scan']}",
            f"• حظر الشبكة المحلية (SSRF/LAN): {s['ssrf_lan']}",
            f"• رفض بروتوكولات غير HTTPS: {s['http_scheme']}",
            f"• أخطاء شهادات TLS/SSL: {s['ssl']}",
            f"• حظر التحميلات: {s['downloads']}",
            f"• صد تحويلات / قائمة مخصصة: {s['redirects']}",
            f"• تنظيف DOM بعد التحميل: {s['ads_traps']}",
            f"• استشارات البوت: {s['bot_blocks']}",
            f"• عمليات مسح التخزين: {s['storage']}",
            "",
            "=== آخر الأحداث ===",
        ]
        if recent:
            lines.extend(recent)
        else:
            lines.append("لا توجد أحداث مسجلة بعد.")
        return "\n".join(lines)


# =========================================================
# 3. SSL HELPER, PHISHING DATABASE (SQLITE) & CLOUDFLARE 1.1.1.2
# =========================================================

def build_ssl_context():
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        pass
    if os.path.isdir("/system/etc/security/cacerts"):
        try:
            return ssl.create_default_context(capath="/system/etc/security/cacerts")
        except Exception:
            pass
    return ssl.create_default_context()


class PhishingDatabase:
    # (الاسم، الرابط) - لإضافة قائمة جديدة أضف سطراً هنا
    FEEDS = (
        ("destroylist", "https://raw.githubusercontent.com/phishdestroy/destroylist/main/list.txt"),
        ("phishunt", "https://phishunt.io/blocklist/domains.txt"),
        ("blp-phishing", "https://blocklistproject.github.io/Lists/alt-version/phishing-nl.txt"),
        ("blp-malware", "https://blocklistproject.github.io/Lists/alt-version/malware-nl.txt"),
        ("blp-scam", "https://blocklistproject.github.io/Lists/alt-version/scam-nl.txt"),
        ("blp-ransomware", "https://blocklistproject.github.io/Lists/alt-version/ransomware-nl.txt"),
        ("blp-redirect", "https://blocklistproject.github.io/Lists/alt-version/redirect-nl.txt"),
        ("hagezi-tif", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt"),
        ("phishing-database", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"),
        # ("malicious-links", "ضع هنا رابط القائمة الخام"),
    )
    # مضيفات لا تحظر أبداً حتى لو ظهرت بالخطأ في قائمة
    NEVER_BLOCK = {"google.com", "www.google.com", "github.com", "raw.githubusercontent.com"}
    SYNC_INTERVAL_SEC = 86400
    _DOMAIN_RE = re.compile(r"^[a-z0-9_][a-z0-9_.-]{1,251}[a-z0-9]$")

    def __init__(self, db_path, monitor):
        self.db_path = db_path
        self.monitor = monitor
        self._sync_lock = threading.Lock()
        self._read_lock = threading.RLock()
        self._syncing = False
        self._conn = None
        self._init_db()

    def _init_db(self):
        try:
            self._conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS threat_domains "
                "(domain TEXT, source TEXT, PRIMARY KEY (domain, source))"
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_source ON threat_domains(source)")
            self._conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
            self._conn.commit()
        except Exception as e:
            self.monitor.log("errors", f"SQLite init error: {e}")

    def get_info(self):
        count = 0
        last_ts = 0.0
        with self._read_lock:
            if self._conn:
                try:
                    row_c = self._conn.execute("SELECT value FROM meta WHERE key='multi_count'").fetchone()
                    row_t = self._conn.execute("SELECT value FROM meta WHERE key='multi_sync'").fetchone()
                    if row_c:
                        count = int(row_c[0])
                    if row_t:
                        last_ts = float(row_t[0])
                except Exception:
                    pass
        if last_ts > 0:
            last_str = datetime.fromtimestamp(last_ts).strftime("%Y-%m-%d %H:%M")
        else:
            last_str = "لم يُحدّث بعد"
        return {"count": count, "last_ts": last_ts, "last_sync_str": last_str, "syncing": self._syncing}

    def needs_sync(self):
        info = self.get_info()
        return (info["count"] == 0) or ((time.time() - info["last_ts"]) >= self.SYNC_INTERVAL_SEC)

    def sync_async(self, force=False, on_complete=None):
        if self._syncing:
            return
        if not force and not self.needs_sync():
            return

        def worker():
            if not self._sync_lock.acquire(blocking=False):
                return
            self._syncing = True
            ok = False
            msg = ""
            try:
                ok, msg = self._download_and_import()
            finally:
                self._syncing = False
                self._sync_lock.release()
            if on_complete:
                try:
                    on_complete(ok, msg)
                except Exception:
                    pass

        threading.Thread(target=worker, daemon=True).start()

    @classmethod
    def parse_line(cls, line):
        line = line.strip().lower()
        if not line or line.startswith(("#", "!", "[")):
            return ""
        parts = line.split()
        item = parts[0]
        if item in ("0.0.0.0", "127.0.0.1") and len(parts) > 1:
            item = parts[1]
        if "://" in item:
            item = urlparse(item).hostname or ""
        if item.startswith("*."):
            item = item[2:]
        item = item.strip(".")
        if "." not in item or not cls._DOMAIN_RE.match(item):
            return ""
        return item

    def _import_feed(self, conn, name, url, ctx):
        req = urllib.request.Request(url, headers={"User-Agent": "codeR-Fortress/3.0"})
        conn.execute("CREATE TEMP TABLE IF NOT EXISTS staging (domain TEXT PRIMARY KEY)")
        conn.execute("DELETE FROM staging")
        batch = []
        insert = "INSERT OR IGNORE INTO staging(domain) VALUES (?)"
        with urllib.request.urlopen(req, context=ctx, timeout=30.0) as resp:
            for raw_line in resp:
                domain = self.parse_line(raw_line.decode("utf-8", errors="ignore"))
                if domain:
                    batch.append((domain,))
                if len(batch) >= 5000:
                    conn.executemany(insert, batch)
                    batch.clear()
        if batch:
            conn.executemany(insert, batch)
        total = conn.execute("SELECT COUNT(*) FROM staging").fetchone()[0]
        conn.commit()
        if total < 20:
            raise ValueError(f"feed too small ({total})")
        with conn:
            conn.execute("DELETE FROM threat_domains WHERE source=?", (name,))
            conn.execute("INSERT INTO threat_domains SELECT domain, ? FROM staging", (name,))
        return total

    def _download_and_import(self):
        ctx = build_ssl_context()
        wconn = None
        ok_feeds, failed = 0, []
        try:
            wconn = sqlite3.connect(self.db_path, timeout=30.0)
            wconn.execute("PRAGMA journal_mode=WAL")
            wconn.execute("PRAGMA synchronous=NORMAL")
            for name, url in self.FEEDS:
                try:
                    total = self._import_feed(wconn, name, url, ctx)
                    ok_feeds += 1
                    self.monitor.log("storage", f"Feed {name}: {total}", increment=0)
                except Exception as e:
                    wconn.rollback()
                    failed.append(name)
                    self.monitor.log("errors", f"Feed {name} failed: {e}")
            if not ok_feeds:
                return False, "فشل تحديث كل القوائم"
            count = wconn.execute("SELECT COUNT(DISTINCT domain) FROM threat_domains").fetchone()[0]
            with wconn:
                wconn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('multi_count', ?)", (str(count),))
                wconn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('multi_sync', ?)", (str(time.time()),))
            msg = f"تم تحديث {ok_feeds} قوائم: {count} نطاق"
            if failed:
                msg += f" | فشل: {', '.join(failed)}"
            return True, msg
        except Exception as e:
            self.monitor.log("errors", f"Feeds sync failed: {e}")
            return False, f"فشل تحديث القوائم: {e}"
        finally:
            if wconn:
                wconn.close()

    def is_phishing(self, host):
        h = NavigationGuard.normalize_host(host)
        if not h or NavigationGuard.parse_ip(h) is not None:
            return False, ""

        if h in self.NEVER_BLOCK:
            return False, ""

        parts = [p for p in h.split(".") if p]
        candidates = []
        for idx in range(len(parts) - 1):
            sub = ".".join(parts[idx:])
            if "." in sub:
                candidates.append(sub)

        if not candidates:
            return False, ""

        with self._read_lock:
            if not self._conn:
                return False, ""
            try:
                placeholders = ",".join("?" for _ in candidates)
                sql = f"SELECT domain, source FROM threat_domains WHERE domain IN ({placeholders}) LIMIT 1"
                row = self._conn.execute(sql, candidates).fetchone()
                if row:
                    return True, f"{row[0]} @ {row[1]}"
            except Exception as e:
                self.monitor.log("errors", f"SQLite query error: {e}")
        return False, ""

    def close(self):
        with self._read_lock:
            if self._conn:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None


class CloudflareSecurityGuard:
    DOH_URL = "https://security.cloudflare-dns.com/dns-query"
    DNS_SERVERS = ("1.1.1.2", "1.0.0.2")
    SKIP_HOSTS = {
        "security.cloudflare-dns.com",
        "cloudflare-dns.com",
        "one.one.one.one",
        "raw.githubusercontent.com",
    }
    CACHE_TTL_SEC = 300.0
    _cache = {}
    _cache_lock = threading.Lock()

    @classmethod
    def check_domain(cls, host, fail_closed=True):
        h = NavigationGuard.normalize_host(host)
        if not h or NavigationGuard.parse_ip(h) is not None or h in cls.SKIP_HOSTS:
            return {"allow": True, "can_override": False, "reason": "Skipped internal/IP", "ips": []}

        now = time.monotonic()
        with cls._cache_lock:
            cached = cls._cache.get(h)
            if cached and now < cached["exp"]:
                return cached["res"]

        ips, err = cls._query_doh(h)
        source = "Cloudflare DoH (1.1.1.2)"

        if ips is None:
            udp_ips, udp_err = cls._query_udp_dns(h)
            if udp_ips is not None:
                ips = udp_ips
                err = None
                source = "Cloudflare UDP (1.1.1.2)"
            else:
                err = f"DoH: {err} | UDP: {udp_err}"

        if ips is None:
            if fail_closed:
                return {
                    "allow": False,
                    "can_override": True,
                    "reason": f"تعذر فحص Cloudflare 1.1.1.2 ({err})",
                    "ips": [],
                }
            return {"allow": True, "can_override": False, "reason": "Cloudflare unreachable", "ips": []}

        if "0.0.0.0" in ips or "::" in ips:
            res = {
                "allow": False,
                "can_override": False,
                "reason": f"Blocked by {source}: returned 0.0.0.0 (Malware/Phishing)",
                "ips": ips,
            }
        else:
            res = {
                "allow": True,
                "can_override": False,
                "reason": f"{source} Clean",
                "ips": ips,
            }

        with cls._cache_lock:
            if len(cls._cache) > 300:
                cls._cache.clear()
            cls._cache[h] = {"exp": now + cls.CACHE_TTL_SEC, "res": res}
        return res

    @classmethod
    def _query_doh(cls, host):
        ctx = build_ssl_context()
        url = f"{cls.DOH_URL}?name={quote_plus(host)}&type=A"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": "codeR-Fortress/3.0"},
        )
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=3.0) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                answers = payload.get("Answer") or []
                ips = [str(a.get("data", "")).strip() for a in answers if a.get("type") in (1, 28)]
                return ips, None
        except Exception as e:
            return None, str(e)

    @classmethod
    def _query_udp_dns(cls, host):
        try:
            labels = [p.encode("ascii") for p in host.split(".") if p]
            if not labels:
                return None, "Empty host"
            qname = b"".join(bytes([len(lbl)]) + lbl for lbl in labels) + b"\x00"
        except Exception as e:
            return None, str(e)

        tx_id = os.urandom(2)
        packet = tx_id + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"

        last_err = "No response"
        for server in cls.DNS_SERVERS:
            sock = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(2.5)
                sock.sendto(packet, (server, 53))
                data, _ = sock.recvfrom(1024)
                ips = cls._parse_dns_a_response(data, tx_id)
                if ips is not None:
                    return ips, None
            except Exception as e:
                last_err = str(e)
            finally:
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass
        return None, last_err

    @staticmethod
    def _parse_dns_a_response(data, expected_tx):
        if len(data) < 12 or data[:2] != expected_tx:
            return None
        qdcount, ancount = struct.unpack("!HH", data[4:8])
        pos = 12

        def skip_name(buf, offset):
            jumps = 0
            while offset < len(buf) and jumps < 64:
                length = buf[offset]
                if length == 0:
                    return offset + 1
                if (length & 0xC0) == 0xC0:
                    return offset + 2
                offset += 1 + length
                jumps += 1
            return len(buf)

        for _ in range(qdcount):
            pos = skip_name(data, pos) + 4
            if pos > len(data):
                return None

        ips = []
        for _ in range(ancount):
            if pos >= len(data):
                break
            pos = skip_name(data, pos)
            if pos + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[pos:pos + 10])
            pos += 10
            if pos + rdlength > len(data):
                break
            if rtype == 1 and rdlength == 4:
                ips.append(".".join(str(b) for b in data[pos:pos + 4]))
            pos += rdlength
        return ips


# =========================================================
# 4. NAVIGATION GUARD, ANTI-SSRF, CUSTOM BLOCKLIST & LINK INSPECTOR
# =========================================================

AD_AND_TRACKER_HOSTS = (
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "adservice.google.com", "popads.net", "popcash.net", "adsterra.com",
    "propellerads.com", "outbrain.com", "taboola.com", "adnxs.com",
    "exoclick.com", "juicyads.com", "trafficjunky.com", "clickadu.com",
    "hilltopads.com", "monetag.com", "richads.com", "evadav.com",
    "pushground.com", "coinhive.com", "cryptoloot.pro", "mgid.com",
    "revcontent.com", "criteo.com", "pubmatic.com", "rubiconproject.com",
    "openx.net", "scorecardresearch.com", "quantserve.com",
    "hotjar.com", "mc.yandex.ru",
)

# ---------------------------------------------------------
# قائمة الحظر الخاصة بك: أضف هنا كل ما تريد.
#  - "example.com"            يحظر النطاق وكل نطاقاته الفرعية
#  - "example.com/ads"        يحظر هذا المسار فقط على ذلك النطاق
#  - اكتبها بحروف صغيرة، مع أو بدون https://
#  - كل عنصر بين علامتي اقتباس وبعده فاصلة
# ---------------------------------------------------------
CUSTOM_BLOCKED_LINKS = (
    "example-bad.com",
    "tracker.site.net",
    "somesite.com/ads",
    "wuytg.com",
    "comvid.website",
    # أضف المزيد هنا ...
)


class CustomBlocklist:
    @staticmethod
    def clean(raw):
        e = (raw or "").strip().lower()
        for p in ("https://", "http://"):
            if e.startswith(p):
                e = e[len(p):]
        return e.strip("/")

    @classmethod
    def match(cls, url):
        try:
            p = urlparse(url if "://" in url else "https://" + url)
        except Exception:
            return ""
        host = (p.hostname or "").lower().strip(".")
        host_path = host + (p.path or "").lower()
        for raw in CUSTOM_BLOCKED_LINKS:
            e = cls.clean(raw)
            if not e:
                continue
            if "/" in e:
                if e in host_path:
                    return e
            elif host == e or host.endswith("." + e):
                return e
        return ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NavigationGuard:
    FALLBACK_MULTI_SUFFIXES = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
        "com.br", "com.eg", "com.sa", "net.sa", "org.sa", "com.jo", "net.jo",
        "org.jo", "gov.jo", "com.tr", "co.jp", "ne.jp", "or.jp", "com.mx",
        "co.in", "com.cn", "co.za", "com.sg", "co.kr", "com.ar", "com.tw",
        "com.hk", "com.ua", "com.pl", "github.io", "gitlab.io", "pages.dev",
        "workers.dev", "vercel.app", "netlify.app", "herokuapp.com", "blogspot.com",
    }

    DANGEROUS_SCHEMES = (
        "http://", "file://", "content://", "javascript:",
        "intent://", "market://", "data:", "ftp://", "tel:", "sms:", "ws://"
    )

    DANGEROUS_EXTENSIONS = (
        ".apk", ".apks", ".xapk", ".exe", ".msi", ".bat", ".cmd",
        ".scr", ".ps1", ".vbs", ".sh", ".jar", ".dex"
    )

    @staticmethod
    def normalize_host(raw_host):
        host = (raw_host or "").strip().strip(".").lower()
        if not host:
            return ""
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        try:
            return host.encode("idna").decode("ascii")
        except Exception:
            return host

    @staticmethod
    def parse_ip(host):
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            return None

    @staticmethod
    def is_non_public_ip(ip_obj):
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )

    @classmethod
    def extract_lock_target(cls, url, mode="EXACT"):
        try:
            parsed = urlparse(url)
        except Exception:
            return ""
        host = cls.normalize_host(parsed.hostname)
        if not host:
            return ""
        if mode == "EXACT" or cls.parse_ip(host) is not None:
            return host
        if PSL_AVAILABLE:
            try:
                return get_sld(host)
            except Exception:
                pass
        parts = [p for p in host.split(".") if p]
        if len(parts) <= 2:
            return host
        last_two = ".".join(parts[-2:])
        if last_two in cls.FALLBACK_MULTI_SUFFIXES and len(parts) >= 3:
            return ".".join(parts[-3:])
        return last_two

    @classmethod
    def host_matches_ad(cls, host):
        h = cls.normalize_host(host)
        if not h or cls.parse_ip(h) is not None:
            return False
        for ad in AD_AND_TRACKER_HOSTS:
            if h == ad or h.endswith("." + ad):
                return True
        return False

    @classmethod
    def validate_url(cls, url, locked_target=None, lock_mode="EXACT", https_only=True):
        try:
            parsed = urlparse(url)
        except Exception:
            return False, "Malformed URL"

        scheme = (parsed.scheme or "").lower()
        if https_only and scheme != "https":
            return False, f"Rejected scheme: {scheme or 'none'}"
        if scheme not in ("https", "http"):
            return False, f"Unsafe scheme: {scheme}"

        host = cls.normalize_host(parsed.hostname)
        if not host:
            return False, "Missing hostname"

        if parsed.username or parsed.password:
            return False, "Blocked @ credential spoofing URL"

        try:
            port = parsed.port
        except ValueError:
            return False, "Invalid port in URL"

        if port not in (None, 443):
            return False, f"Blocked non-standard port: {port}"

        ip_obj = cls.parse_ip(host)
        if ip_obj is not None and cls.is_non_public_ip(ip_obj):
            return False, f"Blocked private/local IP ({host})"

        if cls.host_matches_ad(host):
            return False, f"Blocked ad/tracker host: {host}"

        hit = CustomBlocklist.match(url)
        if hit:
            return False, f"Blocked custom list: {hit}"

        if locked_target:
            target = cls.normalize_host(locked_target)
            target_ip = cls.parse_ip(target)
            if target_ip is not None or ip_obj is not None:
                if ip_obj != target_ip:
                    return False, f"Outside locked IP ({host})"
            elif lock_mode == "EXACT":
                if host != target:
                    return False, f"Outside exact host lock ({host})"
            else:
                if not (host == target or host.endswith("." + target)):
                    return False, f"Outside locked domain ({host})"

        return True, host


class LinkInspector:
    @staticmethod
    def check_dns_public(host):
        ip_obj = NavigationGuard.parse_ip(host)
        if ip_obj is not None:
            if NavigationGuard.is_non_public_ip(ip_obj):
                return False, f"Blocked non-public IP: {host}"
            return True, host
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            for info in infos:
                addr = info[4][0]
                resolved_ip = NavigationGuard.parse_ip(addr)
                if resolved_ip is not None and NavigationGuard.is_non_public_ip(resolved_ip):
                    return False, f"DNS resolved to private/local IP ({addr})"
            return True, "DNS OK"
        except Exception as e:
            return False, f"DNS lookup failed ({e})"

    @classmethod
    def static_audit(cls, url, phishing_db=None, use_phishing_db=True):
        ok, info = NavigationGuard.validate_url(url, https_only=True)
        if not ok:
            if "private/local IP" in info:
                cat = "ssrf_lan"
            elif "custom list" in info:
                cat = "redirects"
            else:
                cat = "pre_scan"
            return {"safe": False, "category": cat, "reason": info, "warnings": [], "host": ""}

        host = info
        if use_phishing_db and phishing_db:
            is_phish, matched = phishing_db.is_phishing(host)
            if is_phish:
                return {
                    "safe": False,
                    "category": "phishing_db",
                    "reason": f"Phishing.Database match ({matched})",
                    "warnings": ["نطاق مصنف ضمن قائمة التصيّد النشطة"],
                    "host": host,
                }

        parsed = urlparse(url)
        warnings = []

        if "xn--" in host:
            warnings.append("نطاق دولي مُرمّز (Punycode xn--) — راجع الهجاء بدقة")
        if NavigationGuard.parse_ip(host) is not None:
            warnings.append("عنوان IP مباشر بدلاً من اسم نطاق")
        if len(host.split(".")) >= 5:
            warnings.append("كثرة النطاقات الفرعية (احتمال تمويه)")
        if len(url) > 350:
            warnings.append("رابط طويل جداً")

        path_low = (parsed.path or "").lower()
        if path_low.endswith(NavigationGuard.DANGEROUS_EXTENSIONS):
            return {
                "safe": False,
                "category": "pre_scan",
                "reason": f"Blocked dangerous file link ({os.path.splitext(path_low)[1]})",
                "warnings": warnings,
                "host": host,
            }

        return {"safe": True, "category": "ok", "reason": "OK", "warnings": warnings, "host": host}

    @classmethod
    def live_preflight(
        cls,
        url,
        real_ua,
        phishing_db=None,
        use_phishing_db=True,
        use_cloudflare=True,
        fail_closed=True,
        max_hops=4,
    ):
        audit = cls.static_audit(url, phishing_db=phishing_db, use_phishing_db=use_phishing_db)
        if not audit["safe"]:
            return {
                "allow": False,
                "can_override": False,
                "category": audit["category"],
                "reason": audit["reason"],
                "final_url": url,
                "details": audit,
            }

        ctx = build_ssl_context()
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )

        current = url
        redirects = []
        status_note = "TLS Verified"

        for _ in range(max_hops):
            cur_host = NavigationGuard.normalize_host(urlparse(current).hostname)

            if use_phishing_db and phishing_db:
                is_phish, matched = phishing_db.is_phishing(cur_host)
                if is_phish:
                    return {
                        "allow": False,
                        "can_override": False,
                        "category": "phishing_db",
                        "reason": f"Phishing.Database blocked ({matched})",
                        "final_url": current,
                        "details": audit,
                    }

            if use_cloudflare:
                cf = CloudflareSecurityGuard.check_domain(cur_host, fail_closed=fail_closed)
                if not cf["allow"]:
                    return {
                        "allow": False,
                        "can_override": cf["can_override"],
                        "category": "cloudflare_sec",
                        "reason": cf["reason"],
                        "final_url": current,
                        "details": audit,
                    }

            dns_ok, dns_msg = cls.check_dns_public(cur_host)
            if not dns_ok:
                return {
                    "allow": False,
                    "can_override": False,
                    "category": "ssrf_lan",
                    "reason": dns_msg,
                    "final_url": current,
                    "details": audit,
                }

            attempt_methods = ("HEAD", "GET_RANGE")
            hop_redirect = None

            for method in attempt_methods:
                headers = {"User-Agent": real_ua or "Mozilla/5.0"}
                if method == "GET_RANGE":
                    headers["Range"] = "bytes=0-0"
                    req_method = "GET"
                else:
                    req_method = "HEAD"

                req = urllib.request.Request(current, method=req_method, headers=headers)
                try:
                    resp = opener.open(req, timeout=3.5)
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    cdisp = (resp.headers.get("Content-Disposition") or "").lower()
                    cf_label = " | CF 1.1.1.2 OK" if use_cloudflare else ""
                    status_note = f"HTTP {resp.status} | TLS OK{cf_label}"
                    resp.close()

                    if "android.package-archive" in ctype or ".apk" in cdisp:
                        return {
                            "allow": False,
                            "can_override": False,
                            "category": "pre_scan",
                            "reason": "Blocked APK download endpoint",
                            "final_url": current,
                            "details": audit,
                        }
                    hop_redirect = None
                    break

                except urllib.error.HTTPError as e:
                    code = e.code
                    loc = e.headers.get("Location", "") if e.headers else ""
                    e.close()

                    if code in (301, 302, 303, 307, 308) and loc:
                        next_url = urljoin(current, loc.strip())
                        redirects.append(next_url)
                        next_audit = cls.static_audit(
                            next_url, phishing_db=phishing_db, use_phishing_db=use_phishing_db
                        )
                        if not next_audit["safe"]:
                            return {
                                "allow": False,
                                "can_override": False,
                                "category": next_audit["category"],
                                "reason": f"Blocked redirect: {next_audit['reason']}",
                                "final_url": next_url,
                                "details": next_audit,
                            }
                        hop_redirect = next_url
                        break

                    if code in (405, 501) and method == "HEAD":
                        continue

                    if code in (403, 429) and fail_closed:
                        return {
                            "allow": False,
                            "can_override": True,
                            "category": "pre_scan",
                            "reason": f"Pre-scan blocked by CDN/Anti-Bot (HTTP {code})",
                            "final_url": current,
                            "details": audit,
                        }
                    status_note = f"HTTP {code} | TLS Verified"
                    hop_redirect = None
                    break

                except urllib.error.URLError as e:
                    reason_obj = e.reason
                    if isinstance(reason_obj, ssl.SSLCertVerificationError):
                        return {
                            "allow": False,
                            "can_override": False,
                            "category": "ssl",
                            "reason": f"Invalid SSL Certificate: {reason_obj}",
                            "final_url": current,
                            "details": audit,
                        }
                    if fail_closed:
                        return {
                            "allow": False,
                            "can_override": True,
                            "category": "pre_scan",
                            "reason": f"Pre-scan failed closed ({reason_obj})",
                            "final_url": current,
                            "details": audit,
                        }
                    status_note = f"Pre-scan skipped ({reason_obj})"
                    hop_redirect = None
                    break

                except Exception as e:
                    if fail_closed:
                        return {
                            "allow": False,
                            "can_override": True,
                            "category": "pre_scan",
                            "reason": f"Pre-scan error ({e})",
                            "final_url": current,
                            "details": audit,
                        }
                    status_note = f"Pre-scan note ({e})"
                    hop_redirect = None
                    break

            if hop_redirect:
                current = hop_redirect
                continue
            break

        audit["redirects"] = redirects
        audit["status_note"] = status_note
        return {
            "allow": True,
            "can_override": False,
            "category": "ok",
            "reason": status_note,
            "final_url": current,
            "details": audit,
        }


# =========================================================
# 5. PYTHON-CONTROLLED SAFE HTML SANITIZER (SAFE VIEW)
# =========================================================

class _SafeHTMLSanitizer(HTMLParser):
    STRIP_SUBTREE_TAGS = {
        "script", "style", "iframe", "frame", "frameset", "object",
        "embed", "applet", "svg", "math", "noscript", "template"
    }
    DROP_SELF_TAGS = {
        "img", "video", "audio", "source", "track", "picture",
        "canvas", "meta", "link", "base", "form", "input",
        "button", "textarea", "select", "option"
    }
    ALLOWED_TAGS = {
        "p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6",
        "ul", "ol", "li", "b", "strong", "i", "em", "u",
        "blockquote", "pre", "code", "table", "thead", "tbody",
        "tr", "th", "td", "div", "span"
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._out = []
        self._skip_depth = 0
        self._in_anchor = False
        self._anchor_href = ""
        self._anchor_text = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in self.STRIP_SUBTREE_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0 or t in self.DROP_SELF_TAGS:
            return
        if t == "a":
            self._in_anchor = True
            self._anchor_text = []
            href = ""
            for k, v in attrs:
                if k.lower() == "href" and v:
                    href = v.strip()
                    break
            self._anchor_href = href
            return
        if t in self.ALLOWED_TAGS:
            self._out.append(f"<{t}>")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in self.STRIP_SUBTREE_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t == "a" and self._in_anchor:
            txt = html.escape("".join(self._anchor_text).strip() or "رابط")
            href = html.escape(self._anchor_href[:120])
            self._out.append(f"<span class='lnk'>[{txt} → {href}]</span>")
            self._in_anchor = False
            self._anchor_href = ""
            self._anchor_text = []
            return
        if t in self.ALLOWED_TAGS and t not in ("br", "hr"):
            self._out.append(f"</{t}>")

    def handle_data(self, data):
        if self._skip_depth > 0:
            return
        if self._in_anchor:
            self._anchor_text.append(data)
        else:
            self._out.append(html.escape(data))

    def get_sanitized_body(self):
        return "".join(self._out)


class SafePageFetcher:
    MAX_BYTES = 512 * 1024

    @classmethod
    def fetch_sanitized_html(cls, url, real_ua, phishing_db=None, use_phishing_db=True, use_cloudflare=True, fail_closed=True):
        pre = LinkInspector.live_preflight(
            url,
            real_ua,
            phishing_db=phishing_db,
            use_phishing_db=use_phishing_db,
            use_cloudflare=use_cloudflare,
            fail_closed=fail_closed,
        )
        if not pre["allow"]:
            return False, pre["reason"], ""

        final_url = pre["final_url"]
        ctx = build_ssl_context()
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )
        req = urllib.request.Request(
            final_url,
            method="GET",
            headers={"User-Agent": real_ua or "Mozilla/5.0", "Accept": "text/html"},
        )
        try:
            resp = opener.open(req, timeout=5.0)
            raw_bytes = resp.read(cls.MAX_BYTES)
            resp.close()
            text = raw_bytes.decode("utf-8", errors="replace")

            parser = _SafeHTMLSanitizer()
            parser.feed(text)
            parser.close()
            body = parser.get_sanitized_body()

            safe_doc = f"""<!DOCTYPE html>
<html dir="auto"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{{background:#0d1117;color:#e6edf3;font-family:sans-serif;padding:14px;line-height:1.65;word-wrap:break-word;}}
.banner{{background:#11261a;border:1px solid #2ea043;color:#7ee787;padding:10px;border-radius:8px;margin-bottom:14px;font-size:13px;}}
.lnk{{color:#79c0ff;font-size:12px;background:#161b22;padding:2px 5px;border-radius:4px;}}
pre,code{{background:#161b22;padding:4px 6px;border-radius:6px;overflow-x:auto;}}
</style></head><body>
<div class="banner">🛡️ <b>Safe View (قراءة معزولة عبر Python):</b> صفر JavaScript، صفر كوكيز، صفر طلبات فرعية.<br>المصدر: {html.escape(final_url)}</div>
{body}
</body></html>"""
            return True, final_url, safe_doc
        except Exception as e:
            return False, f"Safe View fetch failed: {e}", ""


# =========================================================
# 6. STORAGE & PRIVACY MANAGER
# =========================================================

class StorageManager:
    DATA_SUFFIX = "kivy_fortress_v3"
    WIPE_MARKER = ".fortress_v3_wipe_pending"

    def __init__(self, activity, monitor):
        self.activity = activity
        self.monitor = monitor
        self._cookie_cb = JsCallback(self._on_cookie_callback)
        self._pending_done = None

    def get_cookie_callback_ref(self):
        return self._cookie_cb

    def _get_marker_path(self):
        files_dir = str(self.activity.getFilesDir().getAbsolutePath())
        return os.path.join(files_dir, self.WIPE_MARKER)

    def _get_webview_dir(self):
        try:
            data_dir = str(self.activity.getDataDir().getAbsolutePath())
        except Exception:
            data_dir = os.path.dirname(str(self.activity.getFilesDir().getAbsolutePath()))
        return os.path.join(data_dir, f"app_webview_{self.DATA_SUFFIX}")

    def mark_disk_wipe_pending(self):
        try:
            with open(self._get_marker_path(), "w", encoding="utf-8") as f:
                f.write("1")
        except Exception as e:
            self.monitor.log("errors", f"Wipe marker error: {e}")

    def perform_preinit_disk_wipe_if_marked(self):
        marker = self._get_marker_path()
        if not os.path.exists(marker):
            return False
        try:
            wv_dir = self._get_webview_dir()
            if os.path.isdir(wv_dir):
                shutil.rmtree(wv_dir, ignore_errors=True)
            os.remove(marker)
            self.monitor.log("storage", "Pre-init disk wipe executed cleanly")
            return True
        except Exception as e:
            self.monitor.log("errors", f"Pre-init disk wipe failed: {e}")
            return False

    def apply_privacy_profile(self, webview, settings, policy, real_ua):
        WebSettings = autoclass("android.webkit.WebSettings")
        BuildVersion = autoclass("android.os.Build$VERSION")
        CookieManager = autoclass("android.webkit.CookieManager")

        settings.setJavaScriptEnabled(policy.js_enabled)
        settings.setJavaScriptCanOpenWindowsAutomatically(False)
        settings.setSupportMultipleWindows(False)
        settings.setAllowFileAccess(False)
        settings.setAllowContentAccess(False)
        settings.setAllowFileAccessFromFileURLs(False)
        settings.setAllowUniversalAccessFromFileURLs(False)
        settings.setGeolocationEnabled(False)
        settings.setSupportZoom(True)
        settings.setBuiltInZoomControls(True)
        settings.setDisplayZoomControls(False)
        settings.setUseWideViewPort(True)
        settings.setLoadWithOverviewMode(True)
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW)

        if real_ua:
            settings.setUserAgentString(real_ua)

        cm = CookieManager.getInstance()
        mode = policy.privacy_mode

        if mode == "PARANOID":
            settings.setDomStorageEnabled(False)
            settings.setDatabaseEnabled(False)
            settings.setCacheMode(WebSettings.LOAD_NO_CACHE)
            cm.setAcceptCookie(False)
            try:
                cm.setAcceptThirdPartyCookies(webview, False)
            except Exception:
                pass
        elif mode == "STRICT":
            settings.setDomStorageEnabled(True)
            settings.setDatabaseEnabled(False)
            settings.setCacheMode(WebSettings.LOAD_DEFAULT)
            cm.setAcceptCookie(True)
            try:
                cm.setAcceptThirdPartyCookies(webview, False)
            except Exception:
                pass
        else:
            settings.setDomStorageEnabled(True)
            settings.setDatabaseEnabled(True)
            settings.setCacheMode(WebSettings.LOAD_DEFAULT)
            cm.setAcceptCookie(True)
            try:
                cm.setAcceptThirdPartyCookies(webview, True)
            except Exception:
                pass

        try:
            settings.setSaveFormData(False)
        except Exception:
            pass
        try:
            if BuildVersion.SDK_INT >= 26:
                settings.setSafeBrowsingEnabled(True)
        except Exception:
            pass

    def wipe_all(self, webview, policy_js_enabled=False, on_done=None):
        CookieManager = autoclass("android.webkit.CookieManager")
        WebStorage = autoclass("android.webkit.WebStorage")
        WebViewDatabase = autoclass("android.webkit.WebViewDatabase")

        self._pending_done = on_done

        if policy_js_enabled:
            try:
                webview.evaluateJavascript(JS_RUNTIME_WIPE, None)
            except Exception:
                pass

        try:
            webview.clearCache(True)
            webview.clearHistory()
            webview.clearFormData()
        except Exception as e:
            self.monitor.log("errors", f"WebView clear error: {e}")

        try:
            WebStorage.getInstance().deleteAllData()
        except Exception as e:
            self.monitor.log("errors", f"WebStorage clear error: {e}")

        try:
            WebViewDatabase.getInstance(self.activity).clearHttpAuthUsernamePassword()
        except Exception:
            pass

        try:
            cm = CookieManager.getInstance()
            cm.removeSessionCookies(None)
            cm.removeAllCookies(self._cookie_cb)
            cm.flush()
        except Exception as e:
            self.monitor.log("errors", f"Cookie clear error: {e}")
            if self._pending_done:
                cb = self._pending_done
                self._pending_done = None
                cb()

    def _on_cookie_callback(self, raw):
        self.monitor.log("storage", f"Runtime storage & cookie wipe requested (removed={raw})")
        if self._pending_done:
            cb = self._pending_done
            self._pending_done = None
            cb()


# =========================================================
# 7. LOCAL SCREENS & AUXILIARY JS PAYLOADS
# =========================================================

BLOCK_BASE_URL = "https://fortress.blocked.local/"
PANIC_BASE_URL = "https://fortress.panic.local/"
SAFEVIEW_BASE_URL = "https://fortress.safeview.local/"

BLOCK_HTML = """<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{background:#12090c;color:#fff;font-family:sans-serif;text-align:center;padding:34px 18px;margin:0;}
.box{background:#240e14;border:2px solid #ff5252;border-radius:14px;padding:22px;}
h2{color:#ff5252;margin-top:0;font-size:19px;}
p{color:#e0e0e0;line-height:1.7;font-size:14px;}
</style></head>
<body>
<div class="box">
  <h2>🛡️ تم حظر موقع خطر أو غير آمن</h2>
  <p>تم رفض هذا الرابط بواسطة طبقات الحماية (قائمة الحظر / Phishing.Database / Cloudflare 1.1.1.2 / TLS / SSRF).</p>
  <p><b>اضغط BACK بالأعلى للعودة إلى آخر صفحة آمنة.</b></p>
</div>
</body></html>"""

PANIC_HTML = """<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{background:#090c14;color:#fff;font-family:sans-serif;text-align:center;padding:34px 18px;margin:0;}
.box{background:#141a29;border:2px solid #ff9800;border-radius:14px;padding:22px;}
h2{color:#ff9800;margin-top:0;font-size:19px;}
p{color:#d8dee9;line-height:1.7;font-size:14px;}
</style></head>
<body>
<div class="box">
  <h2>🔒 وضع الطوارئ مُفعّل</h2>
  <p>تم إيقاف JS وتعطيل الكوكيز والتخزين وجدولة مسح القرص.</p>
  <p><b>اضغط JS:OFF لإعادة التفعيل أو BACK للرجوع.</b></p>
</div>
</body></html>"""

JS_RUNTIME_WIPE = r"""
(function() {
    try { localStorage.clear(); } catch(e) {}
    try { sessionStorage.clear(); } catch(e) {}
    try {
        if (window.caches && caches.keys) {
            caches.keys().then(function(ks) { ks.forEach(function(k) { caches.delete(k); }); });
        }
    } catch(e) {}
    try {
        if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) {
            navigator.serviceWorker.getRegistrations().then(function(rs) {
                rs.forEach(function(r) { r.unregister(); });
            });
        }
    } catch(e) {}
})();
"""


def build_js_postload_mitigation(strict_sw, custom_blocks=None):
    strict_flag = "true" if strict_sw else "false"
    ad_json = json.dumps(list(AD_AND_TRACKER_HOSTS))
    custom_json = json.dumps([CustomBlocklist.clean(x) for x in (custom_blocks or []) if x])
    return (
        f"window.__fortressStrictSW = {strict_flag};\n"
        f"window.__adHosts = {ad_json};\n"
        f"window.__customBlocked = {custom_json};\n"
        + r"""
(function() {
    if (window.__fortressV3Installed) return 0;
    Object.defineProperty(window, '__fortressV3Installed', { value: true, writable: false, configurable: false });
    window.__lastUserTouch = 0;

    document.addEventListener('pointerdown', function() { window.__lastUserTouch = Date.now(); }, true);
    document.addEventListener('click', function() { window.__lastUserTouch = Date.now(); }, true);

    if (document.head && !document.querySelector('meta[name="referrer"]')) {
        try {
            var m = document.createElement('meta');
            m.name = 'referrer';
            m.content = 'no-referrer';
            document.head.appendChild(m);
        } catch(e) {}
    }

    try {
        Object.defineProperty(navigator, 'connection', { get: function() { return undefined; } });
        navigator.getBattery = undefined;
    } catch(e) {}

    try {
        var fakeGeo = {
            getCurrentPosition: function(s, err) { if (err) err({ code: 1, message: 'Denied' }); },
            watchPosition: function(s, err) { if (err) err({ code: 1, message: 'Denied' }); return 0; },
            clearWatch: function() {}
        };
        Object.defineProperty(navigator, 'geolocation', { get: function() { return fakeGeo; } });
    } catch(e) {}

    try {
        function cloneCanvas(src) {
            var cl = document.createElement('canvas');
            cl.width = src.width;
            cl.height = src.height;
            var ctx = cl.getContext('2d');
            if (ctx && src.width > 0 && src.height > 0) {
                ctx.drawImage(src, 0, 0);
                if (src.width <= 350 && src.height <= 350) {
                    var img = ctx.getImageData(0, 0, 1, 1);
                    img.data[0] = (img.data[0] + 1) % 256;
                    ctx.putImageData(img, 0, 0);
                }
            }
            return cl;
        }
        var origToDataURL = HTMLCanvasElement.prototype.toDataURL;
        HTMLCanvasElement.prototype.toDataURL = function() {
            try {
                if (this.width > 0 && this.width <= 350 && this.height <= 350) {
                    return origToDataURL.apply(cloneCanvas(this), arguments);
                }
            } catch(e) {}
            return origToDataURL.apply(this, arguments);
        };
        if (HTMLCanvasElement.prototype.toBlob) {
            var origToBlob = HTMLCanvasElement.prototype.toBlob;
            HTMLCanvasElement.prototype.toBlob = function() {
                try {
                    if (this.width > 0 && this.width <= 350 && this.height <= 350) {
                        return origToBlob.apply(cloneCanvas(this), arguments);
                    }
                } catch(e) {}
                return origToBlob.apply(this, arguments);
            };
        }
    } catch(e) {}

    try {
        function hardenWebGL(cls) {
            if (!cls || !cls.prototype) return;
            var origExt = cls.prototype.getExtension;
            cls.prototype.getExtension = function(name) {
                if (name === 'WEBGL_debug_renderer_info') return null;
                return origExt.apply(this, arguments);
            };
            var origGP = cls.prototype.getParameter;
            cls.prototype.getParameter = function(p) {
                if (p === 37445 || p === 37446) return null;
                return origGP.apply(this, arguments);
            };
        }
        hardenWebGL(window.WebGLRenderingContext);
        hardenWebGL(window.WebGL2RenderingContext);
    } catch(e) {}

    var badProtocols = ['http://', 'ws://', 'file://', 'content://', 'intent://', 'market://', 'javascript:', 'tel:', 'sms:', 'ftp://', 'data:application'];
    function isBadUrl(u) {
        var low = (u || '').toString().trim().toLowerCase();
        for (var p = 0; p < badProtocols.length; p++) {
            if (low.indexOf(badProtocols[p]) === 0) return true;
        }
        return false;
    }

    var __bl = window.__customBlocked || [];
    function isCustomBlocked(u) {
        if (!u) return false;
        var h = '', hp = '';
        try {
            var x = new URL(u.toString(), location.href);
            h = x.hostname.toLowerCase();
            hp = h + x.pathname.toLowerCase();
        } catch(e) { return false; }
        for (var i = 0; i < __bl.length; i++) {
            var e = __bl[i];
            if (!e) continue;
            if (e.indexOf('/') !== -1) {
                if (hp.indexOf(e) !== -1) return true;
            } else if (h === e || (h.length > e.length && h.slice(-(e.length + 1)) === '.' + e)) {
                return true;
            }
        }
        return false;
    }
    function isAdUrl(u) {
        var low = (u || '').toString().toLowerCase();
        for (var x = 0; x < window.__adHosts.length; x++) {
            if (low.indexOf(window.__adHosts[x]) !== -1) return true;
        }
        return isCustomBlocked(u);
    }

    function purgeCustom() {
        var n = 0;
        try {
            document.querySelectorAll('a[href],area[href],iframe[src],frame[src],script[src],img[src],embed[src],video[src],source[src],link[href],form[action]').forEach(function(el) {
                var v = el.getAttribute('href') || el.getAttribute('src') || el.getAttribute('action');
                if (isCustomBlocked(v)) { el.remove(); n++; }
            });
            document.querySelectorAll('meta[http-equiv="refresh"]').forEach(function(m) {
                var c = (m.getAttribute('content') || '').split(/url=/i)[1];
                if (c && isCustomBlocked(c.replace(/['"]/g, ''))) { m.remove(); n++; }
            });
        } catch(e) {}
        return n;
    }
    window.__purgeCustom = purgeCustom;
    purgeCustom();
    try {
        var __t = null;
        new MutationObserver(function() {
            if (__t) return;
            __t = setTimeout(function() { __t = null; purgeCustom(); }, 150);
        }).observe(document.documentElement, {childList: true, subtree: true, attributes: true, attributeFilter: ['href', 'src', 'action']});
    } catch(e) {}

    document.addEventListener('click', function(e) {
        var el = e.target && e.target.closest ? e.target.closest('a') : null;
        if (el) {
            var href = el.getAttribute('href');
            if (isBadUrl(href) || isAdUrl(href)) {
                e.preventDefault();
                e.stopPropagation();
                e.stopImmediatePropagation();
            }
        }
    }, true);

    document.addEventListener('submit', function(e) {
        var f = e.target;
        if (f && (isBadUrl(f.getAttribute('action')) || isAdUrl(f.getAttribute('action')))) {
            e.preventDefault();
            e.stopPropagation();
        }
    }, true);

    var origAddEvt = window.addEventListener;
    window.addEventListener = function(type, listener, opts) {
        if (type === 'devicemotion' || type === 'deviceorientation' || type === 'deviceorientationabsolute') return;
        return origAddEvt.apply(this, arguments);
    };

    if (window.fetch) {
        var origFetch = window.fetch;
        window.fetch = function(input) {
            var u = (typeof input === 'string') ? input : (input && input.url ? input.url : '');
            if (isBadUrl(u) || isAdUrl(u)) return Promise.reject(new Error('Blocked by Fortress JS'));
            return origFetch.apply(this, arguments);
        };
    }

    var origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url) {
        if (isBadUrl(url) || isAdUrl(url)) throw new Error('Blocked by Fortress JS');
        return origOpen.apply(this, arguments);
    };

    if (navigator.sendBeacon) {
        var origBeacon = navigator.sendBeacon.bind(navigator);
        navigator.sendBeacon = function(url, data) {
            if (isBadUrl(url) || isAdUrl(url)) return false;
            return origBeacon(url, data);
        };
    }

    if (window.WebSocket) {
        var OrigWS = window.WebSocket;
        window.WebSocket = function(url, protocols) {
            if (isBadUrl(url) || isAdUrl(url)) throw new Error('Blocked WebSocket');
            return protocols ? new OrigWS(url, protocols) : new OrigWS(url);
        };
        window.WebSocket.prototype = OrigWS.prototype;
    }

    if (window.Worker) {
        var OrigWorker = window.Worker;
        window.Worker = function(url, opts) {
            if (isBadUrl(url) || isAdUrl(url)) throw new Error('Blocked Worker');
            return new OrigWorker(url, opts);
        };
        window.Worker.prototype = OrigWorker.prototype;
    }

    if (navigator.serviceWorker && navigator.serviceWorker.register) {
        var origSW = navigator.serviceWorker.register.bind(navigator.serviceWorker);
        navigator.serviceWorker.register = function(url) {
            if (window.__fortressStrictSW || isBadUrl(url) || isAdUrl(url)) {
                return Promise.reject(new Error('ServiceWorker blocked'));
            }
            return origSW.apply(navigator.serviceWorker, arguments);
        };
    }

    try {
        if (navigator.clipboard) {
            var origWrite = navigator.clipboard.writeText ? navigator.clipboard.writeText.bind(navigator.clipboard) : null;
            navigator.clipboard.readText = function() { return Promise.reject('Blocked'); };
            if (navigator.clipboard.read) navigator.clipboard.read = function() { return Promise.reject('Blocked'); };
            if (origWrite) {
                navigator.clipboard.writeText = function(t) {
                    if (Date.now() - window.__lastUserTouch < 1500) return origWrite(t);
                    return Promise.reject('Blocked background clipboard write');
                };
            }
        }
    } catch(e) {}

    try { window.open = function() { return null; }; } catch(e) {}
    try { navigator.vibrate = function() { return false; }; } catch(e) {}
    try { window.RTCPeerConnection = undefined; window.webkitRTCPeerConnection = undefined; } catch(e) {}
    try {
        if (navigator.mediaDevices) navigator.mediaDevices.getUserMedia = function() { return Promise.reject('Blocked'); };
    } catch(e) {}
    try {
        if (window.Notification) Notification.requestPermission = function() { return Promise.resolve('denied'); };
    } catch(e) {}
    try {
        Object.defineProperty(window, 'onbeforeunload', { set: function(){}, get: function(){ return null; } });
    } catch(e) {}

    return 1;
})();
"""
    )


JS_DOM_SWEEP = r"""
(function() {
    var c = 0;
    if (window.__purgeCustom) c += window.__purgeCustom();
    var bad = document.querySelectorAll(
        'a[href^="http://"], a[href^="intent://"], a[href^="market://"], a[href^="javascript:"], a[href^="file://"], a[href^="content://"], ' +
        'iframe[src^="http://"], script[src^="http://"], img[src^="http://"], link[href^="http://"], ' +
        'form[action^="http://"], meta[http-equiv="refresh"]'
    );
    for (var i = 0; i < bad.length; i++) { bad[i].remove(); c++; }

    var hosts = window.__adHosts || [];
    if (hosts.length > 0) {
        var frames = document.querySelectorAll('iframe, script');
        for (var j = 0; j < frames.length; j++) {
            var s = (frames[j].src || '').toLowerCase();
            if (!s) continue;
            for (var h = 0; h < hosts.length; h++) {
                if (s.indexOf(hosts[h]) !== -1) { frames[j].remove(); c++; break; }
            }
        }
    }

    var linkTraps = document.querySelectorAll('a');
    for (var a = 0; a < linkTraps.length; a++) {
        var al = linkTraps[a];
        var ast = window.getComputedStyle(al);
        if (ast.pointerEvents === 'none') continue;
        if (ast.position === 'fixed' || ast.position === 'absolute') {
            var ar = al.getBoundingClientRect();
            if (ar.width >= window.innerWidth * 0.55 && ar.height >= window.innerHeight * 0.55) {
                var atxt = (al.innerText || '').trim();
                if (atxt.length === 0 && !al.querySelector('video, canvas')) {
                    al.remove();
                    c++;
                }
            }
        }
    }

    var imgTraps = document.querySelectorAll('img');
    for (var g = 0; g < imgTraps.length; g++) {
        var im = imgTraps[g];
        var ist = window.getComputedStyle(im);
        if (ist.pointerEvents === 'none') continue;
        if (ist.position === 'fixed' || ist.position === 'absolute') {
            var ir = im.getBoundingClientRect();
            if (ir.width >= window.innerWidth * 0.45 && ir.height >= window.innerHeight * 0.45) {
                var isTinySource = (im.naturalWidth > 0 && im.naturalWidth <= 2 && im.naturalHeight <= 2);
                var isTinyGif = ((im.src || '').indexOf('data:image/gif') === 0);
                var isInvisible = (parseFloat(ist.opacity) < 0.12);
                if (isTinySource || isTinyGif || isInvisible) {
                    im.remove();
                    c++;
                }
            }
        }
    }
    return c;
})();
"""


JS_BOT_ANALYZE = r"""
(function() {
    if (document.readyState === 'loading') return {status: 'LOADING'};

    var frames = document.querySelectorAll('iframe[src*="bframe"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare"]');
    for (var f = 0; f < frames.length; f++) {
        var fr = frames[f];
        var fst = window.getComputedStyle(fr);
        var frect = fr.getBoundingClientRect();
        if (fst.display !== 'none' && fst.visibility !== 'hidden' && frect.width > 150 && frect.height > 150) {
            return {status: 'CAPTCHA'};
        }
    }

    var candidateWords = [
        'get link', 'go to link', 'continue', 'next', 'next step', 'claim',
        'skip', 'proceed', 'open link', 'ready', 'download', 'verify',
        'التالي', 'متابعة', 'المتابعة', 'احصل على الرابط', 'استلام', 'تخطي', 'فتح الرابط', 'تحميل'
    ];
    var sensitiveWords = [
        'continue', 'claim', 'download', 'install', 'apk', 'verify', 'pay', 'buy', 'login', 'allow',
        'متابعة', 'استلام', 'تحميل', 'دفع', 'تسجيل الدخول', 'سماح'
    ];
    var waitWords = ['wait', 'please', 'seconds', 'sec', 'loading', 'انتظر', 'ثانية'];

    var adHosts = window.__adHosts || [];
    var curHost = location.hostname.toLowerCase();
    var els = document.querySelectorAll('button, a, input[type="button"], input[type="submit"], [role="button"]');

    var oldMarked = document.querySelector('[data-bot-candidate="1"]');
    if (oldMarked) oldMarked.removeAttribute('data-bot-candidate');

    var best = null, bestScore = -1, bestTxt = '', bestHref = '', bestRisk = 'منخفض';

    for (var i = 0; i < els.length; i++) {
        var el = els[i];
        if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
        if (el.closest('header, nav, footer')) continue;

        var href = (el.getAttribute('href') || '').trim();
        var hrefLow = href.toLowerCase();
        if (hrefLow.indexOf('http://') === 0 || hrefLow.indexOf('intent://') === 0 || hrefLow.indexOf('javascript:') === 0) continue;

        var isAd = false;
        for (var h = 0; h < adHosts.length; h++) {
            if (hrefLow.indexOf(adHosts[h]) !== -1) { isAd = true; break; }
        }
        if (isAd) continue;

        var st = window.getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) < 0.2) continue;

        var r = el.getBoundingClientRect();
        if (r.width < 20 || r.height < 16) continue;

        var rawTxt = (el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || el.getAttribute('title') || '');
        var txt = rawTxt.replace(/\s+/g, ' ').trim();
        var low = txt.toLowerCase();
        if (!low || low.length > 48 || /^\d+$/.test(low)) continue;

        var isWait = false;
        for (var w = 0; w < waitWords.length; w++) {
            if (low.indexOf(waitWords[w]) !== -1) { isWait = true; break; }
        }
        if (isWait) continue;

        var sc = 0;
        for (var k = 0; k < candidateWords.length; k++) {
            if (low === candidateWords[k]) { sc += 50; break; }
            else if (low.indexOf(candidateWords[k]) !== -1) { sc += 30; break; }
        }
        if (sc === 0) continue;
        if (el.getAttribute('data-bot-approved-txt') === low) continue;

        var risk = 'منخفض (نفس الموقع)';
        if (hrefLow.indexOf('https://') === 0 && hrefLow.indexOf(curHost) === -1) {
            risk = 'مرتفع (ينقلك لموقع خارجي)';
        } else {
            for (var sv = 0; sv < sensitiveWords.length; sv++) {
                if (low.indexOf(sensitiveWords[sv]) !== -1) {
                    risk = 'متوسط/حساس (تأكد من الغرض)';
                    break;
                }
            }
        }

        if (el.tagName.toLowerCase() === 'button') sc += 15;
        if (sc > bestScore) {
            bestScore = sc;
            best = el;
            bestTxt = txt;
            bestHref = href || ('<' + el.tagName.toLowerCase() + '>');
            bestRisk = risk;
        }
    }

    if (best) {
        best.setAttribute('data-bot-candidate', '1');
        best.scrollIntoView({behavior: 'smooth', block: 'center'});
        best.style.outline = '3px solid #00E676';
        return {status: 'CANDIDATE', text: bestTxt, target: bestHref, risk: bestRisk};
    }

    var bodyTxt = (document.body ? document.body.innerText : '').slice(0, 1500).toLowerCase();
    if (/(\bwait\b|\bseconds\b|انتظر|ثانية|ثواني)/.test(bodyTxt)) {
        return {status: 'COUNTDOWN'};
    }
    return {status: 'WATCHING'};
})();
"""


JS_BOT_EXECUTE_APPROVED = r"""
(function() {
    var el = document.querySelector('[data-bot-candidate="1"]');
    if (!el) return 'MISSING';
    var txt = (el.innerText || el.textContent || el.value || '').replace(/\s+/g, ' ').trim().toLowerCase();
    el.setAttribute('data-bot-approved-txt', txt);
    el.removeAttribute('data-bot-candidate');
    el.style.outline = '';
    try {
        el.dispatchEvent(new MouseEvent('pointerdown', {bubbles: true, cancelable: true}));
        el.dispatchEvent(new MouseEvent('mousedown', {bubbles: true, cancelable: true}));
        el.dispatchEvent(new MouseEvent('mouseup', {bubbles: true, cancelable: true}));
    } catch(e) {}
    el.click();
    return 'EXECUTED';
})();
"""


JS_AUDIT_PROBE = r"""
(function() {
    return {
        installed: !!window.__fortressV3Installed,
        lang: navigator.language,
        webrtc: typeof window.RTCPeerConnection,
        geo: (navigator.geolocation ? 'Denied' : 'Removed'),
        ua: navigator.userAgent
    };
})();
"""


# =========================================================
# 8. MAIN SINGLE-FILE APPLICATION (CodeRFortressV3)
# =========================================================

class CodeRFortressV3App(App):
    def build(self):
        self._refs = []
        self.policy = SecurityPolicy()
        self.monitor = SecurityMonitor()
        self.storage = None
        self.phishing_db = None
        self.webview = None
        self.settings = None

        self.bot_running = False
        self.bot_waiting_approval = False
        self.bot_event = None
        self.watchdog_event = None
        self.tick_counter = 0

        self.safe_history = ["https://www.google.com"]
        self.on_block_page = False
        self._last_blocked_url = ""
        self._last_blocked_ts = 0.0
        self._block_ignore_until = 0.0
        self._skip_history_until = 0.0
        self._last_addr_set = ""
        self._last_url_seen = ""
        self._last_progress = 0
        self._last_cf_checked_host = ""
        self._nav_seq = 0
        self._audit_busy = False
        self._real_ua = ""

        Window.bind(on_keyboard=self.on_key)
        return Label(text="Initializing CodeRFortressV3...")

    def on_key(self, window, key, scancode, codepoint, modifier):
        if key == 27:
            run_on_ui_thread(self.go_back_safe)()
            return True
        return False

    def on_start(self):
        PythonActivity = autoclass("org.kivy.android.PythonActivity")
        self.activity = PythonActivity.mActivity
        run_on_ui_thread(self.create_ui_and_engine)()

    def dp(self, val):
        try:
            metrics = autoclass("android.util.DisplayMetrics")()
            self.activity.getWindowManager().getDefaultDisplay().getMetrics(metrics)
            return int(val * metrics.density)
        except Exception:
            return int(val)

    def toast(self, msg):
        try:
            Toast = autoclass("android.widget.Toast")
            Toast.makeText(self.activity, jstr(msg), Toast.LENGTH_SHORT).show()
        except Exception:
            pass

    def beep(self):
        try:
            AudioManager = autoclass("android.media.AudioManager")
            ToneGenerator = autoclass("android.media.ToneGenerator")
            tone = ToneGenerator(AudioManager.STREAM_NOTIFICATION, 90)
            tone.startTone(ToneGenerator.TONE_PROP_BEEP, 350)
        except Exception:
            pass

    def show_dialog(self, title, message, pos_btn=None, neu_btn=None, neg_btn=None, neg_text="إغلاق"):
        AlertDialogBuilder = autoclass("android.app.AlertDialog$Builder")
        builder = AlertDialogBuilder(self.activity)
        builder.setTitle(jstr(title))
        builder.setMessage(jstr(message))

        if pos_btn:
            label, cb = pos_btn
            listener = DialogClickListener(cb)
            self._refs.append(listener)
            builder.setPositiveButton(jstr(label), listener)

        if neu_btn:
            n_label, n_cb = neu_btn
            n_listener = DialogClickListener(n_cb)
            self._refs.append(n_listener)
            builder.setNeutralButton(jstr(n_label), n_listener)

        if neg_btn:
            g_label, g_cb = neg_btn
            g_listener = DialogClickListener(g_cb)
            self._refs.append(g_listener)
            builder.setNegativeButton(jstr(g_label), g_listener)
        else:
            builder.setNegativeButton(jstr(neg_text), self._dialog_close)

        builder.show()

    def hide_keyboard(self):
        try:
            Context = autoclass("android.content.Context")
            imm = self.activity.getSystemService(Context.INPUT_METHOD_SERVICE)
            token = self.address.getWindowToken()
            if token:
                imm.hideSoftInputFromWindow(token, 0)
            self.address.clearFocus()
            if self.webview:
                self.webview.requestFocus()
        except Exception:
            pass

    def create_ui_and_engine(self):
        try:
            LinearLayout = autoclass("android.widget.LinearLayout")
            EditText = autoclass("android.widget.EditText")
            Button = autoclass("android.widget.Button")
            TextView = autoclass("android.widget.TextView")
            WebView = autoclass("android.webkit.WebView")
            WebSettings = autoclass("android.webkit.WebSettings")
            WebViewClient = autoclass("android.webkit.WebViewClient")
            WebChromeClient = autoclass("android.webkit.WebChromeClient")
            EditorInfo = autoclass("android.view.inputmethod.EditorInfo")
            LayoutParams = autoclass("android.view.ViewGroup$LayoutParams")
            LinearParams = autoclass("android.widget.LinearLayout$LayoutParams")
            BuildVersion = autoclass("android.os.Build$VERSION")

            self.storage = StorageManager(self.activity, self.monitor)
            self._refs.append(self.storage.get_cookie_callback_ref())
            self.storage.perform_preinit_disk_wipe_if_marked()

            files_dir = str(self.activity.getFilesDir().getAbsolutePath())
            db_path = os.path.join(files_dir, "fortress_threats.db")
            self.phishing_db = PhishingDatabase(db_path, self.monitor)

            if BuildVersion.SDK_INT >= 28:
                try:
                    WebView.setDataDirectorySuffix(StorageManager.DATA_SUFFIX)
                except Exception:
                    pass

            try:
                self._real_ua = str(WebSettings.getDefaultUserAgent(self.activity) or "")
            except Exception:
                self._real_ua = ""

            root = LinearLayout(self.activity)
            root.setOrientation(LinearLayout.VERTICAL)
            root.setBackgroundColor(jcolor(0xFF0A0D14))

            self.address = EditText(self.activity)
            self.address.setSingleLine(True)
            self.address.setImeOptions(EditorInfo.IME_ACTION_GO)
            self.address.setText(jstr("https://www.google.com"))
            self.address.setHint(jstr("HTTPS Only URL or search"))
            self.address.setTextColor(jcolor(0xFFFFFFFF))
            self.address.setHintTextColor(jcolor(0xFF8892A6))
            self.address.setBackgroundColor(jcolor(0xFF1C2230))
            editor_listener = EditorActionListener(self.load_url)
            self._refs.append(editor_listener)
            self.address.setOnEditorActionListener(editor_listener)
            root.addView(self.address, LinearParams(-1, self.dp(44)))

            def make_row():
                row = LinearLayout(self.activity)
                row.setOrientation(LinearLayout.HORIZONTAL)
                return row

            def add_btn(row, title, cb, bg_color=None):
                btn = Button(self.activity)
                btn.setText(jstr(title))
                btn.setTextSize(8.5)
                btn.setPadding(0, 0, 0, 0)
                if bg_color is not None:
                    btn.setBackgroundColor(jcolor(bg_color))
                    btn.setTextColor(jcolor(0xFFFFFFFF))
                listener = ClickListener(cb)
                self._refs.append(listener)
                btn.setOnClickListener(listener)
                row.addView(btn, LinearParams(0, self.dp(36), 1.0))
                return btn

            row1 = make_row()
            add_btn(row1, "GO", self.load_url)
            add_btn(row1, "BACK", self.go_back_safe)
            self.lock_btn = add_btn(row1, "LOCK", self.on_lock_button)
            self.js_btn = add_btn(row1, "JS:ON", self.toggle_js)
            self.bot_btn = add_btn(row1, "BOT", self.toggle_bot)
            root.addView(row1, LinearParams(-1, self.dp(36)))

            row2 = make_row()
            self.priv_btn = add_btn(row2, "STRICT", self.cycle_privacy_mode, 0xFF2E7D32)
            add_btn(row2, "CONF", self.open_settings_dialog, 0xFF37474F)
            add_btn(row2, "SCAN", self.open_scan_dialog, 0xFF1565C0)
            add_btn(row2, "LOGS", self.open_dashboard_dialog, 0xFF4527A0)
            add_btn(row2, "PANIC", self.panic_lockdown, 0xFFB71C1C)
            root.addView(row2, LinearParams(-1, self.dp(36)))

            self.status_bar = TextView(self.activity)
            self.status_bar.setTextColor(jcolor(0xFF00E676))
            self.status_bar.setBackgroundColor(jcolor(0xFF121622))
            self.status_bar.setPadding(self.dp(8), self.dp(4), self.dp(8), self.dp(4))
            root.addView(self.status_bar, LinearParams(-1, -2))

            self._install_cb = JsCallback(lambda r: None)
            self._sweep_cb = JsCallback(self._on_sweep_result)
            self._bot_cb = JsCallback(self.on_bot_analysis)
            self._bot_exec_cb = JsCallback(self.on_bot_executed)
            self._audit_cb = JsCallback(self._on_audit_probe)
            self._dialog_close = DialogClickListener()
            self._refs.extend([
                self._install_cb, self._sweep_cb, self._bot_cb,
                self._bot_exec_cb, self._audit_cb, self._dialog_close,
            ])

            self.webview = WebView(self.activity)
            self.webview.setFocusable(True)
            self.webview.setFocusableInTouchMode(True)
            self.settings = self.webview.getSettings()
            self.storage.apply_privacy_profile(self.webview, self.settings, self.policy, self._real_ua)

            dl_blocker = BlockDownloadListener(self.on_download_blocked)
            self._refs.append(dl_blocker)
            self.webview.setDownloadListener(dl_blocker)

            self.webview.setWebViewClient(WebViewClient())
            self.webview.setWebChromeClient(WebChromeClient())
            root.addView(self.webview, LinearParams(-1, 0, 1.0))

            self._refs.append(root)
            self.activity.addContentView(root, LayoutParams(-1, -1))

            db_info = self.phishing_db.get_info()
            self.set_status(f"V3 | CF 1.1.1.2:ON | PhishDB:{db_info['count']}")
            self.webview.loadUrl("https://www.google.com")

            if self.phishing_db.needs_sync():
                self.phishing_db.sync_async(on_complete=self._on_phish_sync_done)

            self.watchdog_event = Clock.schedule_interval(
                lambda dt: run_on_ui_thread(self.fast_watchdog)(), 0.25
            )
        except Exception:
            self.monitor.log("errors", traceback.format_exc())

    def _on_phish_sync_done(self, ok, msg):
        def notify():
            self.toast(msg)
            if ok:
                info = self.phishing_db.get_info()
                self.set_status(f"PhishDB Updated ({info['count']} domains)")
        run_on_ui_thread(notify)()

    # -----------------------------------------------------
    # STATUS & DIALOG PANELS
    # -----------------------------------------------------

    def set_status(self, msg, alert=False):
        try:
            color = 0xFFFF5252 if alert else 0xFF00E676
            self.status_bar.setTextColor(jcolor(color))
            lock_txt = f" | Lock:{self.policy.locked_target}" if self.policy.locked_target else ""
            self.status_bar.setText(jstr(f"Blocked:{self.monitor.total_blocked()}{lock_txt} | {msg}"))
        except Exception:
            pass

    def open_settings_dialog(self):
        db_info = self.phishing_db.get_info() if self.phishing_db else {"count": 0, "last_sync_str": "-"}
        msg = (
            f"• وضع الخصوصية: {self.policy.privacy_mode}\n"
            f"• Cloudflare Security (1.1.1.2): {'ON' if self.policy.cloudflare_dns_enabled else 'OFF'}\n"
            f"• الفحص المسبق الصارم (Pre-Scan): {'ON' if self.policy.pre_scan_enabled else 'OFF'}\n"
            f"• المسح التلقائي عند الإغلاق (Auto-Wipe): {'ON' if self.policy.auto_wipe_on_exit else 'OFF'}\n"
            f"• قائمة الحظر المخصصة: {len(CUSTOM_BLOCKED_LINKS)} عنصر\n"
            f"• قاعدة Phishing.Database: {db_info['count']} نطاق (آخر تحديث: {db_info['last_sync_str']})"
        )
        self.show_dialog(
            "إعدادات الحماية والخصوصية",
            msg,
            pos_btn=("تبديل CF 1.1.1.2", self._toggle_cloudflare),
            neu_btn=("تبديل Pre-Scan / Wipe", self._cycle_scan_wipe),
        )

    def _toggle_cloudflare(self):
        self.policy.cloudflare_dns_enabled = not self.policy.cloudflare_dns_enabled
        state = "ON" if self.policy.cloudflare_dns_enabled else "OFF"
        self.toast(f"فحص Cloudflare Security 1.1.1.2: {state}")
        self.set_status(f"CF 1.1.1.2:{state}")

    def _cycle_scan_wipe(self):
        if not self.policy.auto_wipe_on_exit:
            self.policy.auto_wipe_on_exit = True
            self.storage.mark_disk_wipe_pending()
            self.toast("تم تفعيل المسح التلقائي عند الإغلاق")
        else:
            self.policy.auto_wipe_on_exit = False
            self.policy.pre_scan_enabled = not self.policy.pre_scan_enabled
            self.toast(
                f"Auto-Wipe: OFF | Pre-Scan: {'ON' if self.policy.pre_scan_enabled else 'OFF'}"
            )

    def open_dashboard_dialog(self):
        db_info = self.phishing_db.get_info() if self.phishing_db else {"count": 0, "last_sync_str": "-"}
        self.show_dialog(
            "لوحة الأمان وسجل الأحداث",
            self.monitor.build_report(self.policy, self._real_ua or "WebView Default", db_info),
            pos_btn=("تحديث Phishing DB", self._force_sync_phish_db),
            neu_btn=("مسح البيانات الآن", self._manual_wipe),
        )

    def _force_sync_phish_db(self):
        if self.phishing_db:
            self.toast("جاري تحميل قوائم الحظر...")
            self.phishing_db.sync_async(force=True, on_complete=self._on_phish_sync_done)

    def _manual_wipe(self):
        self.storage.wipe_all(
            self.webview,
            policy_js_enabled=self.policy.js_enabled,
            on_done=lambda: self.toast("تم إرسال أوامر المسح الشامل!"),
        )

    def open_scan_dialog(self):
        raw = str(self.address.getText().toString()).strip()
        target = (
            raw
            if raw.lower().startswith("https://")
            else (self.safe_history[-1] if self.safe_history else "https://www.google.com")
        )
        audit = LinkInspector.static_audit(
            target, phishing_db=self.phishing_db, use_phishing_db=self.policy.phishing_db_enabled
        )
        warns = "\n".join(f"⚠ {w}" for w in audit["warnings"]) if audit["warnings"] else "لا توجد مؤشرات اشتباه بنيوية."
        msg = (
            f"الرابط المستهدف:\n{target}\n\n"
            f"• الفحص المحلي (الهيكلي + قائمتك + Phishing.Database): {'سليم' if audit['safe'] else 'مرفوض (' + audit['reason'] + ')'}\n"
            f"• ملاحظات البنية:\n{warns}\n\n"
            "• الفحص الحي: يفحص Cloudflare 1.1.1.2 + DNS/SSRF + TLS + التحويلات + ipinfo.io.\n"
            "• Safe View: يعرض النص النظيف عبر Python بدون JS أو صور."
        )
        self.show_dialog(
            "فاحص الروابط والاستخبارات الأمنية",
            msg,
            pos_btn=("فحص حي (CF+TLS+IP)", lambda: self.run_full_audit(target)),
            neu_btn=("فتح في Safe View", lambda: self.open_in_safe_view(target)),
        )

    def open_in_safe_view(self, target_url):
        self.toast("جاري فحص وتطهير الصفحة عبر Python...")
        self.set_status("Safe View fetching via Python...")

        def worker():
            ok, info, doc = SafePageFetcher.fetch_sanitized_html(
                target_url,
                self._real_ua,
                phishing_db=self.phishing_db,
                use_phishing_db=self.policy.phishing_db_enabled,
                use_cloudflare=self.policy.cloudflare_dns_enabled,
                fail_closed=self.policy.fail_closed_prescan,
            )

            def apply_ui():
                if not ok:
                    self.monitor.log("pre_scan", info)
                    self.set_status("Safe View blocked link", alert=True)
                    self.show_dialog("تعذر الفتح في Safe View", info)
                    return
                self.on_block_page = False
                self._last_addr_set = info
                self.address.setText(jstr(info))
                self.set_status("Safe View Active (0 JS, 0 Subresources)")
                self.webview.loadDataWithBaseURL(SAFEVIEW_BASE_URL, doc, "text/html", "utf-8", SAFEVIEW_BASE_URL)

            run_on_ui_thread(apply_ui)()

        threading.Thread(target=worker, daemon=True).start()

    def run_full_audit(self, target_url):
        if self._audit_busy:
            return
        self._audit_busy = True
        self._pending_audit_url = target_url
        self.toast("جاري الفحص الحي...")
        if not self.policy.js_enabled or self.on_block_page:
            self._on_audit_probe("{}")
            return
        self.webview.evaluateJavascript(JS_AUDIT_PROBE, self._audit_cb)

    def _on_audit_probe(self, raw):
        try:
            probe = json.loads(raw)
            if isinstance(probe, str):
                probe = json.loads(probe)
        except Exception:
            probe = {}
        if not isinstance(probe, dict):
            probe = {}

        target = getattr(self, "_pending_audit_url", "https://www.google.com")

        def worker():
            report = ""
            try:
                live = LinkInspector.live_preflight(
                    target,
                    self._real_ua,
                    phishing_db=self.phishing_db,
                    use_phishing_db=self.policy.phishing_db_enabled,
                    use_cloudflare=self.policy.cloudflare_dns_enabled,
                    fail_closed=True,
                )
                net_text = "🌐 تعذر فحص IP الخارجي"
                for ep in ("https://ipinfo.io/json", "https://ipapi.co/json/"):
                    try:
                        req = urllib.request.Request(ep, headers={"User-Agent": "curl/8.0"})
                        with urllib.request.urlopen(req, timeout=4) as r:
                            info = json.loads(r.read().decode("utf-8"))
                            ip = info.get("ip", "?")
                            country = info.get("country") or info.get("country_name") or "?"
                            city = info.get("city", "?")
                            net_text = f"🌐 الشبكة الظاهرة: {country} ({city}) | IP: {ip}"
                            break
                    except Exception:
                        continue

                db_cnt = self.phishing_db.get_info()["count"] if self.phishing_db else 0
                report = (
                    f"🔗 نتيجة الفحص الشامل:\n"
                    f"• القرار: {'آمن/مسموح' if live['allow'] else 'مرفوض'}\n"
                    f"• التفاصيل: {live['reason']}\n"
                    f"• قاعدة Phishing.Database: {db_cnt} نطاق نشط\n\n"
                    f"{net_text}\n"
                    "💡 لإخفاء IP والبلد استخدم VPN أو Orbot.\n\n"
                    f"🛡️ حالة المتصفح:\n"
                    f"• وضع الخصوصية: {self.policy.privacy_mode}\n"
                    f"• تخفيف JS: {'مُثبّت' if probe.get('installed') else 'غير مُفعل'}\n"
                    f"• WebRTC: {probe.get('webrtc', '?')} | GPS: {probe.get('geo', 'Blocked')}"
                )
            finally:
                def show():
                    self._audit_busy = False
                    if report:
                        self.show_dialog("تقرير الفحص الحي", report)
                run_on_ui_thread(show)()

        threading.Thread(target=worker, daemon=True).start()

    # -----------------------------------------------------
    # PRIVACY, DOMAIN LOCK & EMERGENCY LOCKDOWN
    # -----------------------------------------------------

    def cycle_privacy_mode(self):
        idx = SecurityPolicy.MODES.index(self.policy.privacy_mode)
        self.policy.privacy_mode = SecurityPolicy.MODES[(idx + 1) % len(SecurityPolicy.MODES)]
        self.storage.apply_privacy_profile(self.webview, self.settings, self.policy, self._real_ua)

        colors = {"STRICT": 0xFF2E7D32, "PARANOID": 0xFFC62828, "COMPAT": 0xFFEF6C00}
        msgs = {
            "STRICT": "STRICT: منع كوكيز الطرف الثالث و Database",
            "PARANOID": "PARANOID: منع كل الكوكيز و LocalStorage والكاش!",
            "COMPAT": "COMPAT: متوافق مع Google Gemini والمواقع التفاعلية",
        }
        self.priv_btn.setText(jstr(self.policy.privacy_mode))
        self.priv_btn.setBackgroundColor(jcolor(colors[self.policy.privacy_mode]))
        self.set_status(f"Mode:{self.policy.privacy_mode}")
        self.toast(msgs[self.policy.privacy_mode])
        if not self.on_block_page:
            self.webview.reload()

    def on_lock_button(self):
        if self.policy.locked_target:
            self.policy.locked_target = None
            self.lock_btn.setText(jstr("LOCK"))
            self.set_status("Domain unlocked")
            self.toast("تم فك قفل النطاق")
            return

        url = str(self.webview.getUrl() or "")
        if url.startswith((BLOCK_BASE_URL, PANIC_BASE_URL, SAFEVIEW_BASE_URL)):
            return

        exact_host = NavigationGuard.extract_lock_target(url, mode="EXACT")
        base_dom = NavigationGuard.extract_lock_target(url, mode="BASE")
        if not exact_host:
            return

        self.show_dialog(
            "اختيار نوع قفل النطاق",
            f"• المضيف الدقيق (Exact): {exact_host}\n"
            f"• النطاق الأساسي (Base): {base_dom}\n\n"
            "القفل الدقيق يمنع حتى الانتقال لنطاقات فرعية أخرى.",
            pos_btn=("قفل دقيق (Exact)", lambda: self._apply_domain_lock(exact_host, "EXACT")),
            neu_btn=("قفل النطاق (Base)", lambda: self._apply_domain_lock(base_dom, "BASE")),
        )

    def _apply_domain_lock(self, target, mode):
        self.policy.locked_target = target
        self.policy.lock_mode = mode
        self.lock_btn.setText(jstr("LOCKED"))
        self.set_status(f"Locked ({mode})")
        self.toast(f"تم القفل ({mode}): {target}")

    def toggle_js(self):
        if self.policy.panic_active:
            self.policy.panic_active = False
            self.on_block_page = False
            self.policy.js_enabled = True
            self.storage.apply_privacy_profile(self.webview, self.settings, self.policy, self._real_ua)
            self.js_btn.setText(jstr("JS:ON"))
            target = self.safe_history[-1] if self.safe_history else "https://www.google.com"
            self.webview.loadUrl(target)
            self.toast("تم الخروج من وضع الطوارئ")
            return

        self.policy.js_enabled = not self.policy.js_enabled
        self.storage.apply_privacy_profile(self.webview, self.settings, self.policy, self._real_ua)
        self.js_btn.setText(jstr("JS:ON" if self.policy.js_enabled else "JS:OFF"))
        self.webview.reload()
        self.toast("JS مُفعّل" if self.policy.js_enabled else "تم قفل JavaScript!")

    def on_download_blocked(self, url, mimetype):
        self.monitor.log("downloads", f"Blocked download ({mimetype}): {url[:80]}")
        self.set_status(f"BLOCKED DOWNLOAD ({mimetype})", alert=True)
        self.toast(f"تم حظر تحميل تلقائي!\n{mimetype}")

    def trigger_block_screen(self, bad_url, category, reason):
        now = time.monotonic()
        if bad_url == self._last_blocked_url and (now - self._last_blocked_ts) < 1.5:
            return

        self._last_blocked_url = bad_url
        self._last_blocked_ts = now
        self._block_ignore_until = now + 1.0
        self.monitor.log(category, reason)
        self.on_block_page = True
        self.webview.stopLoading()

        if self.bot_running:
            self.stop_bot("BLOCKED UNSAFE URL")
        if self.policy.js_enabled:
            self.policy.js_enabled = False
            self.settings.setJavaScriptEnabled(False)
            self.js_btn.setText(jstr("JS:OFF"))

        self.webview.loadDataWithBaseURL(BLOCK_BASE_URL, BLOCK_HTML, "text/html", "utf-8", BLOCK_BASE_URL)
        self.beep()
        self.set_status(f"BLOCKED: {reason}", alert=True)
        self.toast(f"تم الحظر: {reason}")

    def panic_lockdown(self):
        CookieManager = autoclass("android.webkit.CookieManager")
        self.hide_keyboard()
        self.webview.stopLoading()
        if self.bot_running:
            self.stop_bot("PANIC LOCKDOWN")

        self.policy.panic_active = True
        self.on_block_page = True
        self._block_ignore_until = time.monotonic() + 1.0
        self.policy.js_enabled = False
        self.settings.setJavaScriptEnabled(False)
        self.settings.setDomStorageEnabled(False)
        self.js_btn.setText(jstr("JS:OFF"))
        CookieManager.getInstance().setAcceptCookie(False)
        self.storage.mark_disk_wipe_pending()

        def after_wipe():
            self.webview.loadDataWithBaseURL(PANIC_BASE_URL, PANIC_HTML, "text/html", "utf-8", PANIC_BASE_URL)
            self.beep()
            self.set_status("PANIC MODE: LOCKED & WIPED", alert=True)
            self.toast("وضع الطوارئ: تم الإغلاق وجدولة التطهير!")

        self.storage.wipe_all(self.webview, policy_js_enabled=False, on_done=after_wipe)

    # -----------------------------------------------------
    # NAVIGATION & PRE-FLIGHT SECURITY PIPELINE
    # -----------------------------------------------------

    def go_back_safe(self):
        self.hide_keyboard()
        self._skip_history_until = time.monotonic() + 1.5

        if self.on_block_page or self.policy.panic_active:
            self.on_block_page = False
            self.policy.panic_active = False
            self.policy.js_enabled = True
            self.storage.apply_privacy_profile(self.webview, self.settings, self.policy, self._real_ua)
            self.js_btn.setText(jstr("JS:ON"))

            now = time.monotonic()
            if (now - self._last_blocked_ts) < 5.0 and len(self.safe_history) > 1:
                self.safe_history.pop()

            target = self.safe_history[-1] if self.safe_history else "https://www.google.com"
            self.webview.loadUrl(target)
            self.set_status("Returned safely")
            return

        if self.webview.canGoBack():
            self.webview.goBack()
        elif len(self.safe_history) > 1:
            self.safe_history.pop()
            self.webview.loadUrl(self.safe_history[-1])
        else:
            self.webview.loadUrl("https://www.google.com")

    def load_url(self):
        self.hide_keyboard()
        text = str(self.address.getText().toString()).strip()
        if not text:
            return

        low = text.lower()
        if low.startswith(NavigationGuard.DANGEROUS_SCHEMES):
            self.trigger_block_screen(text, "http_scheme", f"Blocked scheme: {low[:18]}")
            return

        if self.policy.panic_active:
            self.policy.panic_active = False
            self.policy.js_enabled = True
            self.storage.apply_privacy_profile(self.webview, self.settings, self.policy, self._real_ua)
            self.js_btn.setText(jstr("JS:ON"))

        self.on_block_page = False
        if low.endswith(".onion") or ".onion/" in low:
            self.toast("تنبيه: مواقع .onion تحتاج تشغيل Orbot (Tor) أولاً!")

        is_search = False
        if low.startswith("https://"):
            url = text.replace(" ", "%20")
        elif " " in text or "." not in text:
            url = "https://www.google.com/search?q=" + quote_plus(text)
            is_search = True
        else:
            url = "https://" + text

        audit = LinkInspector.static_audit(
            url, phishing_db=self.phishing_db, use_phishing_db=self.policy.phishing_db_enabled
        )
        if not audit["safe"]:
            self.trigger_block_screen(url, audit["category"], audit["reason"])
            return

        ok_lock, lock_reason = NavigationGuard.validate_url(
            url, locked_target=self.policy.locked_target, lock_mode=self.policy.lock_mode
        )
        if not ok_lock:
            self.trigger_block_screen(url, "redirects", lock_reason)
            return

        self._nav_seq += 1
        seq = self._nav_seq

        if (self.policy.pre_scan_enabled or self.policy.cloudflare_dns_enabled) and not is_search:
            self.set_status("Checking PhishDB + Cloudflare 1.1.1.2 + TLS...")

            def run_preflight():
                res = LinkInspector.live_preflight(
                    url,
                    self._real_ua,
                    phishing_db=self.phishing_db,
                    use_phishing_db=self.policy.phishing_db_enabled,
                    use_cloudflare=self.policy.cloudflare_dns_enabled,
                    fail_closed=self.policy.fail_closed_prescan,
                )

                def on_result():
                    if seq != self._nav_seq:
                        return
                    if not res["allow"]:
                        if res.get("can_override"):
                            self.monitor.log(res["category"], res["reason"])
                            self.set_status("Pre-Scan paused (user decision)", alert=True)
                            self.show_dialog(
                                "تحذير الفحص المسبق (Fail-Closed)",
                                f"تعذر التحقق الآلي من الرابط:\n{res['final_url']}\n\nالسبب: {res['reason']}\n\nاختر طريقة المتابعة:",
                                pos_btn=("فتح في المتصفح", lambda: self._commit_navigation(res["final_url"])),
                                neu_btn=("قراءة في Safe View", lambda: self.open_in_safe_view(res["final_url"])),
                            )
                            return
                        self.trigger_block_screen(res["final_url"], res["category"], res["reason"])
                        return

                    self._commit_navigation(res["final_url"], status_note=res["reason"])

                run_on_ui_thread(on_result)()

            threading.Thread(target=run_preflight, daemon=True).start()
        else:
            self._commit_navigation(url)

    def _commit_navigation(self, target_url, status_note=None):
        ok_final, reason_final = NavigationGuard.validate_url(
            target_url, locked_target=self.policy.locked_target, lock_mode=self.policy.lock_mode
        )
        if not ok_final:
            self.trigger_block_screen(target_url, "redirects", reason_final)
            return
        self._last_addr_set = target_url
        self.address.setText(jstr(target_url))
        if status_note:
            self.set_status(status_note)
        self.webview.loadUrl(target_url)

    # -----------------------------------------------------
    # WATCHDOG: SQLITE CHECK + ASYNC CLOUDFLARE + JS MITIGATION
    # -----------------------------------------------------

    def fast_watchdog(self):
        try:
            now = time.monotonic()
            if now < self._block_ignore_until:
                return

            cur_url = str(self.webview.getUrl() or "").strip()
            low = cur_url.lower()
            progress = int(self.webview.getProgress())

            if low.startswith((BLOCK_BASE_URL, PANIC_BASE_URL)):
                self.on_block_page = True
                return

            if low.startswith(SAFEVIEW_BASE_URL):
                return

            if self.on_block_page and (low == "about:blank" or not cur_url):
                return

            if cur_url and low != "about:blank":
                ok, reason = NavigationGuard.validate_url(
                    cur_url,
                    locked_target=self.policy.locked_target,
                    lock_mode=self.policy.lock_mode,
                    https_only=self.policy.https_only,
                )
                if not ok:
                    if self.policy.locked_target and reason.startswith("Outside"):
                        self.monitor.log("redirects", reason)
                        self.webview.stopLoading()
                        self.go_back_safe()
                        self.set_status(f"Blocked redirect ({reason})", alert=True)
                        self.toast("تم صد تحويل خارج النطاق المقفل!")
                        return
                    if "private/local IP" in reason:
                        cat = "ssrf_lan"
                    elif "custom list" in reason:
                        cat = "redirects"
                    else:
                        cat = "http_scheme"
                    self.trigger_block_screen(cur_url, cat, reason)
                    return

                cur_host = NavigationGuard.normalize_host(urlparse(cur_url).hostname)
                if self.policy.phishing_db_enabled and self.phishing_db:
                    is_phish, matched = self.phishing_db.is_phishing(cur_host)
                    if is_phish:
                        self.trigger_block_screen(cur_url, "phishing_db", f"Phishing.Database blocked ({matched})")
                        return

                if (
                    self.policy.cloudflare_dns_enabled
                    and cur_host
                    and cur_host != self._last_cf_checked_host
                ):
                    self._last_cf_checked_host = cur_host
                    self._async_cloudflare_watchdog_check(cur_url, cur_host)

                self.on_block_page = False
                if now > self._skip_history_until:
                    if not self.safe_history or self.safe_history[-1] != cur_url:
                        self.safe_history.append(cur_url)
                        if len(self.safe_history) > 30:
                            del self.safe_history[0]

                if not self.address.hasFocus() and self._last_addr_set != cur_url:
                    self._last_addr_set = cur_url
                    self.address.setText(jstr(cur_url))

            page_changed = (cur_url != self._last_url_seen) or (progress < self._last_progress)
            self._last_url_seen = cur_url
            self._last_progress = progress
            self.tick_counter += 1

            if not self.on_block_page and self.policy.js_enabled:
                if page_changed:
                    strict_sw = self.policy.privacy_mode in ("STRICT", "PARANOID")
                    self.webview.evaluateJavascript(
                        build_js_postload_mitigation(strict_sw, CUSTOM_BLOCKED_LINKS),
                        self._install_cb,
                    )
                    self.webview.evaluateJavascript(JS_DOM_SWEEP, self._sweep_cb)
                elif self.tick_counter % 10 == 0:
                    self.webview.evaluateJavascript(JS_DOM_SWEEP, self._sweep_cb)

        except Exception:
            self.monitor.log("errors", traceback.format_exc())

    def _async_cloudflare_watchdog_check(self, url, host):
        def worker():
            res = CloudflareSecurityGuard.check_domain(host, fail_closed=False)
            if not res["allow"]:
                def block_ui():
                    cur = str(self.webview.getUrl() or "") if self.webview else ""
                    cur_h = NavigationGuard.normalize_host(urlparse(cur).hostname)
                    if cur_h == host:
                        self.trigger_block_screen(url, "cloudflare_sec", res["reason"])
                run_on_ui_thread(block_ui)()

        threading.Thread(target=worker, daemon=True).start()

    def _on_sweep_result(self, raw):
        try:
            n = int(raw)
            if n > 0:
                self.monitor.log("ads_traps", f"Swept {n} element(s)", increment=n)
                if not self.bot_running:
                    self.set_status(f"Mode:{self.policy.privacy_mode} | Active")
        except Exception:
            pass

    # -----------------------------------------------------
    # HUMAN-IN-THE-LOOP SAFE BOT (WAIT & APPROVE ONLY)
    # -----------------------------------------------------

    def toggle_bot(self):
        if not self.policy.js_enabled:
            self.toast("فعّل JS أولاً لتشغيل مراقب البوت")
            return
        self.bot_running = not self.bot_running
        if self.bot_running:
            self.bot_waiting_approval = False
            self.bot_btn.setText(jstr("BOT:ON"))
            self.bot_event = Clock.schedule_interval(self.bot_tick, 2.0)
            self.set_status("Safe Bot watching countdowns...")
            self.toast("المراقب الذكي يعمل (لن ينقر دون موافقتك)!")
        else:
            self.stop_bot("Bot stopped")

    def stop_bot(self, reason):
        self.bot_running = False
        self.bot_waiting_approval = False
        if self.bot_event:
            self.bot_event.cancel()
            self.bot_event = None
        self.bot_btn.setText(jstr("BOT"))
        self.set_status(reason)

    def bot_tick(self, dt):
        if not self.bot_running or self.bot_waiting_approval:
            return
        run_on_ui_thread(self.analyze_page_for_bot)()

    def analyze_page_for_bot(self):
        if not self.bot_running or self.bot_waiting_approval or not self.policy.js_enabled or self.on_block_page:
            return
        self.webview.evaluateJavascript(JS_BOT_ANALYZE, self._bot_cb)

    def on_bot_analysis(self, raw):
        if not self.bot_running or self.bot_waiting_approval:
            return
        try:
            data = json.loads(raw)
            if isinstance(data, str):
                data = json.loads(data)
        except Exception:
            data = {"status": "WATCHING"}
        if not isinstance(data, dict):
            return

        st = data.get("status", "WATCHING")
        if st == "CAPTCHA":
            self.beep()
            self.stop_bot("CAPTCHA detected! Solve manually.")
            self.toast("يوجد تحقق بشري ظاهر!")
        elif st == "CANDIDATE":
            self.bot_waiting_approval = True
            txt = data.get("text", "زر")
            target = data.get("target", "")
            risk = data.get("risk", "غير معروف")
            self.monitor.log("bot_blocks", f"Awaiting approval for '{txt}' ({risk})")
            self.beep()
            self.set_status(f"Approval needed: '{txt}'")
            self.show_dialog(
                "موافقة البوت الذكي",
                f"تم رصد خطوة جاهزة للتنفيذ:\n\n"
                f"• النص: {txt}\n"
                f"• الوجهة: {target}\n"
                f"• تقييم المخاطر: {risk}\n\n"
                "هل تسمح للبوت بالضغط عليها الآن؟",
                pos_btn=("تنفيذ النقرة", self._approve_bot_click),
                neu_btn=("تجاهل واستمرار", self._skip_bot_candidate),
                neg_btn=("إيقاف البوت", lambda: self.stop_bot("Bot stopped")),
            )
        elif st == "COUNTDOWN":
            self.set_status("Countdown active, waiting...")
        elif st == "LOADING":
            self.set_status("Loading...")
        else:
            self.set_status("Safe Bot watching page...")

    def _approve_bot_click(self):
        self.webview.evaluateJavascript(JS_BOT_EXECUTE_APPROVED, self._bot_exec_cb)

    def _skip_bot_candidate(self):
        self.bot_waiting_approval = False
        self.set_status("Skipped candidate, watching...")

    def on_bot_executed(self, raw):
        self.bot_waiting_approval = False
        self.set_status("Approved click executed")

    # -----------------------------------------------------
    # LIFECYCLE
    # -----------------------------------------------------

    def on_pause(self):
        try:
            if self.webview:
                run_on_ui_thread(self.webview.onPause)()
        except Exception:
            pass
        return True

    def on_resume(self):
        try:
            if self.webview:
                run_on_ui_thread(self.webview.onResume)()
        except Exception:
            pass
        return True

    def on_stop(self):
        try:
            Window.unbind(on_keyboard=self.on_key)
        except Exception:
            pass
        if self.bot_event:
            self.bot_event.cancel()
            self.bot_event = None
        if self.watchdog_event:
            self.watchdog_event.cancel()
            self.watchdog_event = None

        if self.phishing_db:
            self.phishing_db.close()

        def cleanup():
            try:
                if self.webview:
                    if self.policy.auto_wipe_on_exit and self.storage:
                        self.storage.mark_disk_wipe_pending()
                        self.storage.wipe_all(self.webview, policy_js_enabled=self.policy.js_enabled)
                    self.webview.stopLoading()
                    self.webview.destroy()
                    self.webview = None
            except Exception:
                pass

        try:
            run_on_ui_thread(cleanup)()
        except Exception:
            pass


if __name__ == "__main__":
    CodeRFortressV3App().run()

"""
Frida Dynamic Instrumentation Engine
Deploys APKs to a connected Android device, attaches via Frida USB transport,
and injects runtime hooks to capture cryptographic operations, SSL bypasses,
SQL queries, WebView loads, SharedPreferences writes, file access, and log leaks.
Gracefully falls back when frida or adb is not available.
"""
import subprocess
import time
import json
import threading
import os
import re
import struct
import zipfile
from shutil import which
from pathlib import Path
from typing import Optional

from utils.logger import get_logger

logger = get_logger("FridaEngine")

try:
    import frida
    FRIDA_AVAILABLE = True
except ImportError:
    FRIDA_AVAILABLE = False
    logger.warning("frida not installed. Dynamic instrumentation disabled. Install with: pip install frida-tools")


# ---------------------------------------------------------------------------
# Embedded Frida hook scripts
# ---------------------------------------------------------------------------

_HOOK_CIPHER = """
(function() {
    function bytesToHex(bytes) {
        if (!bytes) return '';
        var hex = '';
        var len = Math.min(bytes.length, 48);
        for (var i = 0; i < len; i++) {
            var b = (bytes[i] & 0xff).toString(16);
            hex += ('0' + b).slice(-2);
        }
        return hex;
    }
    function bytesToPrintableAscii(bytes) {
        if (!bytes || bytes.length < 6) return '';
        var out = '';
        var len = Math.min(bytes.length, 64);
        for (var i = 0; i < len; i++) {
            var c = bytes[i] & 0xff;
            if (c < 32 || c > 126) return '';
            out += String.fromCharCode(c);
        }
        return out;
    }
    try {
        var Cipher = Java.use('javax.crypto.Cipher');
        var overloads = [
            ['int', 'java.security.Key'],
            ['int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec'],
            ['int', 'java.security.Key', 'java.security.AlgorithmParameters'],
            ['int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec', 'java.security.SecureRandom']
        ];
        overloads.forEach(function(sig) {
            try {
                var m = Cipher.init.overload.apply(Cipher.init, sig);
                m.implementation = function() {
                    var opmode = arguments[0];
                    var key = arguments[1];
                    var algo = '';
                    try { algo = this.getAlgorithm() || 'unknown'; } catch(_) { algo = 'unknown'; }
                    var keyBytes = null;
                    try { if (key) keyBytes = key.getEncoded(); } catch(_) {}
                    send({type: 'cipher_init', data: {api: 'Cipher.init', algorithm: algo, opmode: opmode, key_hex: bytesToHex(keyBytes), key_ascii: bytesToPrintableAscii(keyBytes)}});
                    return m.apply(this, arguments);
                };
            } catch(_) {}
        });
    } catch(_) {}
    try {
        var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
        SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(keyBytes, algo) {
            send({type: 'cipher_init', data: {api: 'SecretKeySpec', algorithm: algo || 'unknown', key_hex: bytesToHex(keyBytes), key_ascii: bytesToPrintableAscii(keyBytes)}});
            return this.$init(keyBytes, algo);
        };
    } catch(_) {}
    try {
        var MessageDigest = Java.use('java.security.MessageDigest');
        MessageDigest.getInstance.overload('java.lang.String').implementation = function(algo) {
            send({type: 'cipher_init', data: {api: 'MessageDigest.getInstance', algorithm: algo || 'unknown'}});
            return this.getInstance(algo);
        };
    } catch(_) {}
})();
"""

_HOOK_SSL_VERIFIER = """
(function() {
    try {
        var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
        try {
            HttpsURLConnection.setHostnameVerifier.implementation = function(verifier) {
                var cname = verifier ? verifier.$className : 'unknown';
                send({type: 'ssl_bypass', data: {api: 'setHostnameVerifier', verifier_class: cname, message: 'Custom HostnameVerifier set — potential SSL bypass'}});
                return this.setHostnameVerifier(verifier);
            };
        } catch(_) {}
        try {
            HttpsURLConnection.setDefaultHostnameVerifier.implementation = function(verifier) {
                var cname = verifier ? verifier.$className : 'unknown';
                send({type: 'ssl_bypass', data: {api: 'setDefaultHostnameVerifier', verifier_class: cname, message: 'Global default HostnameVerifier overridden — potential SSL bypass'}});
                return this.setDefaultHostnameVerifier(verifier);
            };
        } catch(_) {}
    } catch(_) {}
    try {
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').implementation = function(km, tm, sr) {
            if (tm && tm.length > 0 && tm[0]) {
                var tmClass = tm[0].$className || 'custom';
                if (tmClass.indexOf('com.android.org.conscrypt.') !== 0 && tmClass.indexOf('sun.security.') !== 0) {
                    send({type: 'ssl_bypass', data: {api: 'SSLContext.init', verifier_class: tmClass, message: 'Custom X509TrustManager passed to SSLContext.init — verify certificate validation'}});
                }
            }
            return this.init(km, tm, sr);
        };
    } catch(_) {}
    try {
        var SslErrorHandler = Java.use('android.webkit.SslErrorHandler');
        SslErrorHandler.proceed.implementation = function() {
            send({type: 'ssl_bypass', data: {api: 'SslErrorHandler.proceed', verifier_class: 'SslErrorHandler', message: 'WebViewClient proceeded past SSL certificate error'}});
            return this.proceed();
        };
    } catch(_) {}
})();
"""

_HOOK_SQL_QUERY = """
(function() {
    try {
        var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
        try {
            SQLiteDatabase.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').implementation = function(sql, args) {
                var argsStr = args ? Java.use('java.util.Arrays').toString(args) : 'null';
                send({type: 'sql_query', data: {api: 'rawQuery', query: sql, args: argsStr}});
                return this.rawQuery(sql, args);
            };
        } catch(_) {}
        try {
            SQLiteDatabase.rawQuery.overload('java.lang.String', '[Ljava.lang.String;', 'android.os.CancellationSignal').implementation = function(sql, args, sig) {
                var argsStr = args ? Java.use('java.util.Arrays').toString(args) : 'null';
                send({type: 'sql_query', data: {api: 'rawQuery', query: sql, args: argsStr}});
                return this.rawQuery(sql, args, sig);
            };
        } catch(_) {}
        try {
            SQLiteDatabase.execSQL.overload('java.lang.String').implementation = function(sql) {
                send({type: 'sql_query', data: {api: 'execSQL', query: sql, args: 'null'}});
                return this.execSQL(sql);
            };
        } catch(_) {}
        try {
            SQLiteDatabase.execSQL.overload('java.lang.String', '[Ljava.lang.Object;').implementation = function(sql, args) {
                var argsStr = args ? Java.use('java.util.Arrays').toString(args) : 'null';
                send({type: 'sql_query', data: {api: 'execSQL', query: sql, args: argsStr}});
                return this.execSQL(sql, args);
            };
        } catch(_) {}
    } catch(_) {}
})();
"""

_HOOK_WEBVIEW = """
(function() {
    try {
        var WebView = Java.use('android.webkit.WebView');
        try {
            WebView.loadUrl.overload('java.lang.String').implementation = function(url) {
                send({type: 'webview_load', data: {api: 'loadUrl', url: url}});
                return this.loadUrl(url);
            };
        } catch(_) {}
        try {
            WebView.loadUrl.overload('java.lang.String', 'java.util.Map').implementation = function(url, headers) {
                send({type: 'webview_load', data: {api: 'loadUrl', url: url}});
                return this.loadUrl(url, headers);
            };
        } catch(_) {}
        try {
            WebView.addJavascriptInterface.overload('java.lang.Object', 'java.lang.String').implementation = function(obj, name) {
                var bridgeCls = obj ? obj.$className : 'unknown';
                send({type: 'webview_load', data: {api: 'addJavascriptInterface', url: name, bridge_class: bridgeCls}});
                return this.addJavascriptInterface(obj, name);
            };
        } catch(_) {}
        try {
            WebView.evaluateJavascript.overload('java.lang.String', 'android.webkit.ValueCallback').implementation = function(script, cb) {
                send({type: 'webview_load', data: {api: 'evaluateJavascript', url: 'javascript:' + String(script || '').slice(0, 120)}});
                return this.evaluateJavascript(script, cb);
            };
        } catch(_) {}
    } catch(_) {}
})();
"""

_HOOK_SHARED_PREFS = """
(function() {
    ['android.app.SharedPreferencesImpl$EditorImpl', 'android.content.SharedPreferences$Editor'].forEach(function(cls) {
        try {
            var Editor = Java.use(cls);
            if (Editor && Editor.putString) {
                Editor.putString.overload('java.lang.String', 'java.lang.String').implementation = function(key, value) {
                    send({type: 'shared_prefs_write', data: {api: cls, key: key, value: value}});
                    return this.putString(key, value);
                };
            }
        } catch(_) {}
    });
})();
"""

_HOOK_FILE_ACCESS = """
(function() {
    try {
        var File = Java.use('java.io.File');
        File.$init.overload('java.lang.String').implementation = function(path) {
            if (path && (path.indexOf('/sdcard') !== -1 || path.indexOf('/storage/emulated') !== -1 || path.indexOf('external') !== -1)) {
                send({type: 'file_access', data: {api: 'File.$init', path: path}});
            }
            return this.$init(path);
        };
    } catch(_) {}
    try {
        var ContextWrapper = Java.use('android.content.ContextWrapper');
        ContextWrapper.openFileOutput.overload('java.lang.String', 'int').implementation = function(name, mode) {
            if ((mode & 3) !== 0 || /(token|secret|key|cred|pass|session|auth|pin)/i.test(String(name || ''))) {
                send({type: 'file_access', data: {api: 'openFileOutput', path: name, mode: mode}});
            }
            return this.openFileOutput(name, mode);
        };
    } catch(_) {}
})();
"""

_HOOK_LOG_SECRETS = """
(function() {
    try {
        var sensitivePattern = /(password|secret|token|key|credential|session|auth|bearer|api_key|pin|cvv)/i;
        var systemTagIgnore = /^(ActivityThread|ViewRootImpl|OpenGLRenderer|Choreographer|InsetsController|InputMethodManager|SurfaceControl|WindowManager|Looper|AssistStructure)/;
        var Log = Java.use('android.util.Log');
        ['d', 'e', 'i', 'w', 'v'].forEach(function(level) {
            try {
                Log[level].overload('java.lang.String', 'java.lang.String').implementation = function(tag, msg) {
                    var tagStr = String(tag || '');
                    var msgStr = String(msg || '');
                    if (!systemTagIgnore.test(tagStr) && (sensitivePattern.test(tagStr) || sensitivePattern.test(msgStr))) {
                        send({type: 'log_secret', data: {level: level, tag: tagStr, message: msgStr}});
                    }
                    return this[level](tag, msg);
                };
            } catch(_) {}
        });
    } catch(_) {}
})();
"""

# Ordered list so we can iterate and report hook names
_ALL_HOOKS = [
    ("cipher_init", _HOOK_CIPHER),
    ("ssl_bypass", _HOOK_SSL_VERIFIER),
    ("sql_query", _HOOK_SQL_QUERY),
    ("webview_load", _HOOK_WEBVIEW),
    ("shared_prefs_write", _HOOK_SHARED_PREFS),
    ("file_access", _HOOK_FILE_ACCESS),
    ("log_secret", _HOOK_LOG_SECRETS),
]

_BRIDGE_BUNDLE_PATH = Path(__file__).resolve().parent.parent / "tools" / "frida_bridge" / "frida_java_bridge_bundle.js"
_BRIDGE_BUNDLE_CACHE = None


def _get_java_bridge_shim() -> str:
    """Return bundled frida-java-bridge JS for Frida 17+ where global Java was removed."""
    global _BRIDGE_BUNDLE_CACHE
    if _BRIDGE_BUNDLE_CACHE is not None:
        return _BRIDGE_BUNDLE_CACHE
    try:
        if _BRIDGE_BUNDLE_PATH.exists():
            _BRIDGE_BUNDLE_CACHE = _BRIDGE_BUNDLE_PATH.read_text(encoding="utf-8")
            return _BRIDGE_BUNDLE_CACHE
    except Exception as e:
        logger.debug(f"Could not load frida-java-bridge bundle: {e}")
    _BRIDGE_BUNDLE_CACHE = ""
    return _BRIDGE_BUNDLE_CACHE


def build_combined_frida_script(hooks=None) -> str:
    """Build an executable Frida JS agent script that injects each hook one by one with Frida 17+ Java bridge compatibility."""
    selected = list(hooks) if hooks is not None else list(_ALL_HOOKS)
    shim = _get_java_bridge_shim()
    parts = []
    if shim:
        parts.append("if (typeof Java === 'undefined') {\n" + shim + "\n}\n")

    parts.append("var _msaHookSteps = [\n")
    for idx, (hook_name, hook_js) in enumerate(selected, 1):
        parts.append(
            f"  {{ name: '{hook_name}', step: {idx}, total: {len(selected)}, fn: function() {{\n{hook_js}\n  }} }},\n"
        )
    parts.append("];\n")
    parts.append("""
(function _injectOneByOne(i) {
    if (i >= _msaHookSteps.length) {
        send({type: 'session', data: {message: 'All ' + _msaHookSteps.length + ' Frida runtime hooks active sequentially'}});
        return;
    }
    var item = _msaHookSteps[i];
    Java.perform(function() {
        try {
            item.fn();
            send({type: 'hook_ready', data: {hook: item.name, step: item.step, total: item.total, message: '[' + item.step + '/' + item.total + '] Hook injected: ' + item.name}});
        } catch(e) {
            send({type: 'hook_error', data: {hook: item.name, step: item.step, total: item.total, error: e.toString()}});
        }
    });
    setTimeout(function() { _injectOneByOne(i + 1); }, 180);
})(0);
""")
    return "".join(parts)


def ensure_frida_server(adb_path: str, serial: Optional[str] = None) -> bool:
    """Ensure rooted ADB, permissive SELinux, frida-server binary, and running daemon."""
    if not adb_path:
        return False
    base = [adb_path, "-s", serial] if serial else [adb_path]
    try:
        root_res = subprocess.run(
            base + ["root"], capture_output=True, text=True, timeout=10,
            encoding="utf-8", errors="replace"
        )
        # adb root restarts adbd on freshly booted emulators; wait before issuing shell cmds
        if "restarting adbd" in (root_res.stdout + root_res.stderr).lower():
            time.sleep(1.5)
        subprocess.run(base + ["wait-for-device"], capture_output=True, timeout=15)
        subprocess.run(
            base + ["shell", "setenforce", "0"], capture_output=True, text=True, timeout=8,
            encoding="utf-8", errors="replace"
        )

        # Ensure frida-server binary is installed and executable
        chk = subprocess.run(
            base + ["shell", "test -x /data/local/tmp/frida-server && echo OK"],
            capture_output=True, text=True, timeout=8, encoding="utf-8", errors="replace"
        )
        if "OK" not in chk.stdout:
            try:
                from config import BASE_DIR
                abi_res = subprocess.run(
                    base + ["shell", "getprop", "ro.product.cpu.abi"],
                    capture_output=True, text=True, timeout=6, encoding="utf-8", errors="replace"
                )
                abi = abi_res.stdout.strip().lower()
                names = []
                if "x86_64" in abi:
                    names.extend(["frida-server-x86_64", "frida-server-x86"])
                elif "arm64" in abi:
                    names.extend(["frida-server-arm64", "frida-server"])
                elif "armeabi" in abi:
                    names.extend(["frida-server-arm", "frida-server"])
                else:
                    names.extend(["frida-server-x86", "frida-server"])
                candidates = []
                mod_dir = Path(__file__).resolve().parent
                for nm in names:
                    candidates.extend([BASE_DIR / nm, mod_dir / nm, BASE_DIR / "tools" / nm])
                for cand in candidates:
                    if cand.exists():
                        logger.info(f"Auto-pushing {cand.name} to /data/local/tmp/frida-server on device...")
                        subprocess.run(base + ["push", str(cand), "/data/local/tmp/frida-server"], capture_output=True, timeout=60)
                        subprocess.run(base + ["shell", "chmod", "755", "/data/local/tmp/frida-server"], capture_output=True, timeout=10)
                        break
            except Exception as push_err:
                logger.debug(f"Could not auto-push frida-server: {push_err}")

        # Verify actual running frida-server process (ignoring helper processes)
        pid_res = subprocess.run(
            base + ["shell", "pidof", "frida-server"],
            capture_output=True, text=True, timeout=6, encoding="utf-8", errors="replace"
        )
        if not pid_res.stdout.strip():
            logger.info("Starting frida-server on device...")
            subprocess.Popen(
                base + ["shell", "nohup /data/local/tmp/frida-server -D >/dev/null 2>&1 &"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL
            )
            for _ in range(6):
                time.sleep(0.8)
                pid_chk = subprocess.run(
                    base + ["shell", "pidof", "frida-server"],
                    capture_output=True, text=True, timeout=5, encoding="utf-8", errors="replace"
                )
                if pid_chk.stdout.strip():
                    return True
            return False
        return True
    except Exception as e:
        logger.debug(f"ensure_frida_server notice: {e}")
        return False


class FridaInstrumenter:
    """Deploy, attach, hook, and collect runtime security findings via Frida."""

    def __init__(self, apk_path: Path, package_name: str, on_event=None, split_apks: list[Path] = None):
        self.apk_path = apk_path
        self.package_name = package_name
        self.on_event = on_event
        self.split_apks = [Path(p) for p in (split_apks or []) if p and Path(p).exists()]
        # Never uninstall an app which was already present on the test device.
        # This is especially important when an install attempt fails: the old
        # implementation always called ``adb uninstall`` from ``finally``.
        self._package_was_present = False
        self._installed_by_session = False
        self._hooks_injected = False
        self.findings = []
        self.hooks_log = []
        self.runtime_data = {
            "crypto_ops": [],
            "ssl_events": [],
            "sql_queries": [],
            "webview_urls": [],
            "prefs_writes": [],
            "file_accesses": [],
            "log_leaks": [],
        }

    def _emit_live(self, msg_type: str, message: str, severity: str = "info", extra: dict = None):
        """Stream structured lifecycle and instrumentation status logs to Live Frida Lab."""
        if not callable(self.on_event):
            return
        data = {"message": message, "severity": severity}
        if extra:
            data.update(extra)
        try:
            self.on_event({"type": msg_type, "data": data})
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Availability check
    # ------------------------------------------------------------------

    def _get_adb_path(self) -> str:
        """Resolve the path to the adb executable, checking common paths first."""
        path_adb = which("adb")
        if path_adb:
            return path_adb
        
        import os
        from pathlib import Path
        user_profile = os.environ.get("USERPROFILE") or str(Path.home())
        common_path = os.path.join(user_profile, "AppData", "Local", "Android", "Sdk", "platform-tools", "adb.exe")
        if os.path.exists(common_path):
            return common_path
            
        return "adb"

    def _get_aapt_path(self) -> Optional[str]:
        """Locate aapt when Android build-tools are available."""
        path_aapt = which("aapt") or which("aapt.exe")
        if path_aapt:
            return path_aapt
        sdk_root = os.environ.get("ANDROID_HOME") or os.path.join(
            os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"
        )
        build_tools = Path(sdk_root) / "build-tools"
        if build_tools.is_dir():
            candidates = sorted(build_tools.glob("*/aapt.exe"), reverse=True)
            if candidates:
                return str(candidates[0])
        return None

    def _get_apksigner_path(self) -> Optional[str]:
        """Locate apksigner when Android build-tools are available."""
        path_signer = which("apksigner") or which("apksigner.bat")
        if path_signer:
            return path_signer
        sdk_root = os.environ.get("ANDROID_HOME") or os.path.join(
            os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"
        )
        build_tools = Path(sdk_root) / "build-tools"
        if build_tools.is_dir():
            candidates = sorted(build_tools.glob("*/apksigner.bat"), reverse=True)
            if not candidates:
                candidates = sorted(build_tools.glob("*/apksigner"), reverse=True)
            if candidates:
                return str(candidates[0])
        return None

    def _get_debug_keystore(self) -> Optional[Path]:
        """Locate or generate an Android debug keystore."""
        user_home = Path.home()
        candidates = [
            user_home / ".android" / "debug.keystore",
            Path("test_apps/build_tmp/debug.keystore"),
        ]
        for c in candidates:
            if c.exists():
                return c
        return None

    def _patch_min_sdk(self, target_sdk: int) -> Optional[Path]:
        """Automatically patch binary AndroidManifest.xml to lower minSdkVersion to target_sdk and resign."""
        try:
            import tempfile
            logger.info(f"Auto-patching {self.apk_path.name} minSdkVersion to API {target_sdk}...")
            patched_apk = Path(tempfile.gettempdir()) / f"msa_compat_{self.apk_path.name}"
            with zipfile.ZipFile(self.apk_path, "r") as zin:
                manifest = bytearray(zin.read("AndroidManifest.xml"))

                # Locate android:minSdkVersion (attr id 0x0101020c) via resource map
                res_map_header = manifest.find(b"\x80\x01")
                target_name_idx = None
                if res_map_header != -1:
                    res_id = struct.pack("<I", 0x0101020c)
                    map_pos = manifest.find(res_id, res_map_header)
                    if map_pos != -1:
                        target_name_idx = (map_pos - (res_map_header + 8)) // 4

                patched = False
                if target_name_idx is not None:
                    # Match attr structure: uri(4), name_idx(4), str_val(4: -1), type(4: 0x00080010), data(4)
                    pattern = struct.pack("<I", target_name_idx) + b"\xff\xff\xff\xff\x08\x00\x00\x10"
                    pos = manifest.find(pattern)
                    if pos != -1:
                        val_offset = pos + len(pattern)
                        curr_val = struct.unpack("<I", manifest[val_offset:val_offset+4])[0]
                        if curr_val > target_sdk:
                            struct.pack_into("<I", manifest, val_offset, target_sdk)
                            patched = True
                            logger.info(f"Exclusively patched minSdkVersion from {curr_val} to {target_sdk}")

                # Fallback: if resource map search failed, search attribute by raw value
                if not patched:
                    known_min = self._get_apk_min_sdk() or 32
                    target_attr_header = b"\x08\x00\x00\x10" + struct.pack("<I", known_min)
                    pos = manifest.find(target_attr_header)
                    if pos != -1:
                        struct.pack_into("<I", manifest, pos + 4, target_sdk)
                        patched = True
                        logger.info(f"Patched minSdkVersion fallback from {known_min} to {target_sdk}")

                if not patched:
                    logger.warning("Could not locate minSdkVersion attribute in manifest to patch.")
                    return None

                with zipfile.ZipFile(patched_apk, "w") as zout:
                    for item in zin.infolist():
                        if item.filename.startswith("META-INF/"):
                            continue
                        if item.filename == "AndroidManifest.xml":
                            zout.writestr(item, bytes(manifest))
                        else:
                            zout.writestr(item, zin.read(item.filename))

            apksigner_path = self._get_apksigner_path()
            keystore = self._get_debug_keystore()
            if apksigner_path and keystore:
                subprocess.run(
                    [apksigner_path, "sign", "--ks", str(keystore), "--ks-pass", "pass:android", str(patched_apk)],
                    capture_output=True, text=True, shell=True, timeout=60,
                    encoding="utf-8", errors="replace"
                )
                logger.info(f"Successfully auto-patched and signed: {patched_apk.name}")
                self.hooks_log.append(f"Auto-patched minSdkVersion to {target_sdk}")
                return patched_apk
        except Exception as e:
            logger.warning(f"Auto-patching minSdkVersion failed: {e}")
        return None

    @staticmethod
    def _filter_splits_for_device(adb_path: str, apks: list[Path]) -> list[Path]:
        """Keep base APK + non-ABI splits + ABI splits matching connected device abilist."""
        if len(apks) <= 1:
            return apks
        base = apks[0]
        splits = apks[1:]
        abilist = []
        try:
            res = subprocess.run(
                [adb_path, "shell", "getprop", "ro.product.cpu.abilist"],
                capture_output=True, text=True, timeout=6, encoding="utf-8", errors="replace",
            )
            abilist = [a.strip().lower().replace("-", "_") for a in res.stdout.split(",") if a.strip()]
        except Exception:
            pass
        known_abis = ("arm64_v8a", "armeabi_v7a", "armeabi", "x86_64", "x86")
        filtered = [base]
        for sp in splits:
            nm = sp.name.lower().replace("-", "_")
            matched_abi = [ab for ab in known_abis if ab in nm]
            if not matched_abi or not abilist or any(ab in abilist for ab in matched_abi):
                filtered.append(sp)
        return filtered

    @staticmethod
    def _apk_has_libs_or_pure_java(apk_path: Path) -> bool:
        """True if APK already bundles native lib/*.so OR does not invoke System.loadLibrary."""
        try:
            with zipfile.ZipFile(str(apk_path), "r") as zf:
                names = zf.namelist()
                if any(n.startswith("lib/") and n.endswith(".so") for n in names):
                    return True
                for n in names:
                    if n.endswith(".dex") and b"loadLibrary" in zf.read(n):
                        return False
            return True
        except Exception:
            return False

    def _patch_split_requirements(self, apk_path: Path) -> Optional[Path]:
        """Strip split-bundle requirements from AndroidManifest.xml and resign when only density/locale splits were referenced."""
        try:
            import tempfile
            patched_apk = Path(tempfile.gettempdir()) / f"msa_nosplit_{apk_path.name}"
            with zipfile.ZipFile(str(apk_path), "r") as zin:
                manifest = zin.read("AndroidManifest.xml")
                for s_old, s_new in [
                    ("requiredSplitTypes", "optionalSplitTypes"),
                    ("isSplitRequired", "isSplitDisabled"),
                    ("com.android.vending.splits.required", "com.android.vending.splits.disabled"),
                    ("base__abi,base__density", "                       "),
                ]:
                    for enc in ("utf-8", "utf-16le"):
                        b_old, b_new = s_old.encode(enc), s_new.encode(enc)
                        if len(b_old) == len(b_new):
                            manifest = manifest.replace(b_old, b_new)
                with zipfile.ZipFile(str(patched_apk), "w") as zout:
                    for item in zin.infolist():
                        if item.filename.startswith("META-INF/"):
                            continue
                        zout.writestr(item, manifest if item.filename == "AndroidManifest.xml" else zin.read(item.filename))
            apksigner_path = self._get_apksigner_path()
            keystore = self._get_debug_keystore()
            if apksigner_path and keystore:
                subprocess.run(
                    [apksigner_path, "sign", "--ks", str(keystore), "--ks-pass", "pass:android", str(patched_apk)],
                    capture_output=True, text=True, shell=True, timeout=60,
                    encoding="utf-8", errors="replace",
                )
                return patched_apk
        except Exception as e:
            logger.debug(f"Split requirement patch failed: {e}")
        return None

    def _ensure_device_ready(self, adb_path: str):
        """Wait for Android package service if newly booted, then ensure root, SELinux, and frida-server."""
        serial = None
        try:
            dev_res = subprocess.run(
                [adb_path, "devices"], capture_output=True, text=True, timeout=6,
                encoding="utf-8", errors="replace"
            )
            for ln in dev_res.stdout.splitlines()[1:]:
                parts = ln.strip().split()
                if len(parts) >= 2 and parts[1] == "device":
                    serial = parts[0]
                    break
        except Exception:
            pass

        base = [adb_path, "-s", serial] if serial else [adb_path]
        # If emulator was just launched, wait up to 35s for PackageManager (`pm path android`) to come online
        deadline = time.monotonic() + 35
        boot_notified = False
        while time.monotonic() < deadline:
            try:
                boot_chk = subprocess.run(
                    base + ["shell", "getprop", "sys.boot_completed"],
                    capture_output=True, text=True, timeout=4, encoding="utf-8", errors="replace"
                )
                pm_chk = subprocess.run(
                    base + ["shell", "pm", "path", "android"],
                    capture_output=True, text=True, timeout=5, encoding="utf-8", errors="replace"
                )
                if boot_chk.stdout.strip() == "1" and "package:" in pm_chk.stdout:
                    break
                if not boot_notified:
                    boot_notified = True
                    self._emit_live("adb_check", "Emulator is still booting Android services — waiting for PackageManager...", "info")
            except Exception:
                pass
            time.sleep(2.5)

        ensure_frida_server(adb_path, serial=serial)

    def _get_apk_min_sdk(self) -> Optional[int]:
        """Read minSdkVersion without attempting to install the APK."""
        aapt_path = self._get_aapt_path()
        if not aapt_path:
            return None
        try:
            result = subprocess.run(
                [aapt_path, "dump", "badging", str(self.apk_path)],
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace",
            )
            match = re.search(r"sdkVersion:'(\d+)'", result.stdout)
            return int(match.group(1)) if match else None
        except (OSError, subprocess.SubprocessError):
            return None

    @staticmethod
    def _get_device_sdk(adb_path: str) -> Optional[int]:
        """Return the connected device API level, if it can be queried."""
        try:
            result = subprocess.run(
                [adb_path, "shell", "getprop", "ro.build.version.sdk"],
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace",
            )
            value = result.stdout.strip()
            return int(value) if value.isdigit() else None
        except (OSError, subprocess.SubprocessError):
            return None

    def is_available(self) -> bool:
        """Return ``True`` if frida is importable **and** an ADB device is connected."""
        if not FRIDA_AVAILABLE:
            return False
        try:
            adb_path = self._get_adb_path()
            result = subprocess.run(
                [adb_path, "devices"], capture_output=True, text=True, timeout=10,
                encoding="utf-8", errors="replace",
            )
            # The output has a header line; real devices appear on subsequent lines.
            lines = [l.strip() for l in result.stdout.strip().splitlines()[1:] if l.strip()]
            connected = any("device" in l for l in lines)
            if not connected:
                logger.warning("No ADB device connected — Frida instrumentation unavailable")
            return connected
        except FileNotFoundError:
            logger.warning("adb not found on PATH or Android Sdk location — Frida instrumentation unavailable")
            return False
        except Exception as e:
            logger.warning(f"ADB check failed: {e}")
            return False

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def instrument(self, timeout: int = 60) -> dict:
        """Deploy, attach, hook, and collect findings.

        Parameters
        ----------
        timeout : int
            Seconds to let the hooks collect data before detaching.

        Returns
        -------
        dict
            ``{"findings": [...], "hooks_log": [...], "runtime_data": {...}}``
        """
        if not FRIDA_AVAILABLE:
            logger.warning("Frida not available — skipping instrumentation")
            return {"findings": [], "hooks_log": ["Frida not available"], "runtime_data": {}}

        if not self.is_available():
            self._emit_live("adb_check", "No live ADB emulator/device detected — switching to static dynamic-probe heuristics.", "warn")
            return {"findings": [], "hooks_log": ["No ADB device connected"], "runtime_data": {}, "executed": False}

        self._emit_live("adb_check", f"ADB device detected — preparing Frida instrumentation for {self.package_name}", "info")

        try:
            installed = self._install_apk()
            if not installed:
                logger.info("APK installation or compatibility check did not permit dynamic instrumentation; continuing with static analysis.")
                self._emit_live("apk_install", self.hooks_log[-1] if self.hooks_log else "APK install did not permit Frida hooking", "warn")
                return {
                    "findings": self.findings,
                    "hooks_log": self.hooks_log,
                    "runtime_data": self.runtime_data,
                    "executed": False,
                }
            install_note = self.hooks_log[-1] if self.hooks_log else f"APK ready on device ({self.apk_path.name})"
            self._emit_live("apk_install", install_note, "info")
            time.sleep(2)
            if not self._launch_app():
                logger.warning("App did not stay running after launch; skipping Frida attachment.")
                self._emit_live("app_launch", self.hooks_log[-1] if self.hooks_log else "App failed to remain running", "warn")
                return {
                    "findings": self.findings,
                    "hooks_log": self.hooks_log,
                    "runtime_data": self.runtime_data,
                    "executed": False,
                }
            self._emit_live("app_launch", self.hooks_log[-1] if self.hooks_log else f"Launched {self.package_name}", "info")

            # Give the app a moment to start
            time.sleep(3)

            device = self._get_device()
            if device is None:
                self._emit_live("frida_attach", "Failed to acquire Frida USB transport handle", "warn")
                return {"findings": [], "hooks_log": ["Failed to get Frida USB device"], "runtime_data": {}, "executed": False}

            self._emit_live("frida_attach", f"Frida USB transport acquired ({device.name}) — resolving target process", "info")

            # Run attach/hook in a daemon thread with a hard timeout so that
            # blocking Frida calls (device.spawn, device.attach) can never
            # freeze the entire scan pipeline indefinitely.
            hook_thread = threading.Thread(
                target=self._attach_and_hook, args=(device, timeout), daemon=True
            )
            hook_thread.start()
            # timeout + 45s buffer for retries (8×4s=32s) + spawn + attach overhead
            hard_deadline = timeout + 45
            hook_thread.join(timeout=hard_deadline)
            if hook_thread.is_alive():
                logger.error(
                    f"Frida attach/hook exceeded hard deadline of {hard_deadline}s — "
                    f"abandoning hung thread and continuing scan."
                )
                self.hooks_log.append(f"Frida timed out after {hard_deadline}s")
                self._emit_live("frida_summary", f"Frida collection window exceeded {hard_deadline}s hard limit", "warn")

        except Exception as e:
            logger.error(f"Frida instrumentation error: {e}")
            self.hooks_log.append(f"Error: {e}")
            self._emit_live("hook_error", str(e), "warn", {"hook": "instrument", "error": str(e)})
        finally:
            # Best-effort cleanup; don't let exceptions here mask real errors
            try:
                self._cleanup()
            except Exception:
                pass

        return {
            "findings": self.findings,
            "hooks_log": self.hooks_log,
            "runtime_data": self.runtime_data,
            "executed": bool(getattr(self, "_hooks_injected", False)),
        }

    # ------------------------------------------------------------------
    # APK deployment helpers
    # ------------------------------------------------------------------

    def _install_apk(self) -> bool:
        """Install (or reinstall) the APK onto the connected device."""
        adb_path = self._get_adb_path()
        self._ensure_device_ready(adb_path)
        logger.info(f"Installing {self.apk_path.name} via adb...")
        try:
            install_target = self.apk_path
            min_sdk = self._get_apk_min_sdk()
            device_sdk = self._get_device_sdk(adb_path)
            if min_sdk and device_sdk and device_sdk < min_sdk:
                logger.info(
                    f"APK requires Android API {min_sdk}+ but connected device is API {device_sdk}. "
                    f"Attempting automatic manifest patching..."
                )
                patched = self._patch_min_sdk(device_sdk)
                if patched and patched.exists():
                    install_target = patched
                    logger.info(f"Using auto-patched APK for installation: {patched.name}")
                else:
                    message = (
                        f"Dynamic instrumentation skipped: APK requires Android API {min_sdk}+ "
                        f"but the connected device is API {device_sdk}."
                    )
                    logger.warning(message)
                    self.hooks_log.append(message)
                    return False

            # Record state before installing so cleanup cannot remove a user's
            # pre-existing application with the same package name.
            existing = subprocess.run(
                [adb_path, "shell", "pm", "path", self.package_name],
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace",
            )
            self._package_was_present = existing.returncode == 0 and bool(existing.stdout.strip())

            if self.split_apks and len(self.split_apks) > 1:
                # Multi-APK App Bundle install via adb install-multiple
                ordered_splits = [Path(install_target)] + [
                    p for p in self.split_apks if p.resolve() != Path(self.apk_path).resolve()
                ]
                ordered_splits = self._filter_splits_for_device(adb_path, ordered_splits)
                install_cmd = [adb_path, "install-multiple", "-r", "-d", "-g"]
                if device_sdk and device_sdk >= 34:
                    install_cmd.append("--bypass-low-target-sdk-block")
                install_cmd.extend(str(p) for p in ordered_splits)
                logger.info(f"Installing split bundle ({len(ordered_splits)} APKs via install-multiple)...")
                result = subprocess.run(
                    install_cmd,
                    capture_output=True, text=True, timeout=180,
                    encoding="utf-8", errors="replace",
                )
                if result.returncode != 0 and any(tok in (result.stderr + result.stdout).lower() for tok in ("unknown option", "permission")):
                    fb_cmd = [adb_path, "install-multiple", "-r", "-d"] + [str(p) for p in ordered_splits]
                    result = subprocess.run(
                        fb_cmd, capture_output=True, text=True, timeout=180,
                        encoding="utf-8", errors="replace",
                    )
            else:
                install_cmd = [adb_path, "install", "-r", "-d", "-g"]
                if device_sdk and device_sdk >= 34:
                    install_cmd.append("--bypass-low-target-sdk-block")
                install_cmd.append(str(install_target))

                result = subprocess.run(
                    install_cmd,
                    capture_output=True, text=True, timeout=120,
                    encoding="utf-8", errors="replace",
                )
                if result.returncode != 0 and any(tok in (result.stderr + result.stdout).lower() for tok in ("unknown option", "permission")):
                    fallback_cmd = [adb_path, "install", "-r", "-d"]
                    if device_sdk and device_sdk >= 34 and "--bypass-low-target-sdk-block" not in (result.stderr + result.stdout).lower():
                        fallback_cmd.append("--bypass-low-target-sdk-block")
                    fallback_cmd.append(str(install_target))
                    result = subprocess.run(
                        fallback_cmd,
                        capture_output=True, text=True, timeout=120,
                        encoding="utf-8", errors="replace",
                    )

            # Auto-fallback for density/lang-only split APKs that ALREADY bundle their native lib/*.so (or don't use loadLibrary)
            if result.returncode != 0 and "INSTALL_FAILED_MISSING_SPLIT" in (result.stderr + result.stdout):
                has_native_or_pure_java = self._apk_has_libs_or_pure_java(Path(install_target))
                if has_native_or_pure_java:
                    nosplit_apk = self._patch_split_requirements(Path(install_target))
                    if nosplit_apk and nosplit_apk.exists():
                        retry_cmd = [adb_path, "install", "-r", "-d", "-g"]
                        if device_sdk and device_sdk >= 34:
                            retry_cmd.append("--bypass-low-target-sdk-block")
                        retry_cmd.append(str(nosplit_apk))
                        result = subprocess.run(
                            retry_cmd, capture_output=True, text=True, timeout=120,
                            encoding="utf-8", errors="replace",
                        )

            if result.returncode == 0:
                msg = f"Installed split bundle ({len(ordered_splits)} APKs)" if (self.split_apks and len(self.split_apks) > 1) else "APK installed"
                logger.info(f"{msg} successfully")
                self.hooks_log.append(msg)
                self._installed_by_session = True
                return True
            else:
                error = (result.stderr or result.stdout).strip()
                if (
                    ("INSTALL_FAILED_UPDATE_INCOMPATIBLE" in error or "INSTALL_FAILED_VERSION_DOWNGRADE" in error or "INSTALL_FAILED_MISSING_SPLIT" in error)
                    and self._package_was_present
                ):
                    message = (
                        f"Pre-installed {self.package_name} already exists on emulator (signature/split mismatch) — "
                        f"preserving system app and attaching Frida directly to installed package."
                    )
                    logger.info(message)
                    self.hooks_log.append(message)
                    self._installed_by_session = False
                    return True
                elif "INSTALL_FAILED_OLDER_SDK" in error:
                    message = (
                        "APK requires a newer Android API level than the connected device; "
                        "dynamic instrumentation skipped. Use an emulator/device that meets the APK minSdkVersion."
                    )
                    logger.info(message)
                    self.hooks_log.append(message)
                elif "INSTALL_FAILED_MISSING_SPLIT" in error:
                    message = (
                        "Dynamic analysis bypassed: This .apk is an incomplete Play Bundle base split (no native .so libraries bundled). "
                        "Upload the complete .xapk / .apks bundle, select base + split APKs together, or upload a standalone APK."
                    )
                    logger.info(message)
                    self.hooks_log.append(message)
                else:
                    logger.warning(f"adb install returned {result.returncode}: {error[:300]}")
                    self.hooks_log.append(f"APK install warning: {error[:200]}")
                return False
        except subprocess.TimeoutExpired:
            logger.error("APK installation timed out (120s)")
            self.hooks_log.append("APK install timeout")
            return False
        except Exception as e:
            logger.error(f"APK install error: {e}")
            self.hooks_log.append(f"APK install error: {e}")
            return False

    def _launch_app(self) -> bool:
        """Launch the exported launcher activity and confirm a process exists."""
        adb_path = self._get_adb_path()
        logger.info(f"Launching {self.package_name}...")
        try:
            # ``monkey`` can return 0 even when it fails to start a usable
            # process. Resolve and launch the app's actual MAIN/LAUNCHER
            # activity so Android returns a meaningful failure message.
            resolved = subprocess.run(
                [adb_path, "shell", "cmd", "package", "resolve-activity", "--brief",
                 "-a", "android.intent.action.MAIN", "-c",
                 "android.intent.category.LAUNCHER", self.package_name],
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace",
            )
            component = next(
                (line.strip() for line in resolved.stdout.splitlines() if "/" in line), ""
            )
            if not component:
                aapt_path = self._get_aapt_path()
                if aapt_path:
                    try:
                        badging = subprocess.run(
                            [aapt_path, "dump", "badging", str(self.apk_path)],
                            capture_output=True, text=True, timeout=15,
                            encoding="utf-8", errors="replace",
                        )
                        match = re.search(r"launchable-activity:\s+name='([^']+)'", badging.stdout)
                        if match:
                            act_name = match.group(1)
                            component = f"{self.package_name}/{act_name}"
                    except Exception:
                        pass

            launch_cmd = (
                [adb_path, "shell", "am", "start", "-n", component]
                if component else
                [adb_path, "shell", "monkey", "-p", self.package_name,
                 "-c", "android.intent.category.LAUNCHER", "1"]
            )
            result = subprocess.run(
                launch_cmd,
                capture_output=True, text=True, timeout=20,
                encoding="utf-8", errors="replace",
            )
            output = (result.stdout + result.stderr).strip()
            if result.returncode != 0 or "Error:" in output:
                message = f"Launch failed: {output[:300] or 'Android returned no detail'}"
                logger.warning(message)
                self.hooks_log.append(message)
                return False

            # A process can take up to ~12s on cold ART startup (especially Android 14 emulators)
            for _ in range(14):
                pid_result = subprocess.run(
                    [adb_path, "shell", "pidof", self.package_name],
                    capture_output=True, text=True, timeout=10,
                    encoding="utf-8", errors="replace",
                )
                if pid_result.stdout.strip():
                    method = f"activity {component}" if component else "monkey"
                    logger.info("App launched and process detected")
                    self.hooks_log.append(f"App launched via {method}")
                    return True
                time.sleep(1)

            message = (
                "Launch command completed but no application process was detected. "
                "The app may have crashed or requires an unsupported device configuration."
            )
            logger.warning(message)
            self.hooks_log.append(message)
            return False
        except Exception as e:
            logger.warning(f"App launch failed: {e}")
            self.hooks_log.append(f"Launch error: {e}")
            return False

    # ------------------------------------------------------------------
    # Frida attach / hook
    # ------------------------------------------------------------------

    def _get_device(self) -> Optional[object]:
        """Get a Frida USB device handle."""
        try:
            device = frida.get_usb_device(timeout=5)
            logger.info(f"Frida device: {device.name}")
            return device
        except Exception as e:
            logger.error(f"Failed to get Frida USB device: {e}")
            return None

    def _attach_and_hook(self, device, timeout: int):
        """Attach to the running process, inject all hooks, and collect messages."""
        session = None
        script = None
        target_proc_name = self.package_name
        try:
            # Progressive retry loop to give heavy apps (like Discord) time to start up on slow emulators
            max_retries = 8
            
            # Alias resolution for stubs
            if self.package_name == "com.google.android.apps.googleassistant":
                try:
                    procs = device.enumerate_processes()
                    if any(p.name == "com.google.android.googlequicksearchbox" for p in procs):
                        logger.info("Redirecting Google Assistant stub to Google Search app com.google.android.googlequicksearchbox")
                        target_proc_name = "com.google.android.googlequicksearchbox"
                except Exception as e:
                    logger.debug(f"Failed process enumeration during stub resolution: {e}")

            for attempt in range(1, max_retries + 1):
                try:
                    logger.info(f"Attaching Frida to {target_proc_name} (attempt {attempt}/{max_retries})...")
                    adb_path = self._get_adb_path()
                    pid_res = subprocess.run(
                        [adb_path, "shell", "pidof", target_proc_name],
                        capture_output=True, text=True, timeout=5,
                        encoding="utf-8", errors="replace"
                    )
                    pids = pid_res.stdout.strip().split()
                    if not pids and attempt >= 2 and adb_path:
                        # Safely re-poke launcher via monkey/cmd without letting timeout abort attach retry
                        try:
                            subprocess.run(
                                [adb_path, "shell", "monkey", "-p", self.package_name, "-c", "android.intent.category.LAUNCHER", "1"],
                                capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace",
                            )
                        except Exception:
                            pass
                        time.sleep(1.2)
                        pid_res2 = subprocess.run(
                            [adb_path, "shell", "pidof", target_proc_name],
                            capture_output=True, text=True, timeout=5,
                            encoding="utf-8", errors="replace"
                        )
                        pids = pid_res2.stdout.strip().split()

                    if pids:
                        target_pid = int(pids[0])
                        logger.info(f"Resolved {target_proc_name} to PID {target_pid}, attaching...")
                        session = device.attach(target_pid)
                    else:
                        # Check Frida enumerate_processes by PID before falling back to string attach
                        matched_proc = None
                        try:
                            for p in device.enumerate_processes():
                                if p.name == target_proc_name or (target_proc_name in p.name):
                                    matched_proc = p
                                    break
                        except Exception:
                            matched_proc = None
                        if matched_proc is not None:
                            target_pid = matched_proc.pid
                            logger.info(f"Matched process {matched_proc.name} (PID {target_pid}), attaching...")
                            session = device.attach(target_pid)
                        elif attempt >= 5:
                            session = device.attach(target_proc_name)
                        else:
                            raise frida.ProcessNotFoundError(f"unable to find process with name '{target_proc_name}'")
                    logger.info(f"Successfully attached to {target_proc_name}")
                    break
                except (frida.ProcessNotFoundError, Exception) as attach_err:
                    err_lower = str(attach_err).lower()
                    server_lost = (
                        isinstance(attach_err, (frida.ServerNotRunningError, frida.TransportError))
                        or any(k in err_lower for k in ("frida-server", "closed", "gadget", "unable to connect", "transport"))
                    )
                    if server_lost:
                        logger.warning(f"Frida server unreachable during attach ({attach_err}); restarting frida-server...")
                        adb_path = self._get_adb_path()
                        self._ensure_device_ready(adb_path)
                        new_dev = self._get_device()
                        if new_dev is not None:
                            device = new_dev
                    elif not isinstance(attach_err, frida.ProcessNotFoundError):
                        logger.warning(f"Direct attach attempt warning: {attach_err}")

                    # Fallback: check if the frontmost app is a known alias or redirection
                    try:
                        frontmost = device.get_frontmost_application()
                        if frontmost and frontmost.identifier != target_proc_name:
                            is_google_assistant_stub = (
                                self.package_name == "com.google.android.apps.googleassistant" and
                                "googlequicksearchbox" in frontmost.identifier
                            )
                            is_name_match = (
                                self.package_name in frontmost.identifier or 
                                frontmost.identifier in self.package_name
                            )
                            if is_name_match or is_google_assistant_stub:
                                logger.info(f"Detected stub redirection to frontmost app: {frontmost.identifier} (pid={frontmost.pid}). Attaching...")
                                session = device.attach(frontmost.pid)
                                target_proc_name = frontmost.identifier
                                logger.info(f"Successfully attached to {frontmost.identifier}")
                                break
                    except Exception as e:
                        logger.debug(f"Failed frontmost application query: {e}")

                    if attempt == max_retries:
                        # Ensure frida-server is alive before final spawn attempt
                        adb_path = self._get_adb_path()
                        self._ensure_device_ready(adb_path)
                        device = self._get_device() or device
                        # Fallback: spawn the app via Frida if all normal attaches failed
                        logger.info(f"Process still not running — spawning {target_proc_name} via Frida...")
                        try:
                            pid = device.spawn([target_proc_name])
                            session = device.attach(pid)
                            device.resume(pid)
                            self.hooks_log.append(f"Spawned {target_proc_name} (pid={pid})")
                            time.sleep(5)
                        except Exception as spawn_err:
                            logger.error(f"Frida spawn failed: {spawn_err}")
                            s_err = str(spawn_err).lower()
                            if any(k in s_err for k in ("frida-server", "gadget", "closed", "unable to connect")):
                                raise frida.ServerNotRunningError(f"frida-server error: {spawn_err}")
                            raise frida.ProcessNotFoundError(f"Spawn failed: {spawn_err}")
                    else:
                        logger.info(f"App process not ready yet ({attach_err}). Sleeping 3s before retry...")
                        time.sleep(3)
                        
            self.hooks_log.append(f"Attached to {target_proc_name}")

            # Build a combined script from all hook fragments (includes Frida 17+ Java bridge shim)
            combined_js = build_combined_frida_script(_ALL_HOOKS)

            # Message collector — runs in a background thread
            messages_lock = threading.Lock()
            collected_messages = []

            def on_message(message, data):
                if message["type"] == "send":
                    payload = message["payload"]
                    with messages_lock:
                        collected_messages.append(payload)
                    if callable(self.on_event):
                        try:
                            self.on_event(payload)
                        except Exception:
                            pass
                elif message["type"] == "error":
                    logger.debug(f"Frida script error: {message.get('description', '')}")

            resolved_pid = locals().get("target_pid") or locals().get("pid")
            if resolved_pid is None and session is not None:
                try:
                    resolved_pid = getattr(getattr(session, "_impl", None), "pid", None)
                except Exception:
                    resolved_pid = None

            try:
                script = session.create_script(combined_js)
                script.on("message", on_message)
                script.load()
            except Exception as load_err:
                if "closed" not in str(load_err).lower():
                    raise
                logger.warning(f"Session closed during script.load ({load_err}); re-attaching once...")
                adb_path = self._get_adb_path()
                new_dev = self._get_device() or device
                pid_chk = subprocess.run(
                    [adb_path, "shell", "pidof", target_proc_name],
                    capture_output=True, text=True, timeout=5, encoding="utf-8", errors="replace"
                )
                pids2 = pid_chk.stdout.strip().split()
                if pids2:
                    resolved_pid = int(pids2[0])
                    session = new_dev.attach(resolved_pid)
                else:
                    session = new_dev.attach(target_proc_name)
                script = session.create_script(combined_js)
                script.on("message", on_message)
                script.load()
            self._hooks_injected = True
            logger.info(f"Hooks injected — actively stimulating app for {timeout}s...")
            self.hooks_log.append(f"{len(_ALL_HOOKS)} hooks injected")
            self._emit_live(
                "frida_attach",
                f"Attached live process {target_proc_name}" + (f" (PID {resolved_pid})" if resolved_pid else "") + f" · injecting {len(_ALL_HOOKS)} hooks one by one ({timeout}s window)",
                "info",
                {"pid": resolved_pid, "package": target_proc_name},
            )

            # Actively exercise Activities & UI widgets while hooks listen instead of idle sleep
            self._stimulate_app(self._get_adb_path(), target_proc_name, timeout)

            # Process collected messages
            with messages_lock:
                for payload in collected_messages:
                    self._process_message(payload)
            real_intercepts = sum(
                1 for m in collected_messages
                if isinstance(m, dict) and m.get("type") not in ("hook_ready", "session", "hook_error")
            )
            counts_str = (
                f"Crypto={len(self.runtime_data['crypto_ops'])}, "
                f"SSL={len(self.runtime_data['ssl_events'])}, "
                f"SQL={len(self.runtime_data['sql_queries'])}, "
                f"WebView={len(self.runtime_data['webview_urls'])}, "
                f"Prefs={len(self.runtime_data['prefs_writes'])}, "
                f"Files={len(self.runtime_data['file_accesses'])}, "
                f"Logs={len(self.runtime_data['log_leaks'])}"
            )
            self._emit_live(
                "frida_summary",
                f"Frida collection complete ({real_intercepts} runtime intercepts · {counts_str}) -> {len(self.findings)} runtime vulnerabilities",
                "high" if self.findings else "info",
            )

            self.hooks_log.append(f"Collected {real_intercepts} runtime intercepts ({len(collected_messages)} total events)")
            logger.info(f"Frida collection complete: {real_intercepts} intercepts ({len(collected_messages)} events)")

        except frida.ProcessNotFoundError as pnf_err:
            logger.error(f"Process '{target_proc_name}' not found — spawn also failed: {pnf_err}")
            self.hooks_log.append(f"Process '{target_proc_name}' not found (spawn failed)")
            self._emit_live(
                "hook_error",
                f"Frida attach/spawn failed for {target_proc_name} (app crashed or exited on device ABI/SDK): {str(pnf_err)[:140]}",
                "warn",
                {"hook": "attach", "error": str(pnf_err)},
            )
        except frida.ServerNotRunningError:
            logger.error("frida-server is not running on the device")
            self.hooks_log.append("frida-server not running")
            self._emit_live("hook_error", "frida-server is not running on the emulator", "warn", {"hook": "attach", "error": "frida-server not running"})
        except Exception as e:
            logger.error(f"Frida hook/attach error: {e}")
            self.hooks_log.append(f"Hook error: {e}")
            self._emit_live("hook_error", f"Frida attach/hook error: {e}", "warn", {"hook": "attach", "error": str(e)})
        finally:
            # Run cleanup in daemon threads so dead target processes never block pipeline
            def _safe_unload(s):
                try:
                    s.unload()
                except Exception:
                    pass

            def _safe_detach(sess):
                try:
                    sess.detach()
                except Exception:
                    pass

            if script:
                threading.Thread(target=_safe_unload, args=(script,), daemon=True).start()
            if session:
                threading.Thread(target=_safe_detach, args=(session,), daemon=True).start()

    def _extract_activities(self, adb_path: str, pkg_name: str) -> list:
        """Discover activity component names declared by the target APK or package."""
        activities = []
        aapt = self._get_aapt_path()
        if aapt and self.apk_path and os.path.isfile(self.apk_path):
            try:
                res = subprocess.run(
                    [aapt, "dump", "xmltree", self.apk_path, "AndroidManifest.xml"],
                    capture_output=True, text=True, timeout=12,
                    encoding="utf-8", errors="replace",
                )
                in_activity = False
                for line in res.stdout.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("E: activity "):
                        in_activity = True
                    elif stripped.startswith("E: "):
                        in_activity = False
                    elif in_activity and "android:name(" in stripped and '="' in stripped:
                        val = stripped.split('="', 1)[1].split('"', 1)[0]
                        if val and not val.startswith("android."):
                            comp = f"{pkg_name}{val}" if val.startswith(".") else (val if "." in val else f"{pkg_name}.{val}")
                            if comp not in activities:
                                activities.append(comp)
            except Exception as e:
                logger.debug(f"aapt activity discovery skipped: {e}")

        if not activities and adb_path:
            try:
                dump = subprocess.run(
                    [adb_path, "shell", "dumpsys", "package", pkg_name],
                    capture_output=True, text=True, timeout=10,
                    encoding="utf-8", errors="replace",
                )
                for m in re.findall(rf"({re.escape(pkg_name)}/\.[A-Za-z0-9_$.]+|{re.escape(pkg_name)}/[A-Za-z0-9_$.]+)", dump.stdout):
                    comp = m.split("/", 1)[1]
                    full = f"{pkg_name}{comp}" if comp.startswith(".") else comp
                    if "Activity" in full and full not in activities:
                        activities.append(full)
            except Exception:
                pass
        return activities

    def _stimulate_app(self, adb_path: str, pkg_name: str, timeout: int):
        """
        Actively explore UI widgets, input fields, and declared Activities while Frida hooks are attached.
        Replaces passive waiting so runtime Crypto/SSL/SQL/WebView/Prefs code paths actually execute.
        """
        deadline = time.monotonic() + max(10, timeout)
        # Allow sequential hook injection (7 * ~180ms + JVM warmup) to finish before triggering UI flows
        time.sleep(min(2.2, max(0.5, deadline - time.monotonic())))
        if not adb_path or time.monotonic() >= deadline:
            remaining = max(0.0, deadline - time.monotonic())
            if remaining > 0:
                time.sleep(remaining)
            return

        import xml.etree.ElementTree as ET

        def _dump_and_interact(max_clicks: int = 4, fill_inputs: bool = True) -> int:
            if time.monotonic() >= deadline - 1.5:
                return 0
            try:
                subprocess.run(
                    [adb_path, "shell", "uiautomator", "dump", "/sdcard/msa_ui.xml"],
                    capture_output=True, text=True, timeout=6,
                    encoding="utf-8", errors="replace",
                )
                cat = subprocess.run(
                    [adb_path, "shell", "cat", "/sdcard/msa_ui.xml"],
                    capture_output=True, text=True, timeout=5,
                    encoding="utf-8", errors="replace",
                )
                xml_txt = cat.stdout.strip()
                if not xml_txt.startswith("<"):
                    return 0
                root = ET.fromstring(xml_txt)
            except Exception:
                return 0

            def _center(bounds_str: str):
                m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds_str or "")
                if not m:
                    return None
                x1, y1, x2, y2 = map(int, m.groups())
                if x2 <= x1 or y2 <= y1:
                    return None
                return (x1 + x2) // 2, (y1 + y2) // 2

            # Fill editable inputs belonging to target package first
            if fill_inputs:
                filled = 0
                for node in root.iter("node"):
                    if time.monotonic() >= deadline - 1.5 or filled >= 2:
                        break
                    if node.attrib.get("package") != pkg_name:
                        continue
                    cls_name = node.attrib.get("class", "")
                    if "EditText" in cls_name:
                        pt = _center(node.attrib.get("bounds", ""))
                        if pt:
                            subprocess.run([adb_path, "shell", "input", "tap", str(pt[0]), str(pt[1])], capture_output=True, timeout=4)
                            subprocess.run([adb_path, "shell", "input", "text", "msa_test_123"], capture_output=True, timeout=4)
                            filled += 1

            # Collect clickable nodes belonging to the target package (skip top/system chrome)
            targets = []
            for node in root.iter("node"):
                if node.attrib.get("package") != pkg_name:
                    continue
                if node.attrib.get("clickable") == "true" or "Button" in node.attrib.get("class", ""):
                    pt = _center(node.attrib.get("bounds", ""))
                    if pt and pt[1] > 120:
                        label = (node.attrib.get("text") or node.attrib.get("content-desc") or node.attrib.get("resource-id") or "widget").strip()
                        targets.append((pt[0], pt[1], label[:40]))

            clicks = 0
            for x, y, label in targets[:max_clicks]:
                if time.monotonic() >= deadline - 1.2:
                    break
                subprocess.run([adb_path, "shell", "input", "tap", str(x), str(y)], capture_output=True, timeout=4)
                clicks += 1
                time.sleep(0.55)
            return clicks

        activities = self._extract_activities(adb_path, pkg_name)
        self._emit_live(
            "frida_stimulate",
            f"Exploring {pkg_name} UI & {len(activities)} declared activities while Frida hooks listen...",
            "info",
        )

        # Phase A: Interact with initial launcher screen
        initial_clicks = _dump_and_interact(max_clicks=4, fill_inputs=True)
        if initial_clicks:
            self._emit_live("frida_stimulate", f"Exercised {initial_clicks} interactive UI controls on launcher screen", "info")

        # Phase B: Launch non-launcher activities and exercise their controls
        visited = 0
        for comp in activities:
            if time.monotonic() >= deadline - 3.0 or visited >= 6:
                break
            if comp.endswith(".MainActivity"):
                continue
            visited += 1
            subprocess.run(
                [adb_path, "shell", "am", "start", "-n", f"{pkg_name}/{comp}"],
                capture_output=True, text=True, timeout=6,
                encoding="utf-8", errors="replace",
            )
            time.sleep(min(1.2, max(0.3, deadline - time.monotonic())))
            c = _dump_and_interact(max_clicks=3, fill_inputs=True)
            self._emit_live(
                "frida_stimulate",
                f"Triggered Activity {comp.split('.')[-1]} ({c} UI actions executed)",
                "info",
            )

        # Phase C: Focused Monkey UI sweep if window budget remains
        if time.monotonic() < deadline - 5.0:
            self._emit_live("frida_stimulate", f"Running bounded UI touch/navigation sweep on {pkg_name}...", "info")
            subprocess.run(
                [
                    adb_path, "shell", "monkey", "-p", pkg_name,
                    "--pct-touch", "75", "--pct-motion", "15", "--pct-nav", "10",
                    "--ignore-crashes", "--ignore-timeouts", "--throttle", "220", "25",
                ],
                capture_output=True, text=True, timeout=min(15, max(4, int(deadline - time.monotonic()))),
                encoding="utf-8", errors="replace",
            )

        # Wait cleanly for any trailing async hook callbacks within the configured timeout window
        tail = min(4.0, max(0.0, deadline - time.monotonic()))
        if tail > 0:
            time.sleep(tail)

    # ------------------------------------------------------------------
    # Message processing → findings
    # ------------------------------------------------------------------

    def _add_finding(self, finding: dict):
        """Append a runtime finding while deduplicating identical title+cwe+evidence tuples."""
        sig = (
            finding.get("title", ""),
            finding.get("cwe", ""),
            finding.get("evidence", ""),
        )
        for existing in self.findings:
            if (existing.get("title", ""), existing.get("cwe", ""), existing.get("evidence", "")) == sig:
                return
        self.findings.append(finding)

    def _process_message(self, payload: dict):
        """Convert a single Frida hook message into runtime_data entries and findings."""
        if not isinstance(payload, dict):
            return
        msg_type = payload.get("type", "")
        data = payload.get("data", {}) or {}

        if msg_type in ("hook_ready", "session"):
            return

        if msg_type == "cipher_init":
            self.runtime_data["crypto_ops"].append(data)
            api_name = data.get("api", "Cipher.init")
            algo = str(data.get("algorithm", "unknown"))
            algo_upper = algo.upper().strip()

            if api_name == "MessageDigest.getInstance":
                if any(h in algo_upper for h in ("MD5", "SHA-1", "SHA1", "MD4", "MD2")):
                    self._add_finding({
                        "title": f"Runtime Weak Hash Algorithm: {algo}",
                        "severity": "medium",
                        "description": f"The application invoked MessageDigest.getInstance('{algo}') at runtime. "
                                       f"Legacy hash functions like MD5 and SHA-1 are collision-prone.",
                        "category": "frida-runtime",
                        "owasp": "M10",
                        "cwe": "CWE-328",
                        "evidence": f"MessageDigest.getInstance('{algo}')",
                        "confidence": "high",
                    })
                return

            if api_name == "SecretKeySpec":
                key_ascii = str(data.get("key_ascii", ""))
                if len(key_ascii) >= 6:
                    self._add_finding({
                        "title": f"Runtime Hardcoded Cryptographic Key ({algo})",
                        "severity": "high",
                        "description": f"SecretKeySpec was initialized at runtime with a printable ASCII byte sequence "
                                       f"for algorithm '{algo}', indicating a static or hardcoded secret key.",
                        "category": "frida-runtime",
                        "owasp": "M10",
                        "cwe": "CWE-321",
                        "evidence": f"SecretKeySpec({algo}, ascii='{key_ascii[:16]}***')",
                        "confidence": "high",
                    })
                return

            # Flag weak ciphers or bare "AES" (defaults to ECB in Android JCA)
            weak = any(w in algo_upper for w in ("DES", "RC4", "RC2", "ECB", "MD5", "BLOWFISH")) or algo_upper == "AES"
            if weak:
                self._add_finding({
                    "title": f"Runtime Weak Cipher: {algo}",
                    "severity": "high",
                    "description": f"The application used cipher algorithm '{algo}' at runtime via {api_name}. "
                                   f"Weak ciphers or ECB mode expose encrypted data to cryptographic attacks.",
                    "category": "frida-runtime",
                    "owasp": "M10",
                    "cwe": "CWE-327",
                    "evidence": f"{api_name}() with algorithm={algo}",
                    "confidence": "high",
                })

        elif msg_type == "ssl_bypass":
            self.runtime_data["ssl_events"].append(data)
            api_name = data.get("api", "setHostnameVerifier")
            verifier = data.get("verifier_class", "unknown")
            if api_name == "SSLContext.init":
                self._add_finding({
                    "title": "Runtime Custom SSL TrustManager Hooked",
                    "severity": "high",
                    "description": (
                        f"SSLContext.init() received custom TrustManager ({verifier}) at runtime, "
                        f"bypassing the default Android system trust store."
                    ),
                    "category": "frida-runtime",
                    "owasp": "M5",
                    "cwe": "CWE-295",
                    "evidence": f"SSLContext.init(TrustManager={verifier})",
                    "confidence": "high",
                })
            elif api_name == "SslErrorHandler.proceed":
                self._add_finding({
                    "title": "Runtime WebView SSL Error Bypassed",
                    "severity": "critical",
                    "description": "WebViewClient invoked SslErrorHandler.proceed() at runtime, ignoring TLS certificate validation errors.",
                    "category": "frida-runtime",
                    "owasp": "M5",
                    "cwe": "CWE-295",
                    "evidence": "SslErrorHandler.proceed()",
                    "confidence": "high",
                })
            else:
                self._add_finding({
                    "title": "Runtime SSL Hostname Verification Bypass",
                    "severity": "critical",
                    "description": (
                        f"A custom HostnameVerifier ({verifier}) was set via {api_name} at runtime. "
                        f"This may disable SSL hostname validation, enabling Man-in-the-Middle attacks."
                    ),
                    "category": "frida-runtime",
                    "owasp": "M5",
                    "cwe": "CWE-295",
                    "evidence": f"{api_name}({verifier})",
                    "confidence": "high",
                })

        elif msg_type == "sql_query":
            self.runtime_data["sql_queries"].append(data)
            query = str(data.get("query", ""))
            api_name = data.get("api", "rawQuery")
            q_upper = query.lstrip().upper()
            is_ddl = q_upper.startswith(("CREATE ", "PRAGMA ", "DROP ", "ALTER "))
            if not is_ddl and ("+" in query or "||" in query or ("?" not in query and any(k in q_upper for k in ("WHERE", "VALUES", "SET ")))):
                self._add_finding({
                    "title": "Runtime SQL Query — Potential Injection",
                    "severity": "high",
                    "description": f"An unparameterized SQL statement executed via {api_name} at runtime "
                                   f"without bound '?' placeholders, indicating potential SQL injection.",
                    "category": "frida-runtime",
                    "owasp": "M4",
                    "cwe": "CWE-89",
                    "evidence": f"{api_name}: {query[:120]}",
                    "confidence": "medium",
                })

        elif msg_type == "webview_load":
            self.runtime_data["webview_urls"].append(data)
            url = str(data.get("url", ""))
            api_name = data.get("api", "loadUrl")
            if api_name == "addJavascriptInterface":
                bridge_cls = data.get("bridge_class", "unknown")
                self._add_finding({
                    "title": "Runtime WebView JavaScript Bridge Exposed",
                    "severity": "high",
                    "description": f"WebView.addJavascriptInterface() exposed Java object ({bridge_cls}) as '{url}' at runtime.",
                    "category": "frida-runtime",
                    "owasp": "M8",
                    "cwe": "CWE-749",
                    "evidence": f"addJavascriptInterface({bridge_cls}, '{url}')",
                    "confidence": "high",
                })
                return
            if url.startswith("http://"):
                self._add_finding({
                    "title": "Runtime Cleartext WebView Load",
                    "severity": "medium",
                    "description": f"WebView loaded a cleartext HTTP URL at runtime: {url[:100]}",
                    "category": "frida-runtime",
                    "owasp": "M5",
                    "cwe": "CWE-319",
                    "evidence": f"{api_name}({url[:120]})",
                    "confidence": "high",
                })
            if url.startswith("javascript:"):
                self._add_finding({
                    "title": "Runtime JavaScript Execution via WebView",
                    "severity": "high",
                    "description": f"WebView executed dynamic JavaScript at runtime via {api_name}, creating XSS/injection exposure if untrusted.",
                    "category": "frida-runtime",
                    "owasp": "M8",
                    "cwe": "CWE-79",
                    "evidence": f"{api_name}({url[:120]})",
                    "confidence": "high",
                })

        elif msg_type == "shared_prefs_write":
            self.runtime_data["prefs_writes"].append(data)
            key = str(data.get("key", "")).lower()
            sensitive_keys = ("password", "token", "secret", "key", "auth", "session", "credential", "pin")
            if any(s in key for s in sensitive_keys):
                self._add_finding({
                    "title": "Runtime Sensitive Data in SharedPreferences",
                    "severity": "high",
                    "description": f"Sensitive key '{data.get('key', '')}' written to "
                                   f"SharedPreferences at runtime. SharedPreferences are stored "
                                   f"in plaintext XML on the device.",
                    "category": "frida-runtime",
                    "owasp": "M9",
                    "cwe": "CWE-312",
                    "evidence": f"putString({data.get('key', '')}, ***)",
                    "confidence": "high",
                })

        elif msg_type == "file_access":
            self.runtime_data["file_accesses"].append(data)
            path = str(data.get("path", ""))
            api_name = data.get("api", "File.$init")
            self._add_finding({
                "title": "Runtime Insecure File Storage Access" if api_name == "openFileOutput" else "Runtime External Storage File Access",
                "severity": "medium",
                "description": f"The application accessed sensitive or world-accessible storage via {api_name}: {path}.",
                "category": "frida-runtime",
                "owasp": "M9",
                "cwe": "CWE-276",
                "evidence": f"{api_name}({path})",
                "confidence": "medium",
            })

        elif msg_type == "log_secret":
            self.runtime_data["log_leaks"].append(data)
            self._add_finding({
                "title": "Runtime Sensitive Data in Logcat",
                "severity": "medium",
                "description": (
                    f"A log message at runtime contained potentially sensitive data. "
                    f"Tag: '{data.get('tag', '')}', Level: {data.get('level', 'N/A')}."
                ),
                "category": "frida-runtime",
                "owasp": "M9",
                "cwe": "CWE-532",
                "evidence": f"Log.{data.get('level', '?')}({data.get('tag', '')}, ***)",
                "confidence": "medium",
            })

        elif msg_type == "hook_error":
            logger.debug(f"Hook '{data.get('hook', '?')}' failed: {data.get('error', '')}")
            self.hooks_log.append(f"Hook error: {data.get('hook', '?')}: {data.get('error', '')}")

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    def _cleanup(self):
        """Uninstall the test APK from the device."""
        if not self._installed_by_session:
            logger.debug("Skipping APK cleanup because this session did not install it")
            return
        if self._package_was_present:
            logger.warning(
                "Skipping APK cleanup because the package was already installed before this scan"
            )
            self.hooks_log.append("Preserved pre-existing package on device")
            return
        adb_path = self._get_adb_path()
        logger.info(f"Uninstalling {self.package_name}...")
        try:
            result = subprocess.run(
                [adb_path, "uninstall", self.package_name],
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace",
            )
            if result.returncode == 0:
                logger.info("APK uninstalled")
                self.hooks_log.append("APK uninstalled")
            else:
                logger.debug(f"Uninstall returned {result.returncode}: {result.stderr[:200]}")
        except Exception as e:
            logger.debug(f"Cleanup error: {e}")

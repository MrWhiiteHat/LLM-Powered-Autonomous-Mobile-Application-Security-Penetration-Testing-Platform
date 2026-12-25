"""
Live Android Emulator Mirror & Interactive Frida Session Manager
Provides:
- Non-blocking ADB screencap JPEG frame caching + MJPEG streaming
- Remote touch tap, Android hardware keycodes, and text injection via ADB
- Real-time standalone Frida instrumentation sessions with toggleable hooks
  and incremental event streaming for UI consoles and Phase 7 scans
"""
import io
import os
import re
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from shutil import which
from typing import Callable, Dict, List, Optional

from PIL import Image
from utils.logger import get_logger

logger = get_logger("LiveEmulator")

try:
    import frida
    FRIDA_AVAILABLE = True
except ImportError:
    frida = None
    FRIDA_AVAILABLE = False

from modules.frida_engine import _ALL_HOOKS, build_combined_frida_script, ensure_frida_server


class LiveEmulatorManager:
    """Thread-safe controller for ADB emulator mirroring and live Frida sessions."""

    def __init__(self):
        self._lock = threading.Lock()
        self._frame_lock = threading.Lock()
        self._last_frame_bytes: Optional[bytes] = None
        self._last_frame_ts: float = 0.0
        self._screen_dims_cache: Dict[str, tuple] = {}

        # Live standalone Frida session & active target sync state
        self._active_target_pkg: str = ""
        self._active_scan_id: str = ""
        self._session_running: bool = False
        self._session_pkg: str = ""
        self._session_mode: str = "attach"
        self._session_hooks: List[str] = [h[0] for h in _ALL_HOOKS]
        self._session_status: str = "idle"
        self._session_error: str = ""
        self._frida_session = None
        self._frida_script = None
        self._events: List[dict] = []
        self._event_seq: int = 0
        self._hook_counts: Dict[str, int] = {h[0]: 0 for h in _ALL_HOOKS}

    # ------------------------------------------------------------------
    # Binary path resolution
    # ------------------------------------------------------------------

    def get_adb_path(self) -> Optional[str]:
        found = which("adb") or which("adb.exe")
        if found:
            return found
        sdk_root = os.environ.get("ANDROID_HOME") or os.path.join(
            os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local"),
            "Android",
            "Sdk",
        )
        candidate = Path(sdk_root) / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")
        return str(candidate) if candidate.exists() else None

    def get_emulator_path(self) -> Optional[str]:
        found = which("emulator") or which("emulator.exe")
        if found:
            return found
        sdk_root = os.environ.get("ANDROID_HOME") or os.path.join(
            os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local"),
            "Android",
            "Sdk",
        )
        candidate = Path(sdk_root) / "emulator" / ("emulator.exe" if os.name == "nt" else "emulator")
        return str(candidate) if candidate.exists() else None

    # ------------------------------------------------------------------
    # Device inspection & controls
    # ------------------------------------------------------------------

    def list_devices(self) -> List[dict]:
        adb = self.get_adb_path()
        if not adb:
            return []
        try:
            res = subprocess.run(
                [adb, "devices", "-l"],
                capture_output=True, text=True, timeout=6, encoding="utf-8", errors="replace"
            )
            devices = []
            for raw in res.stdout.splitlines()[1:]:
                line = raw.strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    serial, state = parts[0], parts[1]
                    devices.append({"serial": serial, "state": state, "raw": line})
            return devices
        except Exception as e:
            logger.debug(f"ADB device listing error: {e}")
            return []

    def get_active_serial(self, requested: Optional[str] = None) -> Optional[str]:
        devs = [d for d in self.list_devices() if d.get("state") == "device"]
        if not devs:
            return None
        if requested:
            for d in devs:
                if d["serial"] == requested:
                    return requested
        return devs[0]["serial"]

    def list_avds(self) -> List[str]:
        emu = self.get_emulator_path()
        if not emu:
            return []
        try:
            res = subprocess.run(
                [emu, "-list-avds"], capture_output=True, text=True, timeout=6, encoding="utf-8", errors="replace"
            )
            return [l.strip() for l in res.stdout.splitlines() if l.strip()]
        except Exception:
            return []

    def boot_avd(self, avd_name: Optional[str] = None) -> dict:
        if self.get_active_serial():
            return {"ok": True, "already_running": True, "serial": self.get_active_serial()}
        emu = self.get_emulator_path()
        if not emu:
            return {"ok": False, "error": "Android emulator binary not found in PATH or ANDROID_HOME"}
        avds = self.list_avds()
        chosen = avd_name if (avd_name and avd_name in avds) else (avds[0] if avds else "")
        if not chosen:
            return {"ok": False, "error": "No Android Virtual Devices (AVDs) configured"}
        try:
            flags = {}
            if os.name == "nt":
                flags["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            subprocess.Popen(
                [emu, "-avd", chosen, "-no-snapshot-save", "-no-boot-anim"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                **flags,
            )
            return {"ok": True, "booting": True, "avd": chosen}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def get_device_dims(self, serial: str) -> tuple:
        if serial in self._screen_dims_cache:
            return self._screen_dims_cache[serial]
        adb = self.get_adb_path()
        if not adb:
            return (1080, 2400)
        try:
            res = subprocess.run(
                [adb, "-s", serial, "shell", "wm", "size"],
                capture_output=True, text=True, timeout=4, encoding="utf-8", errors="replace"
            )
            m = re.search(r"(\d+)x(\d+)", res.stdout)
            if m:
                dims = (int(m.group(1)), int(m.group(2)))
                self._screen_dims_cache[serial] = dims
                return dims
        except Exception:
            pass
        return (1080, 2400)

    def get_status(self) -> dict:
        adb = self.get_adb_path()
        devices = self.list_devices()
        active = next((d["serial"] for d in devices if d.get("state") == "device"), None)
        model = ""
        sdk = ""
        frida_running = False
        frida_usb_ready = False
        dims = (1080, 2400)

        if active and adb:
            try:
                model = subprocess.run(
                    [adb, "-s", active, "shell", "getprop", "ro.product.model"],
                    capture_output=True, text=True, timeout=4, encoding="utf-8", errors="replace"
                ).stdout.strip()
                sdk = subprocess.run(
                    [adb, "-s", active, "shell", "getprop", "ro.build.version.sdk"],
                    capture_output=True, text=True, timeout=4, encoding="utf-8", errors="replace"
                ).stdout.strip()
                ps_out = subprocess.run(
                    [adb, "-s", active, "shell", "ps -A"],
                    capture_output=True, text=True, timeout=4, encoding="utf-8", errors="replace"
                ).stdout
                frida_running = "frida-server" in ps_out
                dims = self.get_device_dims(active)
            except Exception:
                pass

        if FRIDA_AVAILABLE and active:
            try:
                frida.get_usb_device(timeout=1.5)
                frida_usb_ready = True
            except Exception:
                frida_usb_ready = False

        with self._lock:
            sess = {
                "running": self._session_running,
                "status": self._session_status,
                "package_name": self._session_pkg,
                "mode": self._session_mode,
                "enabled_hooks": list(self._session_hooks),
                "error": self._session_error,
                "event_count": len(self._events),
                "hook_counts": dict(self._hook_counts),
            }

        return {
            "adb_available": bool(adb),
            "frida_pkg_available": FRIDA_AVAILABLE,
            "connected": bool(active),
            "serial": active,
            "model": model or (active or "No Device"),
            "sdk": sdk,
            "resolution": {"width": dims[0], "height": dims[1]},
            "frida_server_running": frida_running or frida_usb_ready,
            "devices": devices,
            "avds": self.list_avds(),
            "available_hooks": [h[0] for h in _ALL_HOOKS],
            "active_target_pkg": self._active_target_pkg,
            "active_scan_id": self._active_scan_id,
            "foreground_package": self.get_foreground_package(active) if active else "",
            "session": sess,
        }

    def get_foreground_package(self, serial: Optional[str] = None) -> str:
        adb = self.get_adb_path()
        target = self.get_active_serial(serial)
        if not adb or not target:
            return ""
        try:
            res = subprocess.run(
                [adb, "-s", target, "shell", "dumpsys", "activity", "activities"],
                capture_output=True, text=True, timeout=5, encoding="utf-8", errors="replace"
            )
            for key in ("topResumedActivity", "mResumedActivity", "ResumedActivity", "mFocusedApp"):
                for line in res.stdout.splitlines():
                    if key in line:
                        m = re.search(r"([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)/", line)
                        if m:
                            return m.group(1)
        except Exception:
            pass
        return ""

    def is_package_installed(self, package_name: str, serial: Optional[str] = None) -> bool:
        if not package_name:
            return False
        return package_name in self.list_packages(serial)

    def _is_system_ui_pkg(self, pkg: str) -> bool:
        if not pkg:
            return True
        if pkg == "android":
            return True
        return pkg.startswith((
            "com.android.launcher",
            "com.google.android.apps.nexuslauncher",
            "com.android.systemui",
            "com.android.settings",
            "com.google.android.gms",
            "com.google.android.gsf",
        ))

    def reset_emulator_foreground(
        self,
        exclude_pkg: str = "",
        press_home: bool = True,
        serial: Optional[str] = None,
    ) -> dict:
        adb = self.get_adb_path()
        target = self.get_active_serial(serial)
        if not adb or not target:
            return {"ok": False, "stopped": [], "pressed_home": False}

        candidates = []
        fg = self.get_foreground_package(target)
        for pkg in (fg, self._active_target_pkg, self._session_pkg):
            if pkg and pkg != exclude_pkg and not self._is_system_ui_pkg(pkg) and pkg not in candidates:
                candidates.append(pkg)

        stopped = []
        for pkg in candidates:
            try:
                subprocess.run(
                    [adb, "-s", target, "shell", "am", "force-stop", pkg],
                    capture_output=True, text=True, timeout=5, encoding="utf-8", errors="replace"
                )
                stopped.append(pkg)
            except Exception:
                pass

        pressed_home = False
        if press_home and (not exclude_pkg or fg != exclude_pkg):
            try:
                subprocess.run(
                    [adb, "-s", target, "shell", "input", "keyevent", "3"],
                    capture_output=True, text=True, timeout=4, encoding="utf-8", errors="replace"
                )
                pressed_home = True
            except Exception:
                pass

        with self._frame_lock:
            self._last_frame_bytes = None
            self._last_frame_ts = 0.0

        return {"ok": True, "stopped": stopped, "pressed_home": pressed_home}

    def prepare_for_scan(self, package_name: str = "", scan_id: str = "", force_home: bool = True) -> dict:
        """Reset any stale Frida session/events & unrelated foreground app when a new APK scan runs."""
        with self._lock:
            prev_scan = self._active_scan_id
            if scan_id:
                self._active_scan_id = scan_id
            if package_name:
                self._active_target_pkg = package_name
            should_clear = force_home or (scan_id and prev_scan != scan_id)

        if self._session_running:
            self.stop_session(silent=True)

        if should_clear:
            self.clear_events()

        fg_info = self.reset_emulator_foreground(exclude_pkg=package_name, press_home=force_home)
        if package_name or scan_id:
            label = package_name or "APK Intake"
            self.push_event(
                {"type": "session", "data": {"message": f"Emulator & Frida lab bound to scan target: {label}"}},
                source="pipeline",
                package_name=package_name,
                scan_id=scan_id,
            )
        return {"ok": True, "package_name": package_name, "scan_id": scan_id, **fg_info}

    def sync_target(
        self,
        package_name: str = "",
        scan_id: str = "",
        dynamic_events: Optional[List[dict]] = None,
        historical_indicators: Optional[List[str]] = None,
        launch_if_installed: bool = True,
    ) -> dict:
        """Sync emulator foreground, Frida session state, and telemetry feed to a chosen scan."""
        with self._lock:
            prev_scan = self._active_scan_id
            prev_pkg = self._active_target_pkg
            self._active_scan_id = scan_id
            self._active_target_pkg = package_name
            session_mismatch = bool(self._session_running and package_name and self._session_pkg != package_name)
            session_orphan = bool(self._session_running and not package_name)

        if session_mismatch or session_orphan:
            self.stop_session(silent=True)

        serial = self.get_active_serial()
        fg = self.get_foreground_package(serial) if serial else ""
        installed = self.is_package_installed(package_name, serial) if (serial and package_name) else False
        launched = False
        switched = (prev_scan != scan_id) or (prev_pkg != package_name)

        if serial and (switched or (fg and not self._is_system_ui_pkg(fg) and fg != package_name)):
            self.reset_emulator_foreground(exclude_pkg=package_name if installed else "", press_home=not installed, serial=serial)
            if installed and launch_if_installed:
                launched = self.launch_package(package_name, serial=serial)
                fg = package_name if launched else self.get_foreground_package(serial)
            else:
                fg = self.get_foreground_package(serial)

        if switched and not (self._session_running and self._session_pkg == package_name):
            self.clear_events()
            if dynamic_events:
                for ev in dynamic_events:
                    if isinstance(ev, dict) and "type" in ev:
                        self.push_event(
                            {"type": ev.get("type", "info"), "data": ev.get("data", {"message": ev.get("summary", "")})},
                            source=ev.get("source", "history"),
                            package_name=package_name or ev.get("package_name", ""),
                            scan_id=scan_id,
                        )
            elif historical_indicators:
                for item in historical_indicators[:25]:
                    if isinstance(item, dict):
                        if item.get("type") == "frida_scripts" and isinstance(item.get("scripts"), dict):
                            msg = f"[HISTORY] Prepared Frida hook templates: {', '.join(item['scripts'].keys())}"
                        else:
                            msg = f"[HISTORY] {str(item.get('summary') or item.get('message') or item)[:180]}"
                    else:
                        msg = f"[HISTORY] {str(item)[:180]}"
                    self.push_event(
                        {"type": "session", "data": {"message": msg}},
                        source="history",
                        package_name=package_name,
                        scan_id=scan_id,
                    )
            else:
                status_msg = (
                    f"Synced target {package_name} (installed on emulator — ready for live hooks)"
                    if installed else
                    (f"Synced historical target {package_name} (not currently installed on emulator)" if package_name else "Synced historical scan")
                )
                self.push_event(
                    {"type": "session", "data": {"message": status_msg}},
                    source="history",
                    package_name=package_name,
                    scan_id=scan_id,
                )

        return {
            "ok": True,
            "connected": bool(serial),
            "package_name": package_name,
            "scan_id": scan_id,
            "installed": installed,
            "launched": launched,
            "foreground_package": fg,
            "session_running": self._session_running,
            "session_pkg": self._session_pkg,
        }

    def list_packages(self, serial: Optional[str] = None) -> List[str]:
        adb = self.get_adb_path()
        target = self.get_active_serial(serial)
        if not adb or not target:
            return []
        try:
            res = subprocess.run(
                [adb, "-s", target, "shell", "pm", "list", "packages", "-3"],
                capture_output=True, text=True, timeout=8, encoding="utf-8", errors="replace"
            )
            pkgs = []
            for line in res.stdout.splitlines():
                line = line.strip()
                if line.startswith("package:"):
                    pkgs.append(line.replace("package:", "", 1).strip())
            return sorted(pkgs)
        except Exception as e:
            logger.debug(f"list_packages error: {e}")
            return []

    def launch_package(self, package_name: str, serial: Optional[str] = None) -> bool:
        adb = self.get_adb_path()
        target = self.get_active_serial(serial)
        if not adb or not target or not package_name:
            return False
        try:
            res = subprocess.run(
                [adb, "-s", target, "shell", "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1"],
                capture_output=True, text=True, timeout=12, encoding="utf-8", errors="replace"
            )
            return res.returncode == 0
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Live Screen Capture & Remote Input
    # ------------------------------------------------------------------

    def get_frame_jpeg(self, serial: Optional[str] = None, max_age: float = 0.35, target_width: int = 480) -> Optional[bytes]:
        now = time.monotonic()
        with self._frame_lock:
            if self._last_frame_bytes and (now - self._last_frame_ts) < max_age:
                return self._last_frame_bytes

        adb = self.get_adb_path()
        target = self.get_active_serial(serial)
        if not adb or not target:
            return None

        try:
            proc = subprocess.run(
                [adb, "-s", target, "exec-out", "screencap", "-p"],
                capture_output=True, timeout=8
            )
            if proc.returncode != 0 or not proc.stdout:
                return self._last_frame_bytes

            img = Image.open(io.BytesIO(proc.stdout)).convert("RGB")
            w, h = img.size
            if w > target_width:
                nh = max(1, int(h * (target_width / float(w))))
                img = img.resize((target_width, nh), Image.Resampling.BILINEAR)

            out = io.BytesIO()
            img.save(out, format="JPEG", quality=78, optimize=False)
            jpeg_bytes = out.getvalue()

            with self._frame_lock:
                self._last_frame_bytes = jpeg_bytes
                self._last_frame_ts = time.monotonic()
            return jpeg_bytes
        except Exception as e:
            logger.debug(f"Screen capture failed: {e}")
            return self._last_frame_bytes

    def send_tap(self, x_norm: float, y_norm: float, serial: Optional[str] = None) -> dict:
        adb = self.get_adb_path()
        target = self.get_active_serial(serial)
        if not adb or not target:
            return {"ok": False, "error": "No ADB device connected"}
        w, h = self.get_device_dims(target)
        x = max(0, min(w - 1, int(round(x_norm * w))))
        y = max(0, min(h - 1, int(round(y_norm * h))))
        try:
            subprocess.run([adb, "-s", target, "shell", "input", "tap", str(x), str(y)], capture_output=True, timeout=5)
            return {"ok": True, "x": x, "y": y}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def send_key(self, keycode: int, serial: Optional[str] = None) -> dict:
        adb = self.get_adb_path()
        target = self.get_active_serial(serial)
        if not adb or not target:
            return {"ok": False, "error": "No ADB device connected"}
        try:
            subprocess.run([adb, "-s", target, "shell", "input", "keyevent", str(int(keycode))], capture_output=True, timeout=5)
            return {"ok": True, "keycode": int(keycode)}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def send_text(self, text: str, serial: Optional[str] = None) -> dict:
        adb = self.get_adb_path()
        target = self.get_active_serial(serial)
        if not adb or not target:
            return {"ok": False, "error": "No ADB device connected"}
        safe = re.sub(r"[^a-zA-Z0-9._:@/\-+]", "", text or "")
        if not safe:
            return {"ok": False, "error": "Empty or unsupported characters"}
        try:
            subprocess.run([adb, "-s", target, "shell", "input", "text", safe], capture_output=True, timeout=6)
            return {"ok": True, "text": safe}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    # ------------------------------------------------------------------
    # Real-Time Frida Event Feed & Standalone Session Control
    # ------------------------------------------------------------------

    def push_event(self, payload: dict, source: str = "live", package_name: str = "", scan_id: str = ""):
        msg_type = str(payload.get("type", "info"))
        data = payload.get("data", {})
        severity = "info"
        summary = json_summary = ""

        if msg_type == "cipher_init":
            algo = data.get("algorithm", "unknown")
            weak = any(w in str(algo).upper() for w in ("DES", "RC4", "ECB", "MD5"))
            severity = "high" if weak else "low"
            summary = f"Cipher.init({algo}) op={data.get('opmode', '?')} key={str(data.get('key_hex', ''))[:24]}"
        elif msg_type == "ssl_bypass":
            severity = "critical"
            summary = f"HostnameVerifier override: {data.get('verifier_class', 'custom')}"
        elif msg_type == "sql_query":
            q = str(data.get("query", ""))
            severity = "high" if ("+" in q or "||" in q or "?" not in q) else "info"
            summary = f"SQLite.rawQuery: {q[:120]}"
        elif msg_type == "webview_load":
            u = str(data.get("url", ""))
            severity = "high" if u.startswith("javascript:") else ("medium" if u.startswith("http://") else "info")
            summary = f"WebView.loadUrl({u[:120]})"
        elif msg_type == "shared_prefs_write":
            k = str(data.get("key", ""))
            sensitive = any(s in k.lower() for s in ("password", "token", "secret", "key", "auth", "session"))
            severity = "high" if sensitive else "info"
            summary = f"Prefs.putString('{k}', '{str(data.get('value', ''))[:40]}')"
        elif msg_type == "file_access":
            severity = "medium"
            summary = f"External storage File('{data.get('path', '')}')"
        elif msg_type == "log_secret":
            severity = "medium"
            summary = f"Log.{data.get('level', 'd')}({data.get('tag', '')}): {str(data.get('message', ''))[:90]}"
        elif msg_type == "hook_error":
            severity = "warn"
            summary = f"Hook '{data.get('hook', '?')}': {data.get('error', '')}"
        else:
            summary = str(data.get("message", payload))[:140]

        with self._lock:
            self._event_seq += 1
            if msg_type in self._hook_counts:
                self._hook_counts[msg_type] += 1
            evt = {
                "id": self._event_seq,
                "ts": datetime.now().strftime("%H:%M:%S"),
                "source": source,
                "scan_id": scan_id or self._active_scan_id,
                "package_name": package_name or self._session_pkg or self._active_target_pkg,
                "type": msg_type,
                "severity": severity,
                "summary": summary,
                "data": data,
            }
            self._events.append(evt)
            if len(self._events) > 250:
                self._events = self._events[-250:]
            return evt

    def get_scan_events(self, scan_id: str) -> List[dict]:
        with self._lock:
            return [dict(e) for e in self._events if e.get("scan_id") == scan_id]

    def get_events(self, since: int = 0) -> dict:
        with self._lock:
            events = [e for e in self._events if e["id"] > since]
            return {
                "running": self._session_running,
                "status": self._session_status,
                "package_name": self._session_pkg or self._active_target_pkg,
                "active_target_pkg": self._active_target_pkg,
                "active_scan_id": self._active_scan_id,
                "mode": self._session_mode,
                "error": self._session_error,
                "latest_id": self._event_seq,
                "hook_counts": dict(self._hook_counts),
                "events": events,
            }

    def clear_events(self):
        with self._lock:
            self._events.clear()
            for k in self._hook_counts:
                self._hook_counts[k] = 0

    def start_session(
        self,
        package_name: str,
        enabled_hooks: Optional[List[str]] = None,
        mode: str = "attach",
    ) -> dict:
        if not FRIDA_AVAILABLE:
            return {"ok": False, "error": "Python frida package is not installed"}
        serial = self.get_active_serial()
        if not serial:
            return {"ok": False, "error": "No running Android emulator or ADB device detected"}
        if not package_name:
            return {"ok": False, "error": "Package name is required"}

        self.stop_session(silent=True)
        self.reset_emulator_foreground(exclude_pkg=package_name, press_home=False, serial=serial)

        chosen = set(enabled_hooks) if enabled_hooks else {h[0] for h in _ALL_HOOKS}
        hooks_to_load = [h for h in _ALL_HOOKS if h[0] in chosen]
        if not hooks_to_load:
            hooks_to_load = list(_ALL_HOOKS)

        with self._lock:
            self._active_target_pkg = package_name
            self._session_running = True
            self._session_pkg = package_name
            self._session_mode = mode if mode in ("attach", "spawn") else "attach"
            self._session_hooks = [h[0] for h in hooks_to_load]
            self._session_status = "attaching"
            self._session_error = ""
            for k in self._hook_counts:
                self._hook_counts[k] = 0

        def _worker():
            adb = self.get_adb_path()
            try:
                if adb:
                    ensure_frida_server(adb, serial=serial)
                device = frida.get_usb_device(timeout=5)
                session = None

                if mode == "spawn":
                    pid = device.spawn([package_name])
                    session = device.attach(pid)
                    device.resume(pid)
                    self.push_event({"type": "session", "data": {"message": f"Spawned {package_name} (PID {pid})"}}, package_name=package_name)
                else:
                    # Try running process first; launch via monkey if not started yet
                    target_pid = None
                    if adb:
                        pid_res = subprocess.run([adb, "-s", serial, "shell", "pidof", package_name], capture_output=True, text=True, timeout=4)
                        pids = pid_res.stdout.strip().split()
                        if pids and pids[0].isdigit():
                            target_pid = int(pids[0])
                    if not target_pid:
                        self.launch_package(package_name, serial=serial)
                        time.sleep(2.2)
                        if adb:
                            pid_res = subprocess.run([adb, "-s", serial, "shell", "pidof", package_name], capture_output=True, text=True, timeout=4)
                            pids = pid_res.stdout.strip().split()
                            if pids and pids[0].isdigit():
                                target_pid = int(pids[0])
                    session = device.attach(target_pid if target_pid else package_name)
                    self.push_event({"type": "session", "data": {"message": f"Attached live to {package_name}"}}, package_name=package_name)

                combined_js = build_combined_frida_script(hooks_to_load)

                def _on_msg(message, data):
                    if message.get("type") == "send":
                        self.push_event(message.get("payload", {}), source="live", package_name=package_name)
                    elif message.get("type") == "error":
                        self.push_event({"type": "hook_error", "data": {"hook": "script", "error": message.get("description", "error")}}, package_name=package_name)

                script = session.create_script(combined_js)
                script.on("message", _on_msg)
                script.load()

                with self._lock:
                    self._frida_session = session
                    self._frida_script = script
                    self._session_status = "streaming"

                self.push_event(
                    {"type": "session", "data": {"message": f"Injected {len(hooks_to_load)} Frida hooks cleanly — interact with the app on emulator screen"}},
                    package_name=package_name,
                )
            except Exception as e:
                logger.warning(f"Live Frida session start error: {e}")
                with self._lock:
                    self._session_running = False
                    self._session_status = "error"
                    self._session_error = str(e)
                self.push_event({"type": "hook_error", "data": {"hook": "attach", "error": str(e)}}, package_name=package_name)

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True, "status": "attaching", "package_name": package_name, "hooks": [h[0] for h in hooks_to_load]}

    def stop_session(self, silent: bool = False) -> dict:
        with self._lock:
            script = self._frida_script
            session = self._frida_session
            was_running = self._session_running
            self._frida_script = None
            self._frida_session = None
            self._session_running = False
            self._session_status = "stopped" if was_running else "idle"

        def _cleanup():
            for obj, method in ((script, "unload"), (session, "detach")):
                if obj is not None:
                    try:
                        getattr(obj, method)()
                    except Exception:
                        pass

        if script or session:
            threading.Thread(target=_cleanup, daemon=True).start()
            if not silent:
                self.push_event({"type": "session", "data": {"message": "Detached live Frida session"}})
        return {"ok": True, "status": "stopped"}


live_emulator = LiveEmulatorManager()

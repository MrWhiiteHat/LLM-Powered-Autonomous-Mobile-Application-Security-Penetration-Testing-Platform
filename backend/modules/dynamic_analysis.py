"""
Dynamic Analysis Module
Runtime analysis capabilities for mobile applications.
Attempts real Frida instrumentation when available, falls back to
static heuristic checks when no device/emulator is connected.
"""
import re
import zipfile
from pathlib import Path
from utils.logger import get_logger

logger = get_logger("DynamicAnalysis")

# Try to import Frida engine (optional dependency)
try:
    from modules.frida_engine import FridaInstrumenter
    FRIDA_ENGINE_AVAILABLE = True
except ImportError:
    FRIDA_ENGINE_AVAILABLE = False


class DynamicAnalyzer:
    def __init__(self, file_path: Path, package_name: str = None, on_frida_event=None, split_apks: list[Path] = None):
        self.file_path = Path(file_path) if not isinstance(file_path, Path) else file_path
        self.platform = "android" if self.file_path.suffix.lower() in (".apk", ".xapk", ".apks") else "ios"
        self.package_name = package_name or self.file_path.stem
        self.on_frida_event = on_frida_event
        self.split_apks = [Path(p) for p in (split_apks or []) if p]
        self.findings = []
        self.runtime_indicators = []
        self._cached_strings = None  # Cache to avoid redundant ZIP extraction

    def _emit_live(self, msg_type: str, message: str, severity: str = "info", extra: dict = None):
        if not callable(self.on_frida_event):
            return
        data = {"message": message, "severity": severity}
        if extra:
            data.update(extra)
        try:
            self.on_frida_event({"type": msg_type, "data": data})
        except Exception:
            pass

    def analyze(self) -> dict:
        logger.info(f"Starting dynamic analysis: {self.file_path.name}")
        self._emit_live("dynamic_log", f"Starting Phase 7 Dynamic & Frida Analysis for {self.package_name} ({self.platform.upper()})", "info")

        # Phase 1: Try real Frida instrumentation
        frida_results = self._try_frida_instrumentation()

        # Phase 2: Static heuristic checks (always run as supplementary)
        before_cnt = len(self.findings)
        self._check_runtime_secrets()
        self._check_ipc_security()
        self._check_deep_links()
        self._check_screen_capture()
        self._check_biometric_auth()
        self._check_runtime_protections()
        self._generate_frida_scripts()

        # Emit readable analysis check logs & findings to Live Frida Lab
        checks_done = [
            "EncryptedSharedPreferences / SecureStorage scan",
            "IPC broadcast permission audit (sendBroadcast)",
            "Deep link URI scheme hijacking check",
            "Window FLAG_SECURE screenshot guard check",
            "BiometricPrompt / CryptoObject binding check",
            "Anti-Tamper (Frida / Xposed / Magisk) probe",
            "Frida JS script template synthesis (ssl_bypass, root_bypass, crypto_monitor)",
        ]
        self._emit_live(
            "dynamic_check",
            f"Completed 7 dynamic runtime surface probes ({len(self.findings) - before_cnt} static-dynamic findings, {len(self.runtime_indicators)} indicators)",
            "info",
        )

        # Preserve instrumentation outcomes even when no runtime finding was
        # captured, so an install/compatibility failure appears in the report.
        if frida_results:
            self.runtime_indicators.extend(frida_results.get("hooks_log", []))

        # Merge Frida findings if any
        if frida_results and frida_results.get("findings"):
            frida_count = len(frida_results["findings"])
            logger.info(f"Frida instrumentation captured {frida_count} runtime findings")
            self.findings.extend(frida_results["findings"])

        for f in self.findings:
            sev = str(f.get("severity", "info")).lower()
            cwe = f.get("cwe", "")
            ev = str(f.get("evidence", ""))[:100]
            self._emit_live(
                "dynamic_finding",
                f"[{sev.upper()}] {cwe + ' · ' if cwe else ''}{f.get('title', 'Dynamic Finding')} — {ev}",
                severity=sev,
                extra={"finding": f},
            )

        frida_executed = bool(frida_results.get("executed"))
        runtime_data = frida_results.get("runtime_data") or {}
        runtime_counts = {k: len(v) for k, v in runtime_data.items() if isinstance(v, list)}
        scripts_obj = {}
        for ind in self.runtime_indicators:
            if isinstance(ind, dict) and ind.get("type") == "frida_scripts" and isinstance(ind.get("scripts"), dict):
                scripts_obj = ind["scripts"]
                break

        summary = {
            "package_name": self.package_name,
            "platform": self.platform,
            "frida_executed": frida_executed,
            "frida_status": "instrumented" if frida_executed else "static_fallback",
            "hooks_log": list(frida_results.get("hooks_log") or []),
            "checks": checks_done,
            "runtime_counts": runtime_counts,
            "findings_count": len(self.findings),
            "indicators_count": len(self.runtime_indicators),
            "findings": list(self.findings),
            "scripts": scripts_obj,
        }

        self._emit_live(
            "dynamic_output",
            f"DYNAMIC ANALYSIS COMPLETE · Mode={summary['frida_status'].upper()} · Findings={len(self.findings)} · Probes={len(checks_done)}",
            severity="high" if any(str(f.get("severity", "")).lower() in ("critical", "high") for f in self.findings) else "info",
            extra={"summary": summary},
        )

        return {
            "runtime_indicators": self.runtime_indicators,
            "findings": self.findings,
            "summary": summary,
        }

    def _try_frida_instrumentation(self) -> dict:
        """Attempt real Frida-based dynamic analysis.
        
        Returns instrumentation results dict, or empty dict if unavailable.
        """
        if not FRIDA_ENGINE_AVAILABLE:
            logger.info("Frida engine module not available -- using static heuristics only")
            return {}

        if self.platform != "android":
            logger.info("Frida instrumentation is only supported for Android APKs")
            return {}

        try:
            instrumenter = FridaInstrumenter(
                self.file_path,
                self.package_name,
                on_event=self.on_frida_event,
                split_apks=self.split_apks,
            )
            if not instrumenter.is_available():
                logger.info("No ADB device/emulator detected -- skipping Frida instrumentation")
                self._emit_live("adb_check", "No live ADB emulator/device detected — running static-dynamic probes & Frida script synthesis.", "warn")
                return {}

            logger.info("ADB device detected -- launching Frida instrumentation...")
            results = instrumenter.instrument(timeout=60)
            return results

        except Exception as e:
            logger.warning(f"Frida instrumentation failed (falling back to static): {e}")
            return {}

    def _get_strings(self):
        """Extract text content from APK entries (cached to avoid redundant reads)."""
        if self._cached_strings is not None:
            return self._cached_strings
        strings = []
        try:
            with zipfile.ZipFile(str(self.file_path), "r") as zf:
                for info in zf.infolist():
                    if info.file_size > 5_000_000:
                        continue
                    try:
                        raw = zf.read(info.filename)
                        text = raw.decode("utf-8", errors="ignore")
                        strings.append({"file": info.filename, "content": text})
                    except Exception:
                        pass
        except Exception:
            pass
        self._cached_strings = strings
        return strings

    def _check_runtime_secrets(self):
        for item in self._get_strings():
            if re.search(r"(?i)EncryptedSharedPreferences|SecureStorage", item["content"]):
                self.runtime_indicators.append({"type": "SecureStorage", "file": item["file"]})

    def _check_ipc_security(self):
        """Check for unprotected broadcasts across ALL files (no premature return)."""
        found_any = False
        for item in self._get_strings():
            matches = re.finditer(r"(?i)sendBroadcast(?!.*permission)", item["content"])
            for m in matches:
                line_start = item["content"].rfind('\n', 0, m.start()) + 1
                line_end = item["content"].find('\n', m.end())
                if line_end == -1:
                    line_end = len(item["content"])
                line = item["content"][line_start:line_end]
                if "LocalBroadcastManager" in line:
                    continue
                if not found_any:
                    self.findings.append({
                        "title": "Unprotected Broadcast", "severity": "medium",
                        "description": "Broadcast sent without permission restriction.",
                        "category": "dynamic", "owasp": "M1", "cwe": "CWE-927",
                        "remediation": "1. Specify a signature-level receiverPermission in sendBroadcast(intent, permission).\n2. Use LocalBroadcastManager, LiveData/StateFlow, or explicit intent.setPackage(getPackageName()) for internal broadcasts.\n3. Register dynamic receivers with Context.RECEIVER_NOT_EXPORTED on Android 13+.",
                        "evidence": f"Found in {item['file']}"})
                    found_any = True

    def _check_deep_links(self):
        """Check for custom URL schemes across ALL files (no premature return)."""
        found_any = False
        for item in self._get_strings():
            if re.search(r"(?i)android:scheme\s*=\s*['\"](?!https?)", item["content"]):
                if not found_any:
                    self.findings.append({
                        "title": "Custom URL Scheme", "severity": "medium",
                        "description": "Custom URL schemes can be hijacked.",
                        "category": "dynamic", "owasp": "M1", "cwe": "CWE-939",
                        "remediation": "1. Prefer verified Android App Links (https:// with autoVerify=true).\n2. Strictly validate and allowlist incoming deep-link hosts, paths, and query parameters before routing.",
                        "evidence": f"Deep link in {item['file']}"})
                    found_any = True

    def _check_screen_capture(self):
        found = any(re.search(r"(?i)FLAG_SECURE", i["content"]) for i in self._get_strings())
        if not found:
            self.findings.append({
                "title": "No Screen Capture Protection", "severity": "info",
                "description": "FLAG_SECURE not used. Screenshots possible.",
                "category": "dynamic", "owasp": "M2", "cwe": "CWE-200",
                "remediation": "1. Call getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE) on sensitive Activities.\n2. Apply FLAG_SECURE before setContentView() to block screenshots and recents-menu thumbnails.",
                "evidence": "FLAG_SECURE not found",
                "confidence": "low"})

    def _check_biometric_auth(self):
        """Check biometric auth across ALL files - don't stop after first match."""
        has_biometric = False
        has_crypto_object = False
        biometric_file = ""
        for item in self._get_strings():
            if re.search(r"(?i)BiometricPrompt|FingerprintManager", item["content"]):
                has_biometric = True
                if not biometric_file:
                    biometric_file = item["file"]
            if re.search(r"(?i)CryptoObject", item["content"]):
                has_crypto_object = True
        if has_biometric and not has_crypto_object:
            self.findings.append({
                "title": "Weak Biometric Auth", "severity": "medium",
                "description": "Biometric auth without CryptoObject.",
                "category": "dynamic", "owasp": "M4", "cwe": "CWE-287",
                "evidence": f"Found in {biometric_file}"})

    def _check_runtime_protections(self):
        all_content = " ".join(i["content"] for i in self._get_strings())
        missing = []
        if not re.search(r'(?i)frida', all_content): missing.append('Frida')
        if not re.search(r'(?i)xposed', all_content): missing.append('Xposed')
        if not re.search(r'(?i)magisk', all_content): missing.append('Magisk')
        if missing:
            self.findings.append({
                "title": "Missing Runtime Tamper Detection",
                "severity": "info",
                "description": f"No detection for: {', '.join(missing)}. Consider adding runtime integrity checks for sensitive applications.",
                "category": "dynamic",
                "owasp": "M8",
                "cwe": "CWE-693",
                "remediation": "1. Integrate Google Play Integrity API / Key Attestation alongside anti-Frida (/proc/self/maps, D-Bus port checks) and anti-debug checks.\n2. Enforce server-side attestation validation so client-side bypasses cannot forge trust.",
                "evidence": "No tamper detection patterns found in application code",
                "confidence": "low",
            })

    def _generate_frida_scripts(self):
        self.runtime_indicators.append({
            "type": "frida_scripts",
            "scripts": {
                "ssl_bypass": "Java.perform(function(){var SSLContext=Java.use('javax.net.ssl.SSLContext');SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;','[Ljavax.net.ssl.TrustManager;','java.security.SecureRandom').implementation=function(km,tm,sr){console.log('[*] SSL Context.init() intercepted');this.init(km,tm,sr);};});",
                "root_bypass": "Java.perform(function(){var RootBeer=Java.use('com.scottyab.rootbeer.RootBeer');RootBeer.isRooted.implementation=function(){console.log('[*] Root check bypassed');return false;};});",
                "crypto_monitor": "Java.perform(function(){var Cipher=Java.use('javax.crypto.Cipher');Cipher.init.overload('int','java.security.Key').implementation=function(mode,key){console.log('[*] Cipher.init: mode='+mode+' algo='+this.getAlgorithm());return this.init(mode,key);};});",
            }
        })

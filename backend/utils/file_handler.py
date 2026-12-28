"""
File handler utility for APK/IPA uploads
"""
import os
import shutil
import zipfile
import hashlib
from pathlib import Path
from typing import Optional

from config import UPLOAD_DIR, ALLOWED_EXTENSIONS, MAX_UPLOAD_SIZE_MB
from utils.logger import get_logger

logger = get_logger("FileHandler")


class FileHandler:
    """Handles APK/IPA file operations."""

    @staticmethod
    def validate_file(filename: str, file_size: int) -> tuple[bool, str]:
        """Validate uploaded file."""
        ext = Path(filename).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            return False, f"Invalid file type: {ext}. Allowed: {ALLOWED_EXTENSIONS}"

        max_bytes = MAX_UPLOAD_SIZE_MB * 1024 * 1024
        if file_size > max_bytes:
            return False, f"File too large: {file_size} bytes. Max: {MAX_UPLOAD_SIZE_MB}MB"

        return True, "Valid"

    @staticmethod
    def save_upload(filename: str, content: bytes) -> Path:
        """Save uploaded file and return path."""
        safe_name = "".join(c for c in filename if c.isalnum() or c in "._-")
        upload_path = UPLOAD_DIR / safe_name
        upload_path.write_bytes(content)
        logger.info(f"Saved upload: {upload_path} ({len(content)} bytes)")
        return upload_path

    @staticmethod
    def compute_hashes(file_path: Path) -> dict:
        """Compute file hashes for integrity."""
        data = file_path.read_bytes()
        return {
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "file_size": len(data),
        }

    @staticmethod
    def extract_apk(apk_path: Path) -> Optional[Path]:
        """Extract APK contents."""
        extract_dir = apk_path.parent / apk_path.stem
        try:
            with zipfile.ZipFile(str(apk_path), "r") as zf:
                zf.extractall(str(extract_dir))
            logger.info(f"Extracted APK to: {extract_dir}")
            return extract_dir
        except Exception as e:
            logger.error(f"Failed to extract APK: {e}")
            return None

    @staticmethod
    def cleanup(path: Path):
        """Remove file or directory."""
        if path.is_dir():
            shutil.rmtree(str(path), ignore_errors=True)
        elif path.is_file():
            path.unlink(missing_ok=True)
        logger.info(f"Cleaned up: {path}")

    @staticmethod
    def save_split_uploads(base_stem: str, split_files: list[tuple[str, bytes]]) -> list[Path]:
        """Save companion split APKs alongside a base APK into an isolated bundle folder."""
        if not split_files:
            return []
        safe_stem = "".join(c for c in base_stem if c.isalnum() or c in "._-") or "bundle"
        bundle_dir = UPLOAD_DIR / f"_bundle_{safe_stem}"
        bundle_dir.mkdir(parents=True, exist_ok=True)
        saved = []
        for fname, data in split_files:
            safe_name = "".join(c for c in fname if c.isalnum() or c in "._-")
            if not safe_name.lower().endswith(".apk"):
                continue
            out_path = bundle_dir / safe_name
            out_path.write_bytes(data)
            saved.append(out_path)
            logger.info(f"Saved split APK: {out_path} ({len(data)} bytes)")
        return saved

    @staticmethod
    def resolve_android_bundle(file_path: Path, extra_splits: Optional[list[Path]] = None) -> tuple[Path, list[Path]]:
        """
        Resolve a single .apk, a .apk + companion split APKs, or an .xapk/.apks archive
        into (base_apk_path, [base_apk_path, *split_apk_paths]).
        """
        ext = file_path.suffix.lower()
        extras = [p for p in (extra_splits or []) if p and p.exists() and p != file_path]

        if ext in (".xapk", ".apks") and zipfile.is_zipfile(file_path):
            bundle_dir = UPLOAD_DIR / f"_bundle_{file_path.stem}"
            bundle_dir.mkdir(parents=True, exist_ok=True)
            extracted_apks: list[Path] = []
            base_candidate: Optional[Path] = None
            manifest_base_rel: Optional[str] = None
            try:
                with zipfile.ZipFile(str(file_path), "r") as zf:
                    if "manifest.json" in zf.namelist():
                        try:
                            import json
                            meta = json.loads(zf.read("manifest.json").decode("utf-8", errors="ignore"))
                            for item in meta.get("split_apks", []):
                                if isinstance(item, dict) and item.get("id") == "base" and item.get("file"):
                                    manifest_base_rel = str(item["file"]).replace("\\", "/")
                                    break
                        except Exception:
                            pass

                    root_resolved = bundle_dir.resolve()
                    for member in zf.namelist():
                        if not member.lower().endswith(".apk") or member.endswith("/"):
                            continue
                        safe_rel = Path(member).name
                        dest = (bundle_dir / safe_rel).resolve()
                        if not dest.is_relative_to(root_resolved):
                            continue
                        with zf.open(member) as src, open(dest, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                        extracted_apks.append(dest)
                        norm_m = member.replace("\\", "/")
                        if manifest_base_rel and (norm_m == manifest_base_rel or dest.name == Path(manifest_base_rel).name):
                            base_candidate = dest
            except Exception as e:
                logger.warning(f"Failed unpacking bundle archive {file_path.name}: {e}")

            if extracted_apks:
                if base_candidate is None:
                    def _base_score(p: Path):
                        nm = p.name.lower()
                        is_split_name = ("split_config" in nm or nm.startswith("config.") or ".config." in nm)
                        exact_base = (nm in ("base.apk", "base-master.apk") or "base" in nm)
                        return (1 if not is_split_name else 0, 1 if exact_base else 0, p.stat().st_size)
                    base_candidate = max(extracted_apks, key=_base_score)
                ordered = [base_candidate] + [p for p in extracted_apks if p != base_candidate]
                logger.info(f"Resolved bundle {file_path.name}: base={base_candidate.name}, splits={len(ordered) - 1}")
                return base_candidate, ordered

        if extras:
            all_apks = [file_path] + extras
            base_candidate = next(
                (p for p in all_apks if "split_config" not in p.name.lower() and not p.name.lower().startswith("config.")),
                file_path,
            )
            ordered = [base_candidate] + [p for p in all_apks if p != base_candidate]
            return base_candidate, ordered

        return file_path, [file_path]

    @staticmethod
    def get_file_type(file_path: Path) -> str:
        """Determine platform from file extension."""
        ext = file_path.suffix.lower()
        if ext in (".apk", ".xapk", ".apks"):
            return "android"
        elif ext == ".ipa":
            return "ios"
        return "unknown"

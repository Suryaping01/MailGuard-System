"""
scanner/attachment_scanner.py
Scans email attachments using file-type heuristics + VirusTotal API.
"""

import os
import time
import hashlib

import config

try:
    import vt
    VT_AVAILABLE = True
except ImportError:
    VT_AVAILABLE = False


def _sha256(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _extension_check(filepath: str) -> dict:
    """Check file extension against known dangerous list."""
    _, ext = os.path.splitext(filepath)
    ext = ext.lower()
    if ext in config.DANGEROUS_EXTENSIONS:
        return {
            "risk":  "DANGEROUS",
            "flags": [f"Dangerous file extension: {ext}"],
        }
    return {"risk": "SAFE", "flags": []}


def _vt_hash_check(client, file_hash: str) -> dict:
    """Check file SHA-256 hash against VirusTotal database."""
    try:
        file_obj   = client.get_object(f"/files/{file_hash}")
        stats      = file_obj.last_analysis_stats
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())

        risk = "DANGEROUS" if malicious > 0 else "SUSPICIOUS" if suspicious > 0 else "SAFE"
        return {
            "risk":       risk,
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total,
            "flags":      [f"Detected by {malicious}/{total} engines"] if malicious else [],
        }
    except Exception as e:
        if "NotFoundError" in str(e):
            return {"risk": "UNKNOWN", "malicious": 0, "suspicious": 0,
                    "flags": ["File not in VT database (may be new/custom)"]}
        return {"risk": "UNKNOWN", "malicious": 0, "suspicious": 0,
                "flags": [f"VT error: {str(e)[:80]}"]}


def _vt_upload_scan(client, filepath: str) -> dict:
    """Upload small file to VirusTotal for direct scanning."""
    try:
        with open(filepath, "rb") as f:
            analysis = client.scan_file(f)

        # Poll until completed
        for _ in range(12):   # max ~2 minutes
            time.sleep(10)
            analysis = client.get_object(f"/analyses/{analysis.id}")
            if analysis.status == "completed":
                break

        stats      = analysis.stats
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())
        risk       = "DANGEROUS" if malicious > 0 else "SUSPICIOUS" if suspicious > 0 else "SAFE"

        return {
            "risk":       risk,
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total,
            "flags":      [f"Detected by {malicious}/{total} engines"] if malicious else [],
        }
    except Exception as e:
        return {"risk": "UNKNOWN", "malicious": 0, "suspicious": 0,
                "flags": [f"Upload scan error: {str(e)[:80]}"]}


def scan_attachments(attachment_paths: list) -> list:
    """
    Scan a list of local file paths.
    Returns list of result dicts.
    """
    if not attachment_paths:
        return []

    use_vt    = VT_AVAILABLE and bool(config.VIRUSTOTAL_API_KEY)
    vt_client = vt.Client(config.VIRUSTOTAL_API_KEY) if use_vt else None
    results   = []

    print(f"[AttachmentScanner] Scanning {len(attachment_paths)} file(s). VT API: {'yes' if use_vt else 'no'}")

    for i, filepath in enumerate(attachment_paths):
        filename = os.path.basename(filepath)
        if not os.path.exists(filepath):
            results.append({"file": filename, "risk": "UNKNOWN", "flags": ["File not found"]})
            continue

        ext_result = _extension_check(filepath)
        file_hash  = _sha256(filepath)
        file_size  = os.path.getsize(filepath)

        vt_result  = {"risk": "UNKNOWN", "malicious": 0, "suspicious": 0, "flags": []}
        if use_vt:
            # Hash check first (no quota cost if already in VT)
            vt_result = _vt_hash_check(vt_client, file_hash)
            if vt_result["risk"] == "UNKNOWN" and file_size < 32 * 1024 * 1024:
                # Upload for fresh scan
                vt_result = _vt_upload_scan(vt_client, filepath)
            if i < len(attachment_paths) - 1:
                time.sleep(config.VT_SLEEP_SECONDS)

        # Merge results
        order  = {"DANGEROUS": 3, "SUSPICIOUS": 2, "UNKNOWN": 1, "SAFE": 0}
        flags  = list(set(ext_result["flags"] + vt_result["flags"]))
        risks  = [ext_result["risk"], vt_result["risk"]]
        final_risk = max(risks, key=lambda r: order.get(r, 0))

        results.append({
            "file":       filename,
            "filepath":   filepath,
            "size_kb":    round(file_size / 1024, 1),
            "sha256":     file_hash,
            "risk":       final_risk,
            "malicious":  vt_result.get("malicious", 0),
            "suspicious": vt_result.get("suspicious", 0),
            "total":      vt_result.get("total", 0),
            "flags":      flags,
        })
        print(f"  [+] {filename}: {final_risk}")

    if vt_client:
        vt_client.close()

    return results

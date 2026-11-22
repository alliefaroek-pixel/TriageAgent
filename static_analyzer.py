import hashlib
import io
import re
import zipfile
import xml.etree.ElementTree as ET
import pymupdf
from oletools.olevba import VBA_Parser

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024  # 15 MB safety ceiling

MAGIC_SIGNATURES = {
    b"%PDF": "pdf",
    b"PK\x03\x04": "zip_ooxml",
    b"\xd0\xcf\x11\xe0": "ole_legacy",
    b"MZ": "windows_pe_executable",
}


def _detect_magic(raw_bytes: bytes) -> str:
    for sig, label in MAGIC_SIGNATURES.items():
        if raw_bytes.startswith(sig):
            return label
    return "text_or_unknown"


def inspect_attachment(filename: str, raw_bytes: bytes) -> dict:
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    magic = _detect_magic(raw_bytes)
    report = {
        "filename": filename,
        "sha256": sha256,
        "size_bytes": len(raw_bytes),
        "extension": ext,
        "magic_type": magic,
        "status": "INSPECTED",
        "extracted_urls": set(),
        "suspicious_indicators": [],
        "text_preview": "",
    }

    if len(raw_bytes) > MAX_ATTACHMENT_BYTES:
        report["status"] = "UNINSPECTED_ANOMALY"
        report["suspicious_indicators"].append("File exceeds 15 MB static analysis limit")
        report["extracted_urls"] = []
        return report

    if len(filename.split(".")) - 1 > 1:
        report["suspicious_indicators"].append("Double file extension detected")

    if magic == "windows_pe_executable":
        report["suspicious_indicators"].append("CRITICAL: Windows PE executable (MZ header) disguised as attachment")

    if (ext == "pdf" and magic != "pdf") or (ext in {"docx", "xlsx", "pptx"} and magic != "zip_ooxml"):
        report["suspicious_indicators"].append(f"Extension/Magic-Byte mismatch (.{ext} vs {magic})")

    try:
        # 1. PDF Static Inspection
        if magic == "pdf" or ext == "pdf":
            doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
            if doc.is_encrypted:
                report["status"] = "UNINSPECTED_ANOMALY"
                report["suspicious_indicators"].append("Encrypted/password-protected PDF (cannot inspect contents)")
            else:
                chunks = []
                for page in doc:
                    chunks.append(page.get_text("text"))
                    for link in page.get_links():
                        if link.get("uri"):
                            report["extracted_urls"].add(link["uri"])
                full_text = "\n".join(chunks)
                report["text_preview"] = full_text[:2000]
                report["extracted_urls"].update(URL_RE.findall(full_text))

            for kw in (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile"):
                if kw in raw_bytes:
                    report["suspicious_indicators"].append(f"PDF active trigger present: {kw.decode()}")

        # 2. Office Inspection (DOC / DOCX / DOCM / RTF)
        elif ext in {"doc", "docx", "docm", "rtf"} or magic in {"zip_ooxml", "ole_legacy"}:
            vbaparser = VBA_Parser(filename=filename, data=raw_bytes)
            if vbaparser.detect_vba_macros():
                report["suspicious_indicators"].append("VBA Macros detected")
                for _, _, _, vba_code in vbaparser.extract_macros():
                    report["extracted_urls"].update(URL_RE.findall(vba_code))
                for kw_type, keyword, desc in vbaparser.analyze_macros():
                    if kw_type in {"AutoExec", "Suspicious", "IOC"}:
                        report["suspicious_indicators"].append(f"Macro [{kw_type}] {keyword}: {desc}")
            vbaparser.close()

            if zipfile.is_zipfile(io.BytesIO(raw_bytes)):
                with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                    for name in zf.namelist():
                        if name.endswith(".rels"):
                            root = ET.fromstring(zf.read(name).decode("utf-8", errors="ignore"))
                            for rel in root:
                                target = rel.attrib.get("Target", "")
                                if target.startswith("http"):
                                    report["extracted_urls"].add(target)
                                    if "attachedTemplate" in rel.attrib.get("Type", ""):
                                        report["suspicious_indicators"].append(f"Remote Template Injection: {target}")
                        elif name == "word/document.xml":
                            clean = re.sub(r"<[^>]+>", " ", zf.read(name).decode("utf-8", errors="ignore"))
                            report["text_preview"] = clean[:2000]
                            report["extracted_urls"].update(URL_RE.findall(clean))

        # 3. Plaintext / Script / HTML
        else:
            text = raw_bytes.decode("utf-8", errors="replace")
            report["text_preview"] = text[:2000]
            report["extracted_urls"].update(URL_RE.findall(text))

    except Exception as exc:
        report["status"] = "UNINSPECTED_ANOMALY"
        report["suspicious_indicators"].append(f"Parser anomaly/error: {exc}")

    report["extracted_urls"] = sorted(report["extracted_urls"])
    return report
"""MIME analysis using Python's `email` package.

Layer: application (MIME, RFC 2045-2049, is how email carries text, HTML and
attachments over SMTP/POP3). Safety: attachments are NEVER written to disk or
opened. We only hash them and look at their first bytes (magic numbers).
"""
import email
import email.policy
import hashlib
import pathlib

import filetype

DANGEROUS_EXT = {
    ".apk", ".exe", ".scr", ".js", ".jse", ".vbs", ".bat", ".cmd", ".com", ".pif",
    ".msi", ".jar", ".lnk", ".iso", ".img", ".ps1", ".hta", ".dll",
}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}
ARCHIVE_EXT = {".zip", ".rar", ".7z"}
DECOY_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".ppt"}


def parse_bytes(raw: bytes) -> email.message.EmailMessage:
    return email.message_from_bytes(raw, policy=email.policy.default)


def _leaf_bytes(part) -> bytes:
    """Decoded bytes of a part (handles base64/quoted-printable). Never touches disk."""
    if part.get_content_type() == "message/rfc822":
        inner = part.get_payload(0) if part.is_multipart() else None
        return inner.as_bytes() if inner is not None else b""
    data = part.get_payload(decode=True)
    return data if isinstance(data, bytes) else b""


def mime_tree(part) -> dict:
    """Recursive description of the MIME structure (shown on the report's MIME tab)."""
    node = {
        "content_type": part.get_content_type(),
        "charset": part.get_content_charset(),
        "encoding": str(part.get("Content-Transfer-Encoding", "")) or None,
        "disposition": part.get_content_disposition(),
        "filename": part.get_filename(),
    }
    if part.is_multipart():
        node["children"] = [mime_tree(p) for p in part.iter_parts()]
    else:
        node["size"] = len(_leaf_bytes(part))
    return node


def _ext(name: str) -> str:
    return pathlib.PurePath(name.lower()).suffix


def _norm(ext: str) -> str:
    return {".jpeg": ".jpg"}.get(ext, ext)


def analyze_attachment(name: str, declared_type: str, data: bytes) -> dict:
    """Hash + magic-byte inspection of one attachment; returns flags with reasons."""
    flags: list[dict] = []
    ext = _ext(name) if name else ""
    kind = filetype.guess(data[:261]) if data else None  # reads first bytes only
    real_ext = f".{kind.extension}" if kind else None

    if ext in DANGEROUS_EXT:
        flags.append({"code": "dangerous_type", "severity": "high",
                      "detail": f"'{name}' is an executable/script file type ({ext})."})
    if ext in MACRO_EXT:
        flags.append({"code": "macro_office", "severity": "medium",
                      "detail": f"'{name}' is an Office file that can contain macros."})
    parts = name.lower().split(".") if name else []
    if len(parts) >= 3 and f".{parts[-2]}" in DECOY_EXT and (ext in DANGEROUS_EXT or ext in MACRO_EXT):
        flags.append({"code": "double_extension", "severity": "high",
                      "detail": f"'{name}' pretends to be a .{parts[-2]} file but ends in {ext}."})
    name_mismatch = bool(real_ext and ext and _norm(real_ext) != _norm(ext))
    declared_mismatch = bool(kind and declared_type not in ("application/octet-stream", kind.mime))
    if name_mismatch or declared_mismatch:
        sev = "high" if real_ext in DANGEROUS_EXT else "medium"
        flags.append({"code": "type_mismatch", "severity": sev,
                      "detail": f"Declared as {declared_type} / named '{name}', but the real content "
                                f"looks like {kind.mime} ({real_ext})."})
    if data[:4] == b"PK\x03\x04" and int.from_bytes(data[6:8], "little") & 1:
        # ZIP general-purpose flag bit 0 = encrypted. Scammers use this to dodge scanners.
        flags.append({"code": "password_protected_archive", "severity": "high",
                      "detail": "ZIP archive is password-protected (cannot be scanned)."})
    return {
        "filename": name,
        "declared_type": declared_type,
        "real_type": kind.mime if kind else None,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "first_bytes_hex": data[:8].hex(),
        "flags": flags,
    }


def attachments(msg) -> list[dict]:
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name or part.get_content_disposition() == "attachment" or part.get_content_type() == "message/rfc822":
            out.append(analyze_attachment(name or "(unnamed)", part.get_content_type(), _leaf_bytes(part)))
    return out


def _content(part) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeError):  # unknown charset etc.
        data = part.get_payload(decode=True) or b""
        return data.decode("utf-8", errors="replace")


def bodies(msg) -> dict:
    """Plain-text and HTML bodies (HTML is raw here; sanitise with nh3 before display)."""
    text = msg.get_body(preferencelist=("plain",))
    html = msg.get_body(preferencelist=("html",))
    return {"text": _content(text) if text else "", "html": _content(html) if html else ""}


def find_embedded_rfc822(msg):
    """For forward-to-check: return the inner message of a 'forward as attachment'."""
    for part in msg.walk():
        if part.get_content_type() == "message/rfc822" and part.is_multipart():
            return part.get_payload(0)
        name = part.get_filename() or ""
        if name.lower().endswith(".eml") and not part.is_multipart():
            data = part.get_payload(decode=True)
            if data:
                return parse_bytes(data)
    return None

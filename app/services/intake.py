"""Turn whatever the user pasted or uploaded into raw e-mail bytes the analysis pipeline understands.

Nothing here executes or renders content; it only builds bytes. Inputs without real headers (a bare
link or message text) are marked `headerless` so the engine does not punish the missing sender.
"""
import re
from email.message import EmailMessage

MAX_EML_BYTES = 10 * 1024 * 1024
MAX_TEXT_CHARS = 1_000_000
_URL_ONLY = re.compile(r"^(?:https?://|www\.)\S+$", re.IGNORECASE)
_HEADER_LINE = re.compile(r"^(received|return-path|from|to|subject|date|message-id|mime-version|content-type|"
                          r"authentication-results|dkim-signature|reply-to|x-[\w-]+|delivered-to):", re.IGNORECASE | re.MULTILINE)
INPUT_TYPES = ("auto", "link", "text", "headers", "eml")


class IntakeError(ValueError):
    pass


def detect_type(content: str) -> str:
    stripped = content.strip()
    if _URL_ONLY.match(stripped):
        return "link"
    if len(_HEADER_LINE.findall(stripped[:5000])) >= 2:
        return "headers"
    return "text"


def build_raw_message(input_type: str, content: str | bytes) -> tuple[bytes, str, bool]:
    """-> (raw message bytes, resolved input type, headerless?)"""
    if input_type not in INPUT_TYPES:
        raise IntakeError(f"input_type must be one of {', '.join(INPUT_TYPES)}")
    if input_type == "eml":
        raw = content if isinstance(content, bytes) else content.encode("utf-8", "replace")
        if not raw.strip():
            raise IntakeError("The file is empty.")
        if len(raw) > MAX_EML_BYTES:
            raise IntakeError("The e-mail is larger than 10 MB.")
        return raw, "eml", False
    text = content.decode("utf-8", "replace") if isinstance(content, bytes) else content
    text = text.replace("\r\n", "\n").strip("﻿")
    if not text.strip():
        raise IntakeError("Nothing to check: the input is empty.")
    if len(text) > MAX_TEXT_CHARS:
        raise IntakeError("The input is longer than 1,000,000 characters.")
    resolved = detect_type(text) if input_type == "auto" else input_type
    if resolved == "link":
        url = text.strip().split()[0]
        if not _URL_ONLY.match(url) or len(url) > 2048:
            raise IntakeError("That does not look like a web link (it should start with http:// or https://).")
        return _headerless(f"Link to check: {url}"), "link", True
    if resolved == "headers":
        body = text if "\n\n" in text else text.rstrip("\n") + "\n\n"
        return body.replace("\n", "\r\n").encode("utf-8", "replace"), "headers", False
    return _headerless(text), "text", True


def _headerless(body: str) -> bytes:
    msg = EmailMessage()
    msg["Subject"] = "Pasted message"
    msg.set_content(body)
    return msg.as_bytes()

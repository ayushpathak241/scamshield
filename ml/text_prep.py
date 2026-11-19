"""Turn an email into plain lower-case text for the text classifier.

The HTML is never rendered or executed: a tolerant parser only collects visible text and
skips <script>/<style>. Training data (see ml/DATASETS.md) is lower-case plain text with the
subject merged into the body, so we do the same.
"""
import re
from html.parser import HTMLParser

from analysis.mime import bodies

MAX_CHARS = 20_000


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html or "")
    return " ".join(" ".join(parser.parts).split())


def clean(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()[:MAX_CHARS]


def email_to_text(msg) -> str:
    """Subject + body (plain part preferred, else text extracted from HTML)."""
    parts = bodies(msg)
    body = parts["text"] if len(parts["text"].strip()) >= 20 else html_to_text(parts["html"])
    return clean(f"{msg['Subject'] or ''} {body}")

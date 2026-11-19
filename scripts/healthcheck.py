"""Container health check: HTTPS first (when certificates are mounted), then plain HTTP. Exit 0 = healthy."""
import ssl
import sys
import urllib.request

context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # local check of our own server, so no trust decision
for url in ("https://localhost:8443/health", "http://localhost:8443/health"):
    try:
        with urllib.request.urlopen(url, timeout=4, context=context if url.startswith("https") else None) as r:
            sys.exit(0 if r.status == 200 else 1)
    except OSError:
        continue
sys.exit(1)

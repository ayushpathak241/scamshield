#!/usr/bin/env bash
# Create a locally-trusted HTTPS certificate for https://localhost:8443 with mkcert.
# Run `mkcert -install` ONCE first: it asks for your Mac password and adds mkcert's local CA to the system trust store,
# so browsers accept the certificate without a warning. This certificate only works on YOUR machine.
set -euo pipefail
command -v mkcert >/dev/null || { echo "mkcert is not installed. Run: brew install mkcert nss"; exit 1; }
if [ ! -f "$(mkcert -CAROOT)/rootCA.pem" ]; then
  echo "mkcert has no local CA yet. Run this once, then re-run make certs:   mkcert -install"; exit 1
fi
mkdir -p certs
mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost 127.0.0.1 ::1
echo
echo "Done. Start the app with:  make dev   ->  https://localhost:8443"
echo "(certs/ is git-ignored; never commit the key.)"

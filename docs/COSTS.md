# Costs (target: ₹0)

Terms below are what I understood when set up (19 Nov 2026). **Re-check each linked page before your demo**; limits change.

| Service | Used for | Cost | Notes |
|---|---|---|---|
| Gmail (dedicated account) | POP3/SMTP email loop | Free | App password needs 2-Step Verification. Gmail SMTP has daily sending limits (~500/day for personal accounts). |
| Google Safe Browsing (Lookup API v4) | URL reputation | Free for non-commercial use | API key tested OK. No billing enabled. Cache results; do not hammer the API. Confirm current quota/terms in the Google Cloud console. |
| MaxMind GeoLite2-City | IP geolocation | Free (EULA) | Account + licence key. Must follow the GeoLite2 EULA (attribution, no redistribution of the DB; it is git-ignored). |
| URLhaus (abuse.ch) / OpenPhish community feed | Threat feeds | Free | Check each feed's terms and refresh limits (Phase 4). |
| RDAP (public servers) | Domain age | Free | Rate-limited by registries; cache. |
| OpenStreetMap tiles + Leaflet | Hop map | Free | Follow OSM tile usage policy: attribution, no bulk download, cache sensibly. |
| Docker Desktop | Containers | Free for education/personal/small business | Check Docker's subscription terms. |
| Wireshark, Postman (free tier), Cyberduck, mkcert, MySQL, Python libs | Tools | Free / open source | Postman: free plan, no sign-in needed for local use. |

# Costs (target: ₹0)

Terms below are what I understood when set up (19 Nov 2026). **Re-check each linked page before your demo**; limits change.

| Service | Used for | Cost | Notes |
|---|---|---|---|
| Gmail (dedicated account) | POP3/SMTP email loop | Free | App password needs 2-Step Verification. Gmail SMTP has daily sending limits (~500/day for personal accounts). |
| Google Safe Browsing (Lookup API v4) | URL reputation | Free for non-commercial use ('not for sale or revenue generating purposes') | Key tested OK, no billing. Default quota is shown in the Cloud console (not published on the terms page). Warnings may only be based on current matches, so we cache for Google's `cacheDuration` (<= 300 s). Key is sent in a header, never in the URL. |
| MaxMind GeoLite2-City | IP geolocation | Free (EULA) | Account + licence key. Must follow the GeoLite2 EULA (attribution, no redistribution of the DB; it is git-ignored). |
| OpenPhish community feed | Known phishing URLs | Free, **non-commercial use only** | Checked 19 Nov 2026: feed is a public GitHub file (`openphish/public_feed`), updated every 12 h; ~300 URLs. We refresh at most every 12 h. Terms: https://openphish.com/terms.html |
| URLhaus (abuse.ch) | Known malware URLs | Free with a free **Auth-Key** (https://auth.abuse.ch/), fair use | Checked 19 Nov 2026: the old public download links now return 410; the export endpoint needs the key. Dumps regenerate every 5 min; we fetch at most hourly. Commercial use needs a paid plan (not applicable here). |
| RDAP (IANA bootstrap + registry servers) | Domain age | Free, no key | Tested live for .com (Verisign) and .in (NIXI). Bootstrap file cached 24 h; registries may rate-limit. |
| OpenStreetMap tiles + Leaflet | Hop map | Free | Follow OSM tile usage policy: attribution, no bulk download, cache sensibly. |
| Docker Desktop | Containers | Free for education/personal/small business | Check Docker's subscription terms. |
| Wireshark, Postman (free tier), Cyberduck, mkcert, MySQL, Python libs | Tools | Free / open source | Postman: free plan, no sign-in needed for local use. |

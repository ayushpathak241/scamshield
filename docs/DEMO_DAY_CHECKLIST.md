# Demo-day checklist

## The night before
- [ ] `git status` clean; `git log` shows the final commit; project builds: `make test-offline` passes (about 40 s).
- [ ] `./scripts/check_mac.sh` shows no MISSING and no BUSY.
- [ ] **Internet:** test on the *same network you will use*; also test the **phone hotspot** (verified working: 995, 587, UDP 53): `nc -z -G 5 pop.gmail.com 995 && nc -z -G 5 smtp.gmail.com 587 && echo ports OK`.
- [ ] **Gmail:** log in to the ScamShield Gmail in the browser (no security prompt waiting); the app password in `.env` still works (`python scripts/phase1_demo.py 1`); POP enabled.
- [ ] **Docker (if used):** Docker Desktop starts; `make up` reaches *Healthy* for all four services; `make down` afterwards if you demo natively.
- [ ] **Data:** `data/GeoLite2-City.mmdb` exists; feeds fresh (worker log shows `feed refresh`); `ml/models/latest.json` present.
- [ ] **Accounts:** an admin exists (`make admin`); you know its password; FTP password created and stored (Cyberduck bookmark saved).
- [ ] **Sample emails ready:** `tests/fixtures/sample_phish_bank.eml`, `sample_clean.eml`; one **real** suspicious mail in Gmail ready to forward as attachment; one real **normal** mail for contrast.
- [ ] **Wireshark:** opens without a password prompt (ChmodBPF); a saved capture file as backup (`dns`, `tcp.port == 587`).
- [ ] **Postman:** collection and environment imported; *Collection Runner* passes against the running app.
- [ ] Laptop charged + charger; phone hotspot charged; backup folder `demo-backup` with screenshots/video; `docs/DEMO.md` and `docs/VIVA.md` printed or on a second screen.
- [ ] Close Slack/WhatsApp notifications; set Do-Not-Disturb; browser zoom 110-125 %.

## 15 minutes before
- [ ] Connect to the final network; **re-run the port test** above. Blocked? switch to the hotspot *now*.
- [ ] Three labelled Terminal tabs, each started and showing no errors:
  1. `cd ~/Documents/Coding/scamshield && source .venv/bin/activate && make dev`  (https://localhost:8443)
  2. `... && make worker` → wait for `mail poll: {'baseline': ...}` or the normal poll lines
  3. `... && make ftp`
  (or `make up` for containers; **never run two workers**).
- [ ] Browser tabs: home page (logged in as admin), Gmail (ScamShield), Admin dashboard, DNS Inspector, Protocol Lab.
- [ ] Do one **dry-run scan** (Try an example scam): verdict Scam 100, map visible, language switch works.
- [ ] Do one **DNS Inspector** query `google.com TXT`: TC flag banner and green dnspython match.
- [ ] Do one **FTP upload** of `sample_clean.eml`; row appears on the dashboard.
- [ ] Wireshark capture started on `Wi-Fi: en0` (filter `dns || tcp.port == 587`) if you plan to show it.
- [ ] Phone on hotspot standby; know the command to switch: Wi-Fi menu → choose phone → re-run the port test.
- [ ] Take a screenshot of a perfect run (insurance).

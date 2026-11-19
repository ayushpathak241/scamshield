# Theory notes for syllabus topics that cannot be shown live

Each note is short and ends with **In this project** (the nearest thing you can show).

## 1. Network topologies
* **Mesh:** every node links to many others. Full mesh of *n* nodes needs *n(n-1)/2* links: very resilient, very expensive (the Internet's core is partial mesh).
* **Star:** all nodes connect to one central switch/hub: easy to manage, central point of failure (a typical office or home LAN).
* **Hierarchical (tree):** star-of-stars: access → distribution → core layers; scales well (campus and ISP networks).
* **In this project:** DNS is a hierarchy (root → `.com` → `google.com`); your Mac is the centre of a star with the router.

## 2. LAN, MAN, WAN, PAN
PAN: around one person (Bluetooth, ≤10 m). LAN: a building or campus (Ethernet/Wi-Fi). MAN: a city (cable or fibre ring). WAN: countries (leased lines, the Internet).
**In this project:** the *Network* tab's traceroute crosses LAN → ISP → WAN; the Mac-to-phone hotspot link is a PAN-scale Wi-Fi link.

## 3. Infrastructure vs ad-hoc mode (Wi-Fi)
*Infrastructure:* devices talk through an **access point** (the usual Wi-Fi). *Ad-hoc (IBSS):* devices talk directly with no AP. A phone **hotspot** is an AP you create.

## 4. Transmission media
**Guided:** twisted pair (Cat5e 1 Gb/s to 100 m, Cat6 10 Gb/s to 55 m, Cat6a 10 Gb/s to 100 m, Cat7/Cat8 shielded, Cat8 up to 25-40 Gb/s over ~30 m), coaxial, **optical fibre** (light, immune to EMI, km-scale; single-mode vs multi-mode).
**Unguided:** radio (air), microwave, infrared, satellite; **vacuum** carries electromagnetic waves too (the medium for satellite and deep-space links).
**In this project:** nothing here is visible to software; the throughput and latency numbers in reports (RTT, connect time) are the *result* of the media in use.

## 5. Network devices
NIC (adapter with a MAC address) · **repeater/hub** (layer 1, regenerates signals) · **bridge/switch** (layer 2, forwards by MAC address, separates collision domains) · **router** (layer 3, forwards by IP, separates broadcast domains) · **modem** (modulates digital data onto a line) · **gateway** (connects different protocols/networks; your default gateway is the router) · **access point** (bridges wireless clients to the wired LAN).
**In this project:** `route -n get default` shows your gateway; traceroute lists routers; Wireshark shows the Ethernet header with your NIC's MAC.

## 6. Ethernet (IEEE 802.3)
Frame: preamble, destination MAC, source MAC, EtherType (0x0800 IPv4, 0x86DD IPv6), payload (46-1500 B), CRC. Classic **CSMA/CD** (collision detection) applied to shared media; modern switched full-duplex Ethernet has no collisions. Speeds: Ethernet 10 Mb/s, Fast 100 Mb/s (802.3u), Gigabit 1 Gb/s (802.3ab), 10-Gigabit (802.3ae, fibre; 802.3an copper).

## 7. Wireless standards and CSMA/CA
* **802.11 (Wi-Fi):** a 1999, b (2.4 GHz, 11 Mb/s), a (5 GHz, 54 Mb/s), g (2.4 GHz, 54 Mb/s), n (MIMO, up to 600 Mb/s), ac (5 GHz, multi-gigabit).
* **802.15** (PAN, includes Bluetooth), **802.15.4** (low-rate, low-power: Zigbee, IoT), **802.16** (WiMAX, wireless MAN).
* **CSMA/CA** (collision *avoidance*): a radio cannot hear a collision while sending, so stations sense the channel, wait a random back-off, send, and expect an ACK; optional RTS/CTS handles the hidden-terminal problem.
**In this project:** nothing; we run on top of whatever link-layer Wi-Fi provides. The *carrier* hotspot also showed NAT64/464XLAT (an IPv6-only network with translation) in captures.

## 8. Circuit switching
A dedicated end-to-end path is reserved for the whole call (the old telephone network): constant delay, wasted capacity when silent. **Message switching** stores whole messages at each node (e-mail). **Packet switching** splits data into independently routed packets (the Internet).
**In this project:** the Layers tab explains all three; the Received chain is message switching; traceroute shows per-packet routing.

## 9. HTTP versions
HTTP/0.9, **1.0**, **1.1** (persistent connections, Host header), **2** (binary framing, multiplexing, header compression; negotiated through TLS ALPN as `h2`), **3** (HTTP over QUIC/UDP). **There is no HTTP/1.2.**
**In this project:** every redirect hop records `HTTP/1.1` or `HTTP/2`; the Certificate tab shows the ALPN result.

## 10. JavaScript variables
`var`: function-scoped, hoisted, can be redeclared (a source of bugs). `let`: block-scoped, reassignable. `const`: block-scoped, cannot be rebound (objects stay mutable). **This project uses only `const` and `let`.**

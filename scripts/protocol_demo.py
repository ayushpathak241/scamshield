"""Offline protocol demo: our raw POP3 and SMTP clients talk to local plain-text servers.

Nothing leaves your Mac, so it works without internet. Because the servers use NO TLS, every command is readable in
Wireshark (capture on the loopback interface `lo0`, filter:  tcp.port == 1110 || tcp.port == 1025).

    python scripts/protocol_demo.py            # run once
    python scripts/protocol_demo.py --pause    # wait for Enter first, so you can start the Wireshark capture
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from protocols import lab_servers
from protocols.pop3_raw import Pop3Client
from protocols.smtp_raw import Smtp

POP_PORT, SMTP_PORT = 1110, 1025


def show(title: str, log: list[tuple[str, str]]) -> None:
    print(f"\n=== {title} ===")
    for direction, text in log:
        print(f"{direction}: {text[:110]}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pause", action="store_true", help="wait for Enter before starting (start your capture first)")
    args = parser.parse_args()
    pop_server = lab_servers.start_server(lab_servers.LabPop3Handler, port=POP_PORT)
    smtp_server = lab_servers.start_server(lab_servers.LabSmtpHandler, port=SMTP_PORT)
    print(f"Lab servers listening on 127.0.0.1:{POP_PORT} (POP3) and 127.0.0.1:{SMTP_PORT} (SMTP), plain text, no TLS.")
    if args.pause:
        input("Start the Wireshark capture on lo0 now, then press Enter... ")

    pop = Pop3Client("127.0.0.1", POP_PORT, timeout=5, use_tls=False)
    pop.connect()
    pop.user(lab_servers.LAB_USER)
    pop.pass_(lab_servers.LAB_PASSWORD)
    pop.stat()
    pop.list_messages()
    pop.uidl()
    pop.top(1, 0)
    raw = pop.retr(1)
    pop.quit()
    show("POP3 (port 1110): USER, PASS, STAT, LIST, UIDL, TOP, RETR, QUIT  (the PASS line is masked HERE, not on the wire!)", pop.log)
    print(f"\nRetrieved {len(raw)} bytes; first line: {raw.splitlines()[0].decode()}")

    smtp = Smtp("127.0.0.1", SMTP_PORT, timeout=5, allow_insecure_auth=True)
    message = b"From: student@lab.local\r\nTo: friend@lab.local\r\nSubject: Hello from the lab\r\n\r\nHi!\r\n.a line starting with a dot\r\nBye\r\n"
    smtp.submit(lab_servers.LAB_USER, lab_servers.LAB_PASSWORD, "student@lab.local", "friend@lab.local", message, use_starttls=False)
    show("SMTP (port 1025): EHLO, AUTH LOGIN, MAIL FROM, RCPT TO, DATA, QUIT  (base64 is encoding, not encryption!)", smtp.log)
    print("\nThe SMTP server received:", smtp_server.received[0]["from"], "->", smtp_server.received[0]["to"])
    time.sleep(0.2)
    pop_server.shutdown()
    smtp_server.shutdown()


if __name__ == "__main__":
    main()

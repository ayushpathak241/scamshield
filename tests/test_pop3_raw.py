"""Tests the raw POP3 client against a tiny local fake server (no TLS, no internet)."""
import socket
import threading

import pytest

from protocols.pop3_raw import Pop3Client, Pop3Error


def _serve(listener):
    conn, _ = listener.accept()
    f = conn.makefile("rwb")

    def send(text):
        f.write(text.encode() + b"\r\n")
        f.flush()

    send("+OK fake pop3 ready")
    while True:
        line = f.readline().decode().strip()
        cmd, _, arg = line.partition(" ")
        if cmd == "USER":
            send("+OK")
        elif cmd == "PASS":
            send("+OK logged in" if arg == "secret" else "-ERR bad password")
        elif cmd == "STAT":
            send("+OK 2 300")
        elif cmd == "LIST":
            send("+OK\r\n1 100\r\n2 200\r\n.")
        elif cmd == "UIDL":
            send("+OK\r\n1 abc\r\n2 def\r\n.")
        elif cmd == "RETR":
            send("+OK\r\nSubject: hi\r\n\r\n..dotted line\r\nbody\r\n.")
        elif cmd == "QUIT":
            send("+OK bye")
            break
    conn.close()


@pytest.fixture
def server_port():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    threading.Thread(target=_serve, args=(listener,), daemon=True).start()
    yield listener.getsockname()[1]
    listener.close()


def test_full_session_and_log_masks_password(server_port):
    c = Pop3Client("127.0.0.1", server_port, timeout=5, use_tls=False)
    c.connect()
    c.user("me@example.com")
    c.pass_("secret")
    assert c.stat() == (2, 300)
    assert c.list_messages() == [(1, 100), (2, 200)]
    assert c.uidl() == [(1, "abc"), (2, "def")]
    raw = c.retr(1)
    assert b".dotted line" in raw and b"..dotted" not in raw  # dot-unstuffing
    c.quit()
    text = "\n".join(f"{d} {t}" for d, t in c.log)
    assert "PASS ********" in text
    assert "secret" not in text


def test_error_reply_raises(server_port):
    c = Pop3Client("127.0.0.1", server_port, timeout=5, use_tls=False)
    c.connect()
    c.user("x")
    with pytest.raises(Pop3Error):
        c.pass_("wrong")
    c.close()

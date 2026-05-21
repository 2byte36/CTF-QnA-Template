#!/usr/bin/env python3
import os
import socket
import time
from collections import deque
from datetime import datetime
from threading import Lock
import socketserver

HOST = os.getenv("CTF_HOST")
PORT = int(os.getenv("CTF_PORT"))

_timeout_env = os.getenv("CTF_TIMEOUT", "").strip()
TIMEOUT = float(_timeout_env) if _timeout_env else None

RATE_LIMIT = int(os.getenv("CTF_RATE_LIMIT", "10"))
RATE_WINDOW = int(os.getenv("CTF_RATE_WINDOW", "60"))

BANNER = """
=========================================================
          WELCOME TO THE POROS FORENSICS CHALLENGE!
=========================================================
"""

QUESTIONS = [
    {
        "num": 1,
        "question": "What's the victim's IP address?",
        "format": "xx.xx.xx.xx",
        "answer": "10.10.10.50",
    },
    {
        "num": 2,
        "question": "What's the attacker IP address?",
        "format": "xx.xx.xx.xx",
        "answer": "10.10.10.100",
    },
    {
        "num": 3,
        "question": "There are 3 tools that used by attacker, what are they? (order it alphabetically)",
        "format": "abc,def,ghi",
        "answer": "hping3,nmap,sqlmap",
    },
    {
        "num": 4,
        "question": "There is a vulnerable plugin exploited by the attacker, what's the name of the plugin?",
        "format": "lowercase-letters",
        "answer": "easy-quotes",
    },
    {
        "num": 5,
        "question": "What's the CVE ID of the vulnerable plugin?",
        "format": "CVE-XXXX-XXXX",
        "answer": "CVE-2025-26943",
    },
    {
        "num": 6,
        "question": "When exploitation of vulnerable plugin started?",
        "format": "DD/MM/YYYY HH:MM:SS",
        "answer": "12/03/2026 16:52:39",
    },
    {
        "num": 7,
        "question": "What's the username exfiltrated by the attacker?",
        "format": "-",
        "answer": "2byteFansClub",
    },
    {
        "num": 8,
        "question": "What's the password hash exfiltrated by the attacker?",
        "format": "$algorithm$hash",
        "answer": "$P$BDVrT8ijki8iH97aVCY25ZXJOSMtlL/",
    },
    {
        "num": 9,
        "question": "What's the password cracked by the attacker?",
        "format": "-",
        "answer": "dontkillmepleasexxx",
    },
    {
        "num": 10,
        "question": "When did the attacker successfully log in?",
        "format": "DD/MM/YYYY HH:MM:SS",
        "answer": "12/03/2026 16:56:00",
    },
]

FLAG = "PorosCTF{7bh_ini_ch411_d4p37_in5pir45i_k4r3n4_1i47_m0du1_pr4k7ikum_KI_TIF_73rim4k45ih_IC33N}"


_state_lock = Lock()
_conn_window = {}     # ip -> deque[monotonic timestamps] for sliding window
_wrong_total = {}     # ip -> cumulative wrong-answer count (lifetime of process)
_rl_hits = {}         # ip -> cumulative rate-limit rejections


def _log(ip, event, **kwargs):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    extras = "".join(f" {k}={v}" for k, v in kwargs.items())
    print(f"[{ts}] [{ip}] {event}{extras}", flush=True)


def _allow_connection(ip):
    """Sliding-window rate limit. Returns (allowed, conn_count_in_window)."""
    now = time.monotonic()
    with _state_lock:
        dq = _conn_window.setdefault(ip, deque())
        while dq and now - dq[0] > RATE_WINDOW:
            dq.popleft()
        if len(dq) >= RATE_LIMIT:
            _rl_hits[ip] = _rl_hits.get(ip, 0) + 1
            return False, len(dq)
        dq.append(now)
        return True, len(dq)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        ip = self.client_address[0]

        allowed, in_window = _allow_connection(ip)
        if not allowed:
            with _state_lock:
                hits = _rl_hits.get(ip, 0)
            _log(ip, "RATE_LIMITED", in_window=in_window, hits=hits)
            try:
                self.request.sendall(
                    f"\n[!] Too many connections. Try again in {RATE_WINDOW}s.\n".encode()
                )
            except Exception:
                pass
            return

        if TIMEOUT is not None:
            self.request.settimeout(TIMEOUT)

        _log(ip, "CONNECT", in_window=in_window + 1)

        try:
            self.request.sendall(BANNER.encode())
        except Exception:
            _log(ip, "DISCONNECT", stage="banner")
            return

        total = len(QUESTIONS)
        for q in QUESTIONS:
            try:
                self.request.sendall(
                    f"---------------------------------------------------------\n"
                    f"  Question {q['num']}/{total}\n"
                    f"  {q['question']}\n"
                    f"  Format: {q['format']}\n"
                    f"---------------------------------------------------------\n"
                    f">>> Answer: ".encode()
                )
                data = self.request.recv(4096)
            except socket.timeout:
                _log(ip, "TIMEOUT", q=q["num"])
                try:
                    self.request.sendall(b"\n[!] Connection timed out.\n")
                except Exception:
                    pass
                return
            except Exception:
                _log(ip, "DISCONNECT", q=q["num"])
                return

            if not data:
                _log(ip, "DISCONNECT", q=q["num"], reason="eof")
                return

            try:
                answer = data.decode(errors="replace").strip()
            except Exception:
                _log(ip, "DISCONNECT", q=q["num"], reason="decode")
                return

            if answer.lower() == "exit":
                _log(ip, "EXIT", q=q["num"])
                try:
                    self.request.sendall(b"\n[!] Goodbye, investigator.\n")
                except Exception:
                    pass
                return

            if answer.lower() != q["answer"].lower():
                with _state_lock:
                    wrong = _wrong_total.get(ip, 0) + 1
                    _wrong_total[ip] = wrong
                _log(ip, "WRONG", q=q["num"], total_wrong=wrong)
                try:
                    self.request.sendall(b"[-] Wrong answer! Investigation failed.\n")
                except Exception:
                    pass
                return

            try:
                self.request.sendall(b"[+] Correct!\n\n")
            except Exception:
                _log(ip, "DISCONNECT", q=q["num"], reason="send_fail")
                return

        _log(ip, "SOLVED")
        try:
            self.request.sendall(f"\n  FLAG: {FLAG}\n\n".encode())
        except Exception:
            pass


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with Server((HOST, PORT), Handler) as s:
        print(f"[*] Running on {HOST}:{PORT}", flush=True)
        print(f"[*] Rate limit: {RATE_LIMIT} conn / {RATE_WINDOW}s per IP", flush=True)
        if TIMEOUT is not None:
            print(f"[*] Connection idle timeout: {TIMEOUT}s", flush=True)
        else:
            print("[*] Connection idle timeout: disabled", flush=True)
        s.serve_forever()

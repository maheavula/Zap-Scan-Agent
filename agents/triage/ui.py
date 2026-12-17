"""Hacker-styled terminal UI helpers for Python interactive triage."""

from __future__ import annotations

import getpass
import os
import sys

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

CYAN = "\033[96m" if USE_COLOR else ""
GREEN = "\033[92m" if USE_COLOR else ""
AMBER = "\033[93m" if USE_COLOR else ""
RED = "\033[91m" if USE_COLOR else ""
BOLD = "\033[1m" if USE_COLOR else ""
RESET = "\033[0m" if USE_COLOR else ""


def banner() -> None:
    print(
        f"{CYAN}{BOLD}"
        "  ╔══════════════════════════════════════════════════════╗\n"
        "  ║   ZAP AGENT // ANTIGRAVITY AI TRIAGE & REPORT CLI    ║\n"
        "  ╚══════════════════════════════════════════════════════╝"
        f"{RESET}"
    )


def ok(msg: str) -> None:
    print(f"  {GREEN}[✔ OK]{RESET} {msg}")


def warn(msg: str) -> None:
    print(f"  {AMBER}[WARN]{RESET} {msg}")


def fail(msg: str) -> None:
    print(f"  {RED}[✖ FAIL]{RESET} {msg}")


def spin(msg: str) -> None:
    print(f"  {CYAN}[▶]{RESET} {msg}")


def prompt_secret(label: str = "Secret: ") -> str:
    return getpass.getpass(label)

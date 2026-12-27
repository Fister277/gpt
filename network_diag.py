from __future__ import annotations

import ctypes
import locale
import re
import socket
import subprocess
from statistics import mean
from typing import Any


def _decode_ping_output(raw: bytes) -> str:
    """Decode Windows ping output using UTF-8, OEM and ANSI code pages."""
    codepages: list[int] = []
    if hasattr(ctypes, "windll"):
        try:
            codepages.append(int(ctypes.windll.kernel32.GetOEMCP()))
            codepages.append(int(ctypes.windll.kernel32.GetACP()))
        except Exception:
            pass
    encodings = ["utf-8"]
    encodings.extend(f"cp{cp}" for cp in codepages if cp)
    try:
        encodings.append(locale.getpreferredencoding(False))
    except Exception:
        pass
    encodings.extend(["cp866", "cp1251", "cp437"])
    tried: set[str] = set()
    best = ""
    for encoding in encodings:
        if not encoding or encoding.lower() in tried:
            continue
        tried.add(encoding.lower())
        try:
            decoded = raw.decode(encoding, errors="strict")
        except (UnicodeDecodeError, LookupError):
            continue
        if len(_TIME_RE.findall(decoded)) or _SUMMARY_RE.search(decoded):
            return decoded
        if not best:
            best = decoded
    if best:
        return best
    return raw.decode("utf-8", errors="replace")


_TIME_RE = re.compile(
    r"(?:\btime\b|время)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс|msec|мсек)?",
    re.IGNORECASE,
)
_SUMMARY_RE = re.compile(
    r"(?:\bSent\s*=\s*\d+.*\bReceived\s*=\s*\d+|"
    r"отправлено\s*=\s*\d+.*получено\s*=\s*\d+)",
    re.IGNORECASE | re.DOTALL,
)
_SENT_RE = re.compile(r"(?:\bSent|отправлено)\s*=\s*(\d+)", re.IGNORECASE)
_RECEIVED_RE = re.compile(r"(?:\bReceived|получено)\s*=\s*(\d+)", re.IGNORECASE)
_LOST_RE = re.compile(r"(?:\bLost|потеряно)\s*=\s*(\d+)", re.IGNORECASE)
_LOSS_PERCENT_RE = re.compile(r"\((\d+(?:[.,]\d+)?)\s*%\s*(?:loss|потерь|потери)\)", re.IGNORECASE)
_AVG_RE = re.compile(r"(?:\bAverage|Среднее)\s*=\s*(\d+(?:[.,]\d+)?)", re.IGNORECASE)
_MIN_RE = re.compile(r"(?:\bMinimum|Минимальное)\s*=\s*(\d+(?:[.,]\d+)?)", re.IGNORECASE)
_MAX_RE = re.compile(r"(?:\bMaximum|Максимальное)\s*=\s*(\d+(?:[.,]\d+)?)", re.IGNORECASE)


def _number(value: str) -> float:
    return float(value.replace(",", "."))


def parse_ping_output(output: str, sent_default: int = 10) -> dict[str, Any]:
    """Parse English and Russian Windows ping output without inventing loss data."""
    times: list[float] = []
    less_than_one = False
    for operator, value in _TIME_RE.findall(output or ""):
        number = _number(value)
        if operator == "<":
            less_than_one = True
            number = number / 2 if number > 0 else 0.5
        times.append(number)

    sent_match = _SENT_RE.search(output or "")
    received_match = _RECEIVED_RE.search(output or "")
    lost_match = _LOST_RE.search(output or "")
    percent_match = _LOSS_PERCENT_RE.search(output or "")
    sent = int(sent_match.group(1)) if sent_match else sent_default
    received = int(received_match.group(1)) if received_match else len(times)

    loss: float | None = None
    if percent_match:
        loss = _number(percent_match.group(1))
    elif lost_match and sent > 0:
        loss = 100.0 * int(lost_match.group(1)) / sent
    elif sent > 0 and (times or received_match):
        loss = max(0.0, 100.0 * (sent - received) / sent)

    avg = mean(times) if times else None
    min_value = min(times) if times else None
    max_value = max(times) if times else None

    # Fall back to the localized summary if per-packet response lines are absent.
    if avg is None:
        match = _AVG_RE.search(output or "")
        if match:
            avg = _number(match.group(1))
    if min_value is None:
        match = _MIN_RE.search(output or "")
        if match:
            min_value = _number(match.group(1))
    if max_value is None:
        match = _MAX_RE.search(output or "")
        if match:
            max_value = _number(match.group(1))

    if avg is not None:
        jitter = round((max_value or avg) - (min_value or avg), 1)
        note = "ICMP-ответы получены"
        if less_than_one:
            note += "; значения <1 мс приблизительно учтены как 0,5 мс"
    elif loss is not None and loss >= 100:
        jitter = None
        note = "ICMP-ответов нет; это не доказывает блокировку или отказ игрового сервера"
    elif loss is not None:
        jitter = None
        note = "Статистика потерь получена, но время ответа не распознано"
    else:
        jitter = None
        note = "Не удалось распознать вывод ping; потери неизвестны (не 100%)"

    return {
        "avg": round(avg, 1) if avg is not None else None,
        "min": round(min_value, 1) if min_value is not None else None,
        "max": round(max_value, 1) if max_value is not None else None,
        "jitter": jitter,
        "loss": round(loss, 1) if loss is not None else None,
        "sent": sent,
        "received": received,
        "note": note,
    }


def resolve_host(host: str, timeout: float = 5.0) -> dict[str, Any]:
    """Resolve a host using the system resolver and return distinct IP addresses."""
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses = sorted({item[4][0] for item in records})
        if not addresses:
            return {"ok": False, "addresses": [], "note": "DNS не вернул адреса"}
        return {"ok": True, "addresses": addresses, "note": "DNS OK"}
    except (OSError, socket.gaierror) as exc:
        return {"ok": False, "addresses": [], "note": f"DNS: {exc}"}
    finally:
        socket.setdefaulttimeout(old_timeout)


def tcp_probe(host: str, port: int = 443, timeout: float = 4.0) -> dict[str, Any]:
    """Check TCP reachability only; it does not imply game UDP reachability."""
    resolved = resolve_host(host, timeout=timeout)
    if not resolved["ok"]:
        return {"ok": False, "note": resolved["note"], "addresses": []}
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"ok": True, "note": f"TCP/{port} доступен", "addresses": resolved["addresses"]}
    except OSError as exc:
        return {"ok": False, "note": f"TCP/{port}: {exc}", "addresses": resolved["addresses"]}


def ping_host(host: str, count: int = 10, timeout_ms: int = 1000) -> dict[str, Any]:
    """Resolve first, run Windows ping, then parse both English and Russian output."""
    dns = resolve_host(host)
    base = {
        "dns_ok": dns["ok"],
        "addresses": dns["addresses"],
        "dns_note": dns["note"],
    }
    if not dns["ok"]:
        return {
            **base, "avg": None, "min": None, "max": None, "jitter": None,
            "loss": None, "sent": count, "received": 0,
            "note": "DNS не разрешил адрес; ping не запускался",
        }
    try:
        completed = subprocess.run(
            ["ping", "-n", str(count), "-w", str(timeout_ms), host],
            capture_output=True,
            text=False,
            timeout=max(8, count * timeout_ms / 1000 + 4),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=False,
        )
        output = _decode_ping_output((completed.stdout or b"") + b"\n" + (completed.stderr or b""))
        parsed = parse_ping_output(output, sent_default=count)
        if completed.returncode != 0 and parsed["avg"] is None and parsed["loss"] is None:
            parsed["note"] = f"ping завершился с кодом {completed.returncode}; ответ не распознан"
        return {**base, **parsed}
    except subprocess.TimeoutExpired:
        return {
            **base, "avg": None, "min": None, "max": None, "jitter": None,
            "loss": None, "sent": count, "received": 0,
            "note": "Тест ping превысил допустимое время; потери неизвестны",
        }
    except OSError as exc:
        return {
            **base, "avg": None, "min": None, "max": None, "jitter": None,
            "loss": None, "sent": count, "received": 0,
            "note": f"Не удалось запустить ping: {exc}",
        }

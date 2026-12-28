"""Measures internet speed against Cloudflare's public speed test servers, and keeps a history
of results. No Qt code in here.

How it works: latency is the time for a tiny request to get an answer. Download opens several
connections at once and reads data as fast as it can. Upload does the same in the other direction.
The first moments of each transfer are ignored, because connections start slowly (TCP slow start)."""

import http.client
import json
import os
import socket
import ssl
import statistics
import threading
import time
import urllib.parse
from collections import deque
from datetime import datetime
from pathlib import Path

from . import APP_NAME, __version__
from .formatting import format_rate

BASE_URL = "https://speed.cloudflare.com"
PHASE_SECONDS = 8.0           # how long the download and the upload each run
WARMUP_SECONDS = 1.5          # ignored at the start of each transfer
SAMPLE_SECONDS = 0.25         # how often the live speed is reported
STREAMS = 4                   # connections used at the same time
MAX_PHASE_BYTES = 250_000_000  # stop early on very fast connections, to limit how much data is used
PING_SAMPLES = 10
TIMEOUT = 6                   # seconds to wait on a silent connection
CHUNK = 64 * 1024
DOWNLOAD_REQUEST_BYTES = 25_000_000
UPLOAD_REQUEST_BYTES = 4_000_000
MAX_HISTORY = 200

_HEADERS = {"User-Agent": "%s/%s" % (APP_NAME, __version__)}
_BLOCK = os.urandom(CHUNK)  # data to upload; random, so it cannot be squashed by compression


class SpeedTestError(Exception):
    """The test could not finish. The message is written to be shown to the person."""


class SpeedTestCancelled(Exception):
    """The person pressed Cancel."""


def _friendly(error):
    """Turn a network error into a message a person can act on."""
    if isinstance(error, SpeedTestError):
        return error
    if isinstance(error, socket.gaierror):
        return SpeedTestError("Could not find the speed test server. Check that you are online.")
    if isinstance(error, ssl.SSLError):
        return SpeedTestError("A secure connection to the speed test server could not be made.")
    if isinstance(error, TimeoutError):
        return SpeedTestError("The speed test server took too long to answer.")
    if isinstance(error, http.client.HTTPException):
        return SpeedTestError("The speed test server sent an unexpected reply.")
    return SpeedTestError("Could not connect to the speed test server (%s)." % (error.strerror or error))


def _connect(parts):
    if parts.scheme == "https":
        return http.client.HTTPSConnection(parts.hostname, parts.port, timeout=TIMEOUT)
    return http.client.HTTPConnection(parts.hostname, parts.port, timeout=TIMEOUT)


def _check(response):
    if response.status not in (200, 201, 204):
        raise SpeedTestError("The speed test server answered with an error (%d)." % response.status)


def _server_name(response, parts):
    place = response.getheader("cf-meta-city") or response.getheader("cf-meta-colo")
    if place:
        return "Cloudflare, %s" % place
    return "Cloudflare" if parts.hostname.endswith("cloudflare.com") else parts.hostname


def measure_latency(parts, cancel, on_event, samples=PING_SAMPLES):
    """Returns (ping in ms, jitter in ms, server name). Ping is the median; jitter is how much it varies."""
    connection = _connect(parts)
    times = []
    server = parts.hostname
    try:
        for index in range(samples + 1):
            if cancel.is_set():
                raise SpeedTestCancelled()
            started = time.perf_counter()
            connection.request("GET", "/__down?bytes=0", headers=_HEADERS)
            response = connection.getresponse()
            response.read()
            elapsed = (time.perf_counter() - started) * 1000
            _check(response)
            if index == 0:
                server = _server_name(response, parts)  # the first request also sets up the connection, so it is not timed
                continue
            times.append(elapsed)
            on_event("ping", elapsed, index / samples)
    finally:
        connection.close()
    jitter = statistics.fmean(abs(a - b) for a, b in zip(times, times[1:])) if len(times) > 1 else 0.0
    return statistics.median(times), jitter, server


class _Counter:
    def __init__(self):
        self.total = 0
        self._lock = threading.Lock()

    def add(self, amount):
        with self._lock:
            self.total += amount


def _download_worker(parts, counter, stop, errors):
    connection = None
    try:
        connection = _connect(parts)
        while not stop.is_set():
            connection.request("GET", "/__down?bytes=%d" % DOWNLOAD_REQUEST_BYTES, headers=_HEADERS)
            response = connection.getresponse()
            _check(response)
            while not stop.is_set():
                data = response.read(CHUNK)
                if not data:
                    break
                counter.add(len(data))
    except (OSError, http.client.HTTPException, SpeedTestError) as error:
        if not stop.is_set():
            errors.append(error)
    finally:
        if connection is not None:
            connection.close()


def _upload_worker(parts, counter, stop, errors):
    connection = None
    try:
        connection = _connect(parts)
        while not stop.is_set():
            connection.putrequest("POST", "/__up")
            connection.putheader("Content-Length", str(UPLOAD_REQUEST_BYTES))
            connection.putheader("Content-Type", "application/octet-stream")
            connection.putheader("User-Agent", _HEADERS["User-Agent"])
            connection.endheaders()
            sent = 0
            while sent < UPLOAD_REQUEST_BYTES and not stop.is_set():
                size = min(CHUNK, UPLOAD_REQUEST_BYTES - sent)
                connection.send(_BLOCK if size == CHUNK else _BLOCK[:size])
                sent += size
                counter.add(size)
            if sent < UPLOAD_REQUEST_BYTES:
                break  # stopped part-way through a request
            response = connection.getresponse()
            response.read()
            _check(response)
    except (OSError, http.client.HTTPException, SpeedTestError) as error:
        if not stop.is_set():
            errors.append(error)
    finally:
        if connection is not None:
            connection.close()


def _measure(worker, parts, seconds, cancel, on_event, phase):
    """Run one transfer phase. Returns the speed in bytes per second."""
    counter = _Counter()
    stop = threading.Event()
    errors = []
    threads = [threading.Thread(target=worker, args=(parts, counter, stop, errors), daemon=True)
               for _ in range(STREAMS)]
    warmup = min(WARMUP_SECONDS, seconds * 0.25)
    recent = deque([(0.0, 0)], maxlen=5)  # about one second of (time, bytes) readings, to smooth the live number
    mark = None                           # (time, bytes) when the warm-up ended
    elapsed = 0.0
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    try:
        while True:
            time.sleep(SAMPLE_SECONDS)
            if cancel.is_set():
                raise SpeedTestCancelled()
            elapsed = time.perf_counter() - started
            total = counter.total
            recent.append((elapsed, total))
            earlier_time, earlier_bytes = recent[0]
            if elapsed > earlier_time:
                on_event(phase, (total - earlier_bytes) / (elapsed - earlier_time), min(elapsed / seconds, 1.0))
            if mark is None and elapsed >= warmup:
                mark = (elapsed, total)
            if elapsed >= seconds or total >= MAX_PHASE_BYTES or not any(t.is_alive() for t in threads):
                break
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=1.0)

    total = counter.total
    if total == 0:
        raise _friendly(errors[0]) if errors else SpeedTestError("No data was transferred.")
    if mark and elapsed - mark[0] >= 0.5:
        return (total - mark[1]) / (elapsed - mark[0])
    return total / elapsed


def run_test(on_event, cancel, base_url=BASE_URL, seconds=PHASE_SECONDS):
    """Run the whole test. on_event(phase, value, fraction) is called as it goes, with phase one of
    "ping", "download", "download_done", "upload", "upload_done". Speeds are in bytes per second.

    Returns a result dict. Raises SpeedTestCancelled or SpeedTestError."""
    parts = urllib.parse.urlsplit(base_url)
    try:
        ping, jitter, server = measure_latency(parts, cancel, on_event)
        download = _measure(_download_worker, parts, seconds, cancel, on_event, "download")
        on_event("download_done", download, 1.0)
        upload = _measure(_upload_worker, parts, seconds, cancel, on_event, "upload")
        on_event("upload_done", upload, 1.0)
    except (OSError, http.client.HTTPException) as error:
        raise _friendly(error) from error
    return {
        "time": datetime.now().isoformat(),
        "ping_ms": round(ping, 1),
        "jitter_ms": round(jitter, 1),
        "download": download,
        "upload": upload,
        "server": server,
    }


# ---- History: a small JSON file in your user data folder ----

def history_path():
    base = os.environ.get("APPDATA")
    folder = Path(base) / APP_NAME if base else Path.home() / ".tracewire"
    return folder / "speedtests.json"


def load_history(path=None):
    """All saved results, oldest first. A missing or damaged file gives an empty list."""
    try:
        with open(path or history_path(), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def save_result(result, path=None):
    """Add a result to the history file (keeping the newest MAX_HISTORY). Raises OSError if it cannot write."""
    path = Path(path or history_path())
    history = (load_history(path) + [result])[-MAX_HISTORY:]
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(history, handle, indent=1)
    os.replace(temporary, path)  # replace in one step, so a crash never leaves half a file


def clear_history(path=None):
    try:
        Path(path or history_path()).unlink()
    except FileNotFoundError:
        pass


def _speed_text(bytes_per_second):
    number, unit = format_rate(bytes_per_second)
    return "%s %s" % (number, unit)


def history_rows(history):
    """Turn saved results into table rows (see RowTableModel for the row format). Damaged entries are skipped."""
    rows = []
    for item in history:
        try:
            moment = datetime.fromisoformat(item["time"])
            download, upload = float(item["download"]), float(item["upload"])
            ping, jitter = float(item["ping_ms"]), float(item["jitter_ms"])
            server = str(item.get("server", ""))
        except (KeyError, TypeError, ValueError):
            continue
        rows.append({
            "key": item["time"],
            "cells": [moment.strftime("%d %b %H:%M"), _speed_text(download), _speed_text(upload),
                      "%.0f ms" % ping, "%.1f ms" % jitter, server],
            "sort": [int(moment.timestamp()), int(download), int(upload), int(ping * 10), int(jitter * 10),
                     server.lower()],
        })
    return rows
"""Live network speed sampling. Works without administrator rights."""

import time

import psutil


def _is_loopback(name):
    lowered = name.lower()
    return lowered == "lo" or lowered.startswith("loopback")


class RateSampler:
    """Call sample() about once a second to get speeds. Running totals are kept since start-up."""

    def __init__(self):
        self._last_time = None
        self._last_recv = 0
        self._last_sent = 0
        self.total_down = 0
        self.total_up = 0

    @staticmethod
    def _read_counters():
        received = 0
        sent = 0
        for name, counters in psutil.net_io_counters(pernic=True).items():
            if _is_loopback(name):
                continue
            received += counters.bytes_recv
            sent += counters.bytes_sent
        return received, sent

    def sample(self):
        """Return (download, upload) in bytes per second. The very first call returns (0.0, 0.0)."""
        now = time.monotonic()
        received, sent = self._read_counters()

        if self._last_time is None:
            down = 0.0
            up = 0.0
        else:
            elapsed = max(now - self._last_time, 0.001)
            new_received = max(0, received - self._last_recv)
            new_sent = max(0, sent - self._last_sent)
            self.total_down += new_received
            self.total_up += new_sent
            down = new_received / elapsed
            up = new_sent / elapsed

        self._last_time = now
        self._last_recv = received
        self._last_sent = sent
        return down, up
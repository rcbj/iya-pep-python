# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""central mode's Permit cache: a bounded least-recently-used map.

Every operation holds one lock. get and put are O(1): an OrderedDict keeps
the recency order, a hit moves its entry to the most-recently-used end, and
an insert over the cap evicts from the least-recently-used end.

A Permit's life runs from when it was put; a hit does not extend it. An
expired Permit is dropped when it is read, and by sweep(), which the PEP's
worker calls on its tick and put() calls at most once per lifetime.

clear() starts a new generation. A caller reads generation() before it asks
the service and hands it to put(); a Permit asked for before a clear is not
cached when its answer arrives after it, so no Permit outlives a policy
change or an outage.
"""

from __future__ import annotations

import threading
from collections import OrderedDict

from iya_pep.decision import Decision


class PermitCache:
    def __init__(self, max_entries, ttl_ms) -> None:
        """max_entries and ttl_ms are numbers or callables returning one; the
        PEP passes callables reading its configuration, so they are read on
        every operation."""
        self._max_of = max_entries if callable(max_entries) else (lambda: max_entries)
        self._ttl_of = ttl_ms if callable(ttl_ms) else (lambda: ttl_ms)
        self._lock = threading.Lock()
        self._entries: "OrderedDict[str, tuple[int, Decision]]" = OrderedDict()
        self._generation = 0
        self._last_sweep = 0

    def generation(self) -> int:
        with self._lock:
            return self._generation

    def get(self, key: str, now_ns: int) -> Decision | None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            at, decision = entry
            if now_ns - at >= self._ttl_ns():
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
            return decision.copy()

    def put(self, key: str, generation: int, decision: Decision, now_ns: int) -> bool:
        """Caches decision unless the cache was cleared since generation was read."""
        with self._lock:
            if generation != self._generation:
                return False
            if now_ns - self._last_sweep >= self._ttl_ns():
                self._sweep_locked(now_ns)
            self._entries[key] = (now_ns, decision.copy())
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries():
                self._entries.popitem(last=False)
            return True

    def clear(self) -> None:
        with self._lock:
            self._generation += 1
            self._entries.clear()

    def sweep(self, now_ns: int) -> None:
        with self._lock:
            self._sweep_locked(now_ns)

    def keys(self) -> list[str]:
        """The keys from least to most recently used, for tests."""
        with self._lock:
            return list(self._entries.keys())

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def _ttl_ns(self) -> int:
        return max(0, int(self._ttl_of())) * 1_000_000

    def _max_entries(self) -> int:
        return max(1, int(self._max_of()))

    def _sweep_locked(self, now_ns: int) -> None:
        self._last_sweep = now_ns
        ttl = self._ttl_ns()
        expired = [key for key, (at, _) in self._entries.items() if now_ns - at >= ttl]
        for key in expired:
            del self._entries[key]

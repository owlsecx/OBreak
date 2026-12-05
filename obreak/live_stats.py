from __future__ import annotations

import threading
import time

from .app import C, color

class Stats:
    def __init__(self, total: int):
        self.total    = total
        self.tried    = 0
        self.found    = 0
        self.errors   = 0
        self.lockouts = 0
        self._lock    = threading.Lock()
        self._stop    = threading.Event()
        self._t0      = time.time()

    def inc(self, key: str, n: int = 1):
        with self._lock:
            if   key == "tried":    self.tried    += n
            elif key == "found":    self.found    += n
            elif key == "errors":   self.errors   += n
            elif key == "lockouts": self.lockouts += n

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "tried": self.tried,
                "found": self.found,
                "errors": self.errors,
                "lockouts": self.lockouts,
                "total": self.total,
            }

    def start(self) -> threading.Thread:
        t = threading.Thread(target=self._loop, daemon=True,
                             name="obreak-stats")
        t.start()
        return t

    def stop(self):
        self._stop.set()

    def _loop(self):
        BAR = 36
        while not self._stop.is_set():
            time.sleep(0.35)
            with self._lock:
                tried    = self.tried
                found    = self.found
                total    = self.total
                errors   = self.errors
                lockouts = self.lockouts

            pct    = tried / total * 100 if total else 0
            filled = int(pct / 100 * BAR)
            bar    = (color("█" * filled, C.CYAN) +
                      color("░" * (BAR - filled), C.DIM))

            elapsed = time.time() - self._t0
            if tried > 0 and elapsed > 0:
                rate  = tried / elapsed
                left  = (total - tried) / rate if rate > 0 else 0
                m, s  = divmod(int(left), 60)
                eta   = f"ETA {m:02d}:{s:02d}"
            else:
                eta = "ETA --:--"

            fc    = C.GREEN if found else C.DIM
            ec    = C.RED   if errors else C.DIM
            lc    = C.ORANGE if lockouts else C.DIM
            line  = (f"\r  [{bar}]"
                     f" {color(f'{pct:5.1f}%', C.YELLOW)}"
                     f"  {color(f'found={found}', fc)}"
                     f"  {color(f'err={errors}', ec)}"
                     f"  {color(f'waf={lockouts}', lc)}"
                     f"  {color(f'{tried}/{total}', C.DIM)}"
                     f"  {color(eta, C.DIM)}"
                     f"   ")
            print(line, end="", flush=True)

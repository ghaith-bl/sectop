"""Packets a counter has and the log does not (pure, no I/O).

A deny rule counts every packet and logs a few a minute (hostfw, harden-vmnet: 10 a minute
after a burst), so a VM that sends many at once hides what else it tries. For such a counter:
packets since sectop started minus its log lines. More packets than lines = hidden.

The counter is a sample of the net unit and a line takes a moment to arrive, so a sample is
compared with the lines that are here LAG seconds after it: never too few lines, and the sum
makes up for the ones that came too early. A count that stands still for QUIET seconds
settles the rest (a line from before the first sample).
"""

import collections

LAG = 5.0
QUIET = 30.0
MAX_SAMPLES = 60


class Count:
    def __init__(self, ts: float, pkts: int):
        self.first, self.changed = ts, ts
        self.base = self.last = self.seen = pkts       # last: sampled, seen: compared
        self.lines = self.told = 0
        self.samples = collections.deque(maxlen=MAX_SAMPLES)


class Hidden:
    def __init__(self):
        self.counts = {}

    def reset(self) -> None:
        """Lines may be missing (the journal follower was down): start again."""
        self.counts = {}

    def sample(self, name: str, ts: float, pkts: int) -> None:
        c = self.counts.get(name)
        if c is None or pkts < c.last:             # first one, or the table was loaded again
            self.counts[name] = Count(ts, pkts)
            return
        if not c.samples or ts > c.samples[-1][0]:
            c.samples.append((ts, pkts))
        c.last = pkts

    def line(self, name: str, ts: float) -> None:
        c = self.counts.get(name)
        if c is not None and ts > c.first - 1.0:
            c.lines += 1
            c.changed = max(c.changed, ts)

    def due(self, now: float) -> dict:
        """{counter: packets found hidden now}"""
        out = {}
        for name, c in self.counts.items():
            if not c.samples or now - c.samples[0][0] < LAG:
                continue
            while c.samples and now - c.samples[0][0] >= LAG:
                ts, pkts = c.samples.popleft()
                if pkts != c.seen:
                    c.changed, c.seen = max(c.changed, ts), pkts
            more = c.seen - c.base - c.lines
            if more > c.told:
                out[name], c.told = more - c.told, more
            elif now - c.changed > QUIET:
                c.told = more
        return out

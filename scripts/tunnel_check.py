"""The tunnelling rules on generated traffic (scripts/traffic.py): which tunnels are caught
and how fast, and what a normal day sets off.

    python -m scripts.tunnel_check

The detector looks at the last 10 minutes every minute and the last day every hour; this
slides the same windows over the generated rows.
"""

import bisect
import random
import time

from app.detect.tunnel import ONE_DAY, TEN_MINUTES, find, gather, load_never_flag
from scripts import traffic

STEP = 60.0


def windows(rows, limits, size, step, never):
    """(window end, flags) for each window that flags anything."""
    rows = sorted(rows)
    times = [r[0] for r in rows]
    end = times[0] + step if size > times[-1] - times[0] else times[0] + size
    while end <= times[-1] + step:
        lo, hi = bisect.bisect_left(times, end - size), bisect.bisect_left(times, end)
        flags = find(((c, n, q) for _, c, n, q in rows[lo:hi]), limits, never)
        if flags:
            yield end, flags
        end += step


def first_flag(rows, never):
    for end, flags in windows(rows, TEN_MINUTES, 600, STEP, never):
        return end - rows[0][0], sorted({f.rule for f in flags})
    return None, []


def day_rules(rows, never):
    return sorted({f.rule for f in find(((c, n, q) for _, c, n, q in rows), ONE_DAY, never)})


def main() -> None:
    never = load_never_flag()
    started = time.perf_counter()

    print("tunnels (each on its own):")
    tunnels = {
        "iodine, 20 q/s, 10 min": traffic.iodine(random.Random(1)),
        "dnscat2, 5 q/s, 10 min": traffic.dnscat2(random.Random(2)),
        "dns2tcp, 10 q/s, 10 min": traffic.dns2tcp(random.Random(3)),
        "iodine, 1 q/s, 10 min": traffic.iodine(random.Random(4), rate=1.0),
        "dnscat2, 1 q/10 s, 10 min": traffic.dnscat2(random.Random(5), rate=0.1),
    }
    for label, generated in tunnels.items():
        rows = list(generated)
        seconds, rules = first_flag(rows, never)
        when = f"after {seconds / 60:.0f} min" if seconds is not None else "not in 10 min"
        print(f"  {label:28} {len(rows):6} queries  {when:16} {', '.join(rules)}")

    print("slow ones, over a day:")
    slow = {f"leak, 1 q/{s} s": traffic.slow_leak(random.Random(s), every=s) for s in (10, 30, 60)}
    slow |= {f"beacon, TXT 1 q/{s} s": traffic.beacon(random.Random(s), every=s) for s in (60, 300)}
    for label, generated in slow.items():
        rows = list(generated)
        found = ", ".join(day_rules(rows, never)) or "nothing"
        print(f"  {label:28} {len(rows):6} queries  day window: {found}")

    print("a generated normal day, 8 devices:")
    day = list(traffic.normal_day(random.Random(9)))
    tens = list(windows(day, TEN_MINUTES, 600, 300.0, never))
    print(
        f"  {len(day):,} queries; 10-minute windows that flag: {len(tens)}; "
        f"day window: {', '.join(day_rules(day, never)) or 'nothing'}"
    )
    groups = gather(((c, n, q) for _, c, n, q in day), never)
    for key, limit in (
        ("names", ONE_DAY.names),
        ("long_names", ONE_DAY.long_names),
        ("data_queries", ONE_DAY.data_queries),
    ):
        (client, domain), stats = max(groups.items(), key=lambda g: g[1].numbers()[key])
        print(f"  most {key:13} in a day: {stats.numbers()[key]:5} ({domain}), limit {limit}")
    without = day_rules(day, frozenset())
    print(f"  without the never-flag list, the day window says: {', '.join(without) or 'nothing'}")
    print(f"({time.perf_counter() - started:.0f} s)")


if __name__ == "__main__":
    main()

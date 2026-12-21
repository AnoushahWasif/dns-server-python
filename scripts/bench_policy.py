"""What the policy check costs per query: handle() in a loop, no network.

Runs with and without the policy take turns, round after round, and the medians are
reported: on a laptop the CPU speed drifts during a run, so two separate runs (one before
the change, one after) differ by more than the thing being measured.

    python -m scripts.bench_policy
    python -m scripts.bench_policy --names 1000000 --rounds 21
"""

import argparse
import statistics
import time
import tracemalloc

from app.message import Header, Message, Question
from app.policy import Policy
from app.server import handle
from app.zone import parse

ZONE = parse(
    "$TTL 60\n@ IN SOA ns admin 1 60 60 60 60\nwww IN A 192.0.2.1\nads IN A 192.0.2.2\n",
    "home.test",
)
QUERIES = {
    "allowed": Message(Header(id=1, rd=True), [Question("www.home.test")]).to_bytes(),
    "blocked": Message(Header(id=1, rd=True), [Question("ads.home.test")]).to_bytes(),
}


def per_query(packet: bytes, count: int, policy: Policy | None) -> float:
    """Microseconds per query."""
    start = time.perf_counter()
    for _ in range(count):
        handle(packet, ZONE, policy=policy)
    return (time.perf_counter() - start) / count * 1e6


def build(names: int) -> tuple[Policy, int]:
    """A policy with `names` blocked names, and the bytes it holds."""
    tracemalloc.start()
    listed = frozenset(f"host{i}.site{i % 5000}.example" for i in range(names)) | {"ads.home.test"}
    rules = Policy({"bench": listed}, frozenset({"ok.example"}))
    del listed
    used = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()
    return rules, used


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--names", type=int, default=200_000)
    parser.add_argument("--rounds", type=int, default=15)
    parser.add_argument("--count", type=int, default=5_000, help="queries per timed run")
    args = parser.parse_args()
    rules, used = build(args.names)
    print(f"policy: {rules.blocked_count:,} names, {used / 2**20:.0f} MiB")
    times: dict[tuple[str, bool], list[float]] = {}
    for round_ in range(args.rounds):
        for label, packet in QUERIES.items():
            # which goes first swaps each round, so a CPU speeding up or slowing down
            # doesn't always favour the same side
            for with_policy in (False, True) if round_ % 2 else (True, False):
                took = per_query(packet, args.count, rules if with_policy else None)
                times.setdefault((label, with_policy), []).append(took)
    for label in QUERIES:
        without = statistics.median(times[label, False])
        with_ = statistics.median(times[label, True])
        print(
            f"{label} name: {without:.1f} us without the policy, {with_:.1f} us with it "
            f"({with_ - without:+.1f} us, {1e6 / without:,.0f} -> {1e6 / with_:,.0f} queries/s)"
        )


if __name__ == "__main__":
    main()

"""What the query log costs: writer speed, put() time, and answer latency with it on.

    python -m scripts.bench_querylog

Three servers run at once, with no log, a log, and a log whose writer is stuck (a dead
disk: every row dropped). Queries take turns between them, so the CPU drifting during the
run affects all three alike.
"""

import socket
import statistics
import tempfile
import threading
import time
from pathlib import Path

from app.main import serve
from app.message import Header, Message, Question
from app.querylog import Entry, QueryLog
from app.zone import parse

ZONE = parse("$TTL 60\n@ IN SOA ns admin 1 60 60 60 60\nwww IN A 192.0.2.1\n", "home.test")


class Stuck(QueryLog):
    def _write(self, batch):
        threading.Event().wait()


def entry(i: int) -> Entry:
    return Entry(time.time(), "192.168.1.20", f"host{i}.example.com", 1, 0, None, "udp")


def writer_speed(folder: Path, rows: int = 200_000) -> None:
    querylog = QueryLog(folder / "speed.db", max_queue=rows)
    start = time.perf_counter()
    for i in range(rows):
        querylog.put(entry(i))
    queued = time.perf_counter() - start
    querylog.close(wait=120)
    took = time.perf_counter() - start
    print(f"writer: {rows:,} rows in {took:.1f} s, {rows / took:,.0f} rows/s")
    print(f"put(), queue not full: {queued / rows * 1e6:.2f} us")
    stuck = Stuck(folder / "stuck.db", max_queue=10)
    for i in range(10):
        stuck.put(entry(i))
    start = time.perf_counter()
    for i in range(100_000):
        stuck.put(entry(i))
    print(f"put(), queue full (dropped): {(time.perf_counter() - start) / 100_000 * 1e6:.2f} us")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def latency(folder: Path, rounds: int = 3000) -> None:
    setups = {
        "no log": None,
        "log": QueryLog(folder / "log.db"),
        "log, writer stuck": Stuck(folder / "stuck2.db", max_queue=100),
    }
    ports = {}
    for label, querylog in setups.items():
        ports[label] = port = free_port()
        args = ("127.0.0.1", port, ZONE)
        kwargs = {"tcp": False, "querylog": querylog}
        threading.Thread(target=serve, args=args, kwargs=kwargs, daemon=True).start()
    time.sleep(0.5)
    packet = Message(Header(id=1), [Question("www.home.test")]).to_bytes()
    times: dict[str, list[float]] = {label: [] for label in setups}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        order = list(ports.items())
        for i in range(rounds):
            # who goes first rotates, so no setup always runs right after another
            for label, port in order[i % 3 :] + order[: i % 3]:
                start = time.perf_counter()
                client.sendto(packet, ("127.0.0.1", port))
                client.recvfrom(512)
                times[label].append((time.perf_counter() - start) * 1e6)
    for label, took in times.items():
        took.sort()
        p99 = took[int(len(took) * 0.99)]
        print(f"{label}: median {statistics.median(took):.0f} us, p99 {p99:.0f} us")
    stuck = setups["log, writer stuck"]
    print(f"stuck log dropped {stuck.dropped:,} of {rounds:,} rows")


def main() -> None:
    # the servers still hold their files open at the end; Windows won't delete those
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        writer_speed(Path(folder))
        latency(Path(folder))


if __name__ == "__main__":
    main()

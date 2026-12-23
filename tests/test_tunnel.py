import json
import random

import pytest

from app.detect.tunnel import (
    LONG,
    ONE_DAY,
    TEN_MINUTES,
    Limits,
    find,
    load_never_flag,
    split,
)
from scripts import traffic

LIMITS = Limits("t", "a test window", names=10, long_names=5, data_queries=5)
NEVER = frozenset({"sophosxl.net"})
DEVICE = "192.168.1.20"


def rows(names, qtype=1, client=DEVICE):
    return [(client, name, qtype) for name in names]


def distinct(n, domain="tunnel.example", length=8):
    return [f"{i:0{length}d}.{domain}" for i in range(n)]


def rules(flags):
    return sorted(f.rule for f in flags)


@pytest.mark.parametrize(
    ("name", "parts"),
    [
        ("abc.tunnel.example", ("abc", "tunnel.example")),
        ("A.B.Tunnel.Example.", ("a.b", "tunnel.example")),
        ("x.evil.co.uk", ("x", "evil.co.uk")),
        ("tunnel.example", None),  # nothing in front of the domain
        ("co.uk", None),
        ("printer.local", None),
        ("nas.lan", None),
        ("4.3.2.1.in-addr.arpa", None),
        ("router.home.arpa", None),
        ("localhost", None),
        (".", None),
        ("", None),
    ],
)
def test_split_finds_the_part_in_front_of_the_domain(name, parts):
    assert split(name) == parts


def test_many_different_names_under_one_domain_fire_at_the_limit():
    assert rules(find(rows(distinct(10)), LIMITS, NEVER)) == ["many_names/t"]
    assert find(rows(distinct(9)), LIMITS, NEVER) == []


def test_the_same_name_asked_again_and_again_is_not_many_names():
    assert find(rows(["www.tunnel.example"] * 1000), LIMITS, NEVER) == []


def test_long_names_fire_at_the_limit():
    long = distinct(5, length=LONG)
    assert rules(find(rows(long), LIMITS, NEVER)) == ["long_names/t"]
    assert find(rows(long[:4] + distinct(4, length=LONG - 1)), LIMITS, NEVER) == []


def test_data_record_types_fire_at_the_limit():
    assert rules(find(rows(distinct(5), qtype=16), LIMITS, NEVER)) == ["data_records/t"]
    assert rules(find(rows(distinct(5), qtype=10), LIMITS, NEVER)) == ["data_records/t"]
    assert find(rows(distinct(4), qtype=16), LIMITS, NEVER) == []
    assert find(rows(distinct(9), qtype=28), LIMITS, NEVER) == []  # AAAA carries nothing back


def test_devices_and_domains_are_counted_apart():
    split_up = rows(distinct(9), client="a") + rows(distinct(9), client="b")
    split_up += rows(distinct(9, domain="other.example"), client="a")
    assert find(split_up, LIMITS, NEVER) == []


def test_never_flag_domains_and_names_under_them_are_skipped():
    names = distinct(50, domain="sophosxl.net", length=LONG) + distinct(50, domain="3.sophosxl.net")
    assert find(rows(names, qtype=16), LIMITS, NEVER) == []


def test_a_flag_says_what_crossed_which_limit():
    [flag] = find(rows(distinct(12)), LIMITS, NEVER)
    assert flag.kind == "tunnel" and flag.client == DEVICE and flag.domain == "tunnel.example"
    assert "12 different names under tunnel.example in a test window (limit 10)" in flag.reason
    assert flag.details["names"] == 12 and flag.details["window"] == "a test window"
    json.dumps(flag.details)  # saved as JSON, so it must be plain JSON


def test_odd_names_dont_break_anything():
    odd = [
        "",
        ".",
        "..",
        "a..b.example",
        "-.example",
        "x" * 300 + ".example",
        "ü.example",
        "_dmarc",
    ]
    assert find(rows(odd * 3), LIMITS, NEVER) == []


def test_the_shipped_never_flag_list_loads(tmp_path):
    assert "sophosxl.net" in load_never_flag()
    path = tmp_path / "never.txt"
    path.write_text("# comment\n\nExample.COM   # why\n", encoding="utf-8")
    assert load_never_flag(path) == {"example.com"}


def window(generated):
    return [(c, n, q) for _, c, n, q in generated]


@pytest.mark.parametrize(
    "tunnel",
    [
        lambda: traffic.iodine(random.Random(1), rate=1.0, seconds=300),
        lambda: traffic.dnscat2(random.Random(2), rate=1.0, seconds=300),
        lambda: traffic.dns2tcp(random.Random(3), rate=1.0, seconds=300),
    ],
)
def test_generated_tunnels_are_caught_within_ten_minutes(tunnel):
    assert "long_names/10m" in rules(find(window(tunnel()), TEN_MINUTES, load_never_flag()))


def test_a_slow_leak_is_caught_over_a_day():
    timed = list(traffic.slow_leak(random.Random(4), every=30))
    assert rules(find(window(timed), ONE_DAY, load_never_flag())) == ["many_names/1d"]
    first_ten_minutes = window(r for r in timed if r[0] < 600)
    assert find(first_ten_minutes, TEN_MINUTES, load_never_flag()) == []  # too slow for that


def test_a_beacon_asking_for_txt_is_caught_over_a_day():
    beacon = window(traffic.beacon(random.Random(5), every=300))
    assert rules(find(beacon, ONE_DAY, load_never_flag())) == ["data_records/1d"]


def test_a_generated_normal_day_sets_nothing_off():
    day = window(traffic.normal_day(random.Random(6), devices=2, lookups=3000))
    assert find(day, ONE_DAY, load_never_flag()) == []
    assert find(day[:2000], TEN_MINUTES, load_never_flag()) == []

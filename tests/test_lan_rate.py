"""The owner's own devices (allowed and private) aren't rate limited by default."""

import ipaddress

import pytest

from app.main import main, serve
from app.message import Message
from app.ratelimit import RateLimiter
from app.server import own_device
from tests.test_server import QUERY, ZONE, RecordingSocket

HOME = (ipaddress.ip_network("192.168.1.0/24"),)


@pytest.mark.parametrize(
    ("client", "networks", "own"),
    [
        ("192.168.1.20", HOME, True),
        ("127.0.0.1", (ipaddress.ip_network("127.0.0.0/8"),), True),
        ("fd00::20", (ipaddress.ip_network("fd00::/8"),), True),
        ("10.0.0.5", HOME, False),  # private, but not on an allowed network
        ("203.0.113.9", (ipaddress.ip_network("0.0.0.0/0"),), False),  # allowed, not private
        ("8.8.8.8", (ipaddress.ip_network("8.8.8.0/24"),), False),
        ("not an address", HOME, False),
    ],
)
def test_own_device_means_allowed_and_private(client, networks, own):
    assert own_device(client, networks) is own


def burst(monkeypatch, client, allow, **kwargs):
    fake = RecordingSocket()
    fake.incoming = [(QUERY, (client, 53))] * 5
    monkeypatch.setattr("app.main.socket.socket", lambda *a: fake)
    limiter = RateLimiter(rate=0.001, burst=1, slip=0)  # one answer, then silence
    with pytest.raises(KeyboardInterrupt):
        serve("0.0.0.0", 2053, ZONE, tcp=False, workers=2, allow=allow, limiter=limiter, **kwargs)  # noqa: S104
    return [Message.parse(data) for data in fake.calls]


def test_a_home_device_gets_every_answer_in_a_burst(monkeypatch):
    assert len(burst(monkeypatch, "192.168.1.20", HOME)) == 5


def test_limit_allowed_limits_home_devices_too(monkeypatch):
    assert len(burst(monkeypatch, "192.168.1.20", HOME, limit_allowed=True)) == 1


def test_an_allowed_public_address_is_still_limited(monkeypatch):
    everyone = (ipaddress.ip_network("0.0.0.0/0"),)
    assert len(burst(monkeypatch, "203.0.113.9", everyone)) == 1


def test_a_private_address_outside_the_allowed_networks_is_still_limited(monkeypatch):
    assert len(burst(monkeypatch, "10.0.0.5", HOME)) == 1


def test_the_flag_reaches_serve(monkeypatch):
    seen = {}
    monkeypatch.setattr("app.main.serve", lambda *a, **kw: seen.update(kw))
    main([])
    assert seen["limit_allowed"] is False
    main(["--limit-allowed"])
    assert seen["limit_allowed"] is True

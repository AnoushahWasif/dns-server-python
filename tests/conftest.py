import signal

import pytest

from tests.fakes import FakeUpstream


@pytest.fixture
def upstreams():
    made = []

    def make(reply, **kwargs):
        made.append(FakeUpstream(reply, **kwargs))
        return made[-1]

    yield make
    for upstream in made:
        upstream.close()


@pytest.fixture(autouse=True)
def keep_sigterm():
    """main() installs a SIGTERM handler; don't leave it on the test process."""
    before = signal.getsignal(signal.SIGTERM)
    yield
    signal.signal(signal.SIGTERM, before)

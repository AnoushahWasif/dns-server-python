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

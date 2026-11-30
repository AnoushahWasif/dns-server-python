import pytest

from tests.fakes import FakeUpstream


@pytest.fixture
def upstreams():
    made = []

    def make(reply):
        made.append(FakeUpstream(reply))
        return made[-1]

    yield make
    for upstream in made:
        upstream.close()

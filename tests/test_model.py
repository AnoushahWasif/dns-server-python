import json
import math

import pytest

from app.detect.features import FEATURES, bigram_table
from app.detect.model import FORMAT, ModelError, load, parse

N = len(FEATURES)


def model_data(**changes):
    """A small hand-made model: flags long, digit-heavy, unlikely-looking labels."""
    weights = [0.0] * N
    weights[FEATURES.index("digits")] = 2.0
    weights[FEATURES.index("bigram")] = -2.0
    data = {
        "format": FORMAT,
        "features": list(FEATURES),
        "weights": weights,
        "bias": 0.0,
        "means": [0.0] * N,
        "scales": [1.0] * N,
        "bigrams": bigram_table(["google", "facebook", "wikipedia", "weather", "amazon"]),
        "threshold": 0.9,
        "trained": {"benign": "test"},
    }
    data.update(changes)
    return data


def test_a_model_scores_names_between_0_and_1():
    model = parse(model_data())
    for name in ["weather.com", "xjw3kq9vbn2p.net", "a.b.c.example.co.uk"]:
        assert 0 <= model.score(name) <= 1


def test_random_looking_names_score_higher_than_words():
    model = parse(model_data())
    assert model.score("x8q2j9w4k1.net") > model.score("weather.com")


def test_a_public_suffix_has_no_score():
    model = parse(model_data())
    assert model.score("co.uk") is None and not model.flags("co.uk")


def test_flags_uses_the_threshold():
    model = parse(model_data(threshold=0.5))
    name = "x8q2j9w4k1.net"
    assert model.flags(name) == (model.score(name) >= 0.5)


def test_huge_weights_dont_overflow():
    weights = [1e6] * N
    assert math.isfinite(parse(model_data(weights=weights)).score("x8q2j9w4k1.net"))


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"format": 2}, "format 2"),
        ({"features": ["length"]}, "feature list"),
        ({"weights": [1.0]}, "weights should be a list of 10"),
        ({"weights": [float("nan")] * N}, "finite number"),
        ({"weights": [True] * N}, "finite number"),
        ({"weights": ["1"] * N}, "finite number"),
        ({"scales": [0.0] * N}, "above zero"),
        ({"bigrams": {"ab": -1.0}}, "bigram table"),
        ({"threshold": 1.0}, "between 0 and 1"),
        ({"bias": None}, "finite number"),
    ],
)
def test_a_model_that_doesnt_check_out_is_refused(changes, said):
    with pytest.raises(ModelError, match=said):
        parse(model_data(**changes))


def test_a_file_that_isnt_json_is_refused(tmp_path):
    path = tmp_path / "model.json"
    path.write_bytes(b"\x80\x04\x95 a pickle, say")
    with pytest.raises(ModelError, match="can't read"):
        load(path)


def test_a_model_round_trips_through_a_file(tmp_path):
    path = tmp_path / "model.json"
    path.write_text(json.dumps(model_data()))
    assert load(path).threshold == 0.9


def test_not_an_object_is_refused():
    with pytest.raises(ModelError, match="not a JSON object"):
        parse([1, 2, 3])

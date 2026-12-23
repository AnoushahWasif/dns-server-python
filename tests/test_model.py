import json
import math

import pytest

from app.detect.features import FEATURES, bigram_table
from app.detect.model import FORMAT, MAX_NODES, MAX_TREES, ModelError, load, parse

DIGITS = FEATURES.index("digits")
BIGRAM = FEATURES.index("bigram")


def stump(feature, threshold, low, high):
    """One split: `low` if the feature is <= threshold, else `high`."""
    return {
        "feature": [feature, -2, -2],
        "threshold": [threshold, -2.0, -2.0],
        "left": [1, -1, -1],
        "right": [2, -1, -1],
        "value": [0.0, low, high],
    }


def model_data(**changes):
    """A small hand-made model: digits push the score up, likely-looking letter pairs down."""
    data = {
        "format": FORMAT,
        "features": list(FEATURES),
        "start": 0.0,
        "rate": 1.0,
        "trees": [stump(DIGITS, 0.1, -1.0, 2.0), stump(BIGRAM, -2.0, 2.0, -2.0)],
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


def test_the_score_is_the_sigmoid_of_start_plus_scaled_trees():
    model = parse(model_data(start=0.5, rate=0.1, trees=[stump(DIGITS, 0.1, -1.0, 2.0)]))
    assert model.score("x8q2j9w4k1.net") == pytest.approx(1 / (1 + math.exp(-(0.5 + 0.2))))
    assert model.score("weather.com") == pytest.approx(1 / (1 + math.exp(-(0.5 - 0.1))))


def test_a_public_suffix_has_no_score():
    model = parse(model_data())
    assert model.score("co.uk") is None and not model.flags("co.uk")


def test_internationalised_names_are_not_scored():
    model = parse(model_data())
    assert model.score("xn--80ak6aa92e.com") is None and not model.flags("xn--80ak6aa92e.com")


def test_flags_uses_the_threshold():
    model = parse(model_data(threshold=0.5))
    name = "x8q2j9w4k1.net"
    assert model.flags(name) == (model.score(name) >= 0.5)


def test_huge_leaf_values_dont_overflow():
    model = parse(model_data(trees=[stump(DIGITS, 0.1, -1e300, 1e300)]))
    assert model.score("x8q2j9w4k1.net") == 1.0
    assert model.score("weather.com") == pytest.approx(0.0)


def bad_tree(**columns):
    return {"trees": [{**stump(DIGITS, 0.1, -1.0, 2.0), **columns}]}


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"format": 1}, "format 1"),
        ({"features": ["length"]}, "feature list"),
        ({"trees": []}, "trees should be a list"),
        ({"trees": [stump(DIGITS, 0.1, 0.0, 1.0)] * (MAX_TREES + 1)}, "trees should be a list"),
        ({"trees": ["not a tree"]}, "isn't an object"),
        (bad_tree(value=None), "no list called value"),
        (bad_tree(value=[0.0, 1.0]), "different lengths"),
        (bad_tree(threshold=[float("nan"), 0.0, 0.0]), "finite number"),
        (bad_tree(value=[True, 0.0, 0.0]), "finite number"),
        (bad_tree(left=[1.0, -1, -1]), "whole number"),
        (bad_tree(right=[2, 0, -1]), "one child"),
        (bad_tree(left=[0, -1, -1]), "points somewhere"),  # its own child: scoring would loop
        (bad_tree(right=[3, -1, -1]), "points somewhere"),
        (bad_tree(feature=[len(FEATURES), -2, -2]), "unknown feature"),
        ({"bigrams": {"ab": -1.0}}, "bigram table"),
        ({"threshold": 1.0}, "between 0 and 1"),
        ({"start": None}, "finite number"),
        ({"rate": "0.1"}, "finite number"),
    ],
)
def test_a_model_that_doesnt_check_out_is_refused(changes, said):
    with pytest.raises(ModelError, match=said):
        parse(model_data(**changes))


def test_a_tree_with_too_many_nodes_is_refused():
    n = MAX_NODES + 1
    tree = {
        "feature": [-2] * n,
        "threshold": [0.0] * n,
        "left": [-1] * n,
        "right": [-1] * n,
        "value": [0.0] * n,
    }
    with pytest.raises(ModelError, match="too many nodes"):
        parse(model_data(trees=[tree]))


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


def test_the_shipped_model_loads_and_tells_a_dga_name_from_a_word():
    model = load()
    assert model.trained["false_alarm_budget"] == 0.001
    assert model.flags("xjw3kq9vbn2p.com")
    assert not model.flags("weather.com")
    assert not model.flags("wikipedia.org")

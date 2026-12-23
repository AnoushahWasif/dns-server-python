import math

import pytest

from app.detect.features import (
    ALPHABET,
    END,
    FEATURES,
    START,
    bigram_score,
    bigram_table,
    entropy,
    features,
    longest_run,
    made_up_part,
)

TABLE = bigram_table(["google", "facebook", "wikipedia", "amazon", "youtube", "weather"])


def by_name(label):
    return dict(zip(FEATURES, features(label, TABLE), strict=True))


@pytest.mark.parametrize(
    ("name", "part"),
    [
        ("xjw3kq9vbn2p.com", "xjw3kq9vbn2p"),
        ("cdn.xjw3kq9vbn2p.co.uk", "xjw3kq9vbn2p"),
        ("www.example.com", "example"),
        ("com", None),
    ],
)
def test_the_made_up_part_is_left_of_the_public_suffix(name, part):
    assert made_up_part(name) == part


def test_entropy():
    assert entropy("aaaa") == 0
    assert entropy("ab") == 1
    assert entropy("abcd") == 2


def test_longest_run():
    assert longest_run("strengths", frozenset("bcdfghjklmnpqrstvwxyz")) == 5  # "ngths"


def test_the_features_of_a_plain_word():
    f = by_name("weather")
    assert f["length"] == 7 and f["digits"] == 0 and f["hyphens"] == 0
    assert f["vowels"] == pytest.approx(3 / 7)
    assert f["consonant_run"] == 2  # "th"
    assert f["hex"] == 0


def test_the_features_of_a_random_looking_label():
    f = by_name("xjw3kq9vbn2p")
    assert f["digits"] == pytest.approx(3 / 12)
    assert f["consonant_run"] == 3  # "xjw", "vbn"
    assert f["digit_run"] == 1
    assert f["unique"] == 1.0


def test_hex_labels_are_marked():
    assert by_name("deadbeef01")["hex"] == 1 and by_name("deadbeefz")["hex"] == 0


def test_labels_without_letters_have_no_vowel_share():
    assert by_name("1234")["vowels"] == 0


def test_an_empty_label_is_refused():
    with pytest.raises(ValueError):
        features("", TABLE)


def test_the_bigram_table_is_a_distribution_after_each_character():
    for a in START + ALPHABET:
        total = sum(10 ** TABLE[a + b] for b in ALPHABET + END)
        assert total == pytest.approx(1.0)


def test_normal_names_score_higher_than_random_ones():
    assert bigram_score("weather", TABLE) > bigram_score("xjw3kq9vbn2p", TABLE)


def test_characters_outside_the_alphabet_count_as_the_least_likely_pair():
    assert bigram_score("_", TABLE) == pytest.approx(min(TABLE.values()))


def test_every_feature_is_a_finite_number():
    for label in ["a", "-", "0", "xn--55qx5d", "a" * 63]:
        assert all(math.isfinite(v) for v in features(label, TABLE))


def test_passing_the_floor_gives_the_same_features():
    table = bigram_table(["google", "weather", "wikipedia"])
    floor = min(table.values())
    for label in ["xjw3kq9vbn2p", "weather", "under_score", "a"]:
        assert features(label, table, floor) == features(label, table)

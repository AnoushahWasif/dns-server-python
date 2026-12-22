import pytest

from app.policy import Block, LivePolicy, Policy, load_list, parse_list, suffixes, valid_name


def policy(blocked=(), allowed=(), source="local"):
    return Policy({source: frozenset(blocked)}, frozenset(allowed))


def test_a_list_skips_comments_and_blank_lines():
    listed = parse_list("# threats\n\nevil.example\n  bad.example  # seen 3 Dec\n")
    assert listed.names == {"evil.example", "bad.example"}
    assert listed.bad_lines == ()


def test_a_list_lower_cases_and_drops_the_trailing_dot():
    assert parse_list("Evil.EXAMPLE.\n").names == {"evil.example"}


@pytest.mark.parametrize(
    "line",
    [
        "*.evil.example",  # a wildcard: the parent already covers it, say so instead
        "http://evil.example/path",
        "0.0.0.0 evil.example",  # hosts format, not supported here
        "evil..example",
        "-evil.example",
        "evil-.example",
        "ex\u00e4mple.com",  # needs the xn-- form
        "a" * 64 + ".example",
        ".".join(["a" * 63] * 4) + ".example",  # over 253 characters
    ],
)
def test_lines_that_arent_a_domain_are_skipped_and_counted(line):
    listed = parse_list(f"good.example\n{line}\n")
    assert listed.names == {"good.example"}
    assert listed.bad_lines == (2,)


def test_underscores_and_single_labels_are_names():
    assert valid_name("_dmarc.example") and valid_name("zip")


def test_a_file_must_be_utf8(tmp_path):
    path = tmp_path / "list.txt"
    path.write_bytes(b"evil.example\n\xff\xfe\n")
    with pytest.raises(UnicodeDecodeError):
        load_list(path)


def test_a_missing_file_raises(tmp_path):
    with pytest.raises(OSError):
        load_list(tmp_path / "nope.txt")


def test_suffixes_go_from_the_name_up():
    assert suffixes("a.b.example") == ["a.b.example", "b.example", "example"]


def test_a_listed_name_is_blocked_with_its_source():
    assert policy(["evil.example"]).check("evil.example") == Block("local", "evil.example")


def test_names_under_a_listed_name_are_blocked_too():
    assert policy(["evil.example"]).check("cdn.x.evil.example") == Block("local", "evil.example")


def test_a_parent_of_a_listed_name_is_not_blocked():
    assert policy(["cdn.evil.example"]).check("evil.example") is None


def test_a_name_that_only_ends_with_the_same_letters_is_not_blocked():
    assert policy(["evil.example"]).check("notevil.example") is None


def test_matching_ignores_case_and_the_trailing_dot():
    assert policy(["evil.example"]).check("CDN.Evil.Example.") is not None


def test_the_closest_entry_is_named():
    block = policy(["evil.example", "cdn.evil.example"]).check("a.cdn.evil.example")
    assert block == Block("local", "cdn.evil.example")


def test_an_allowed_name_wins_over_a_block():
    rules = policy(["evil.example"], ["evil.example"])
    assert rules.check("evil.example") is None


def test_an_allowed_parent_wins_over_a_blocked_child():
    rules = policy(["tracker.cdn.example"], ["cdn.example"])
    assert rules.check("tracker.cdn.example") is None


def test_an_allowed_child_leaves_the_rest_of_the_parent_blocked():
    rules = policy(["evil.example"], ["ok.evil.example"])
    assert rules.check("ok.evil.example") is None
    assert rules.check("www.ok.evil.example") is None
    assert rules.check("other.evil.example") is not None


def test_the_root_is_never_blocked():
    assert policy(["example"]).check(".") is None


def test_a_whole_tld_can_be_blocked():
    assert policy(["zip"]).check("files.zip") == Block("local", "zip")


def test_a_name_on_two_lists_keeps_the_first_source():
    rules = Policy(
        {"local": frozenset(["evil.example"]), "feed": frozenset(["evil.example"])}, frozenset()
    )
    assert rules.check("evil.example").source == "local"
    assert rules.blocked_count == 1


def test_counts():
    rules = policy(["a.example", "b.example"], ["c.example"])
    assert (rules.blocked_count, rules.allowed_count) == (2, 1)


def test_the_reason_reads_as_a_sentence():
    assert str(Block("local", "evil.example")) == "evil.example is on the local list"


def test_allows_covers_names_under_an_allowed_one():
    rules = policy([], ["ok.example"])
    assert rules.allows("OK.example.") and rules.allows("a.ok.example")
    assert not rules.allows("example") and not rules.allows("notok.example")


def test_a_live_policy_answers_with_whatever_it_holds_now():
    live = LivePolicy(policy(["evil.example"]))
    assert live.check("evil.example") is not None
    live.current = policy([], ["evil.example"])
    assert live.check("evil.example") is None and live.allows("evil.example")

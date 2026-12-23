import pytest

from app.detect.psl import SuffixList, ascii_form, default, registered_domain

SMALL = SuffixList(
    """
// a comment
com
uk
co.uk
jp
kobe.jp
*.kobe.jp
!city.kobe.jp
*.ck
!www.ck
github.io
"""
)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("com", None),
        ("example.com", "example.com"),
        ("b.example.com", "example.com"),
        ("a.b.example.com", "example.com"),
        ("co.uk", None),
        ("cdn.evil.co.uk", "evil.co.uk"),
        ("example.example", "example.example"),  # unlisted TLD: the implicit * rule
        ("b.example.example", "example.example"),
        ("c.kobe.jp", None),  # *.kobe.jp makes c.kobe.jp a suffix
        ("b.c.kobe.jp", "b.c.kobe.jp"),
        ("a.b.c.kobe.jp", "b.c.kobe.jp"),
        ("city.kobe.jp", "city.kobe.jp"),  # the exception
        ("www.city.kobe.jp", "city.kobe.jp"),
        ("ck", None),
        ("test.ck", None),
        ("b.test.ck", "b.test.ck"),
        ("www.ck", "www.ck"),
        ("www.www.ck", "www.ck"),
        ("github.io", None),
        ("me.github.io", "me.github.io"),
        ("cdn.me.github.io", "me.github.io"),
    ],
)
def test_registered_domains_like_the_official_test_vectors(name, expected):
    assert SMALL.registered(name) == expected


def test_case_and_the_trailing_dot_dont_matter():
    assert SMALL.registered("CDN.Evil.CO.UK.") == "evil.co.uk"


def test_the_real_list_loads_and_knows_the_basics():
    psl = default()
    assert len(psl.rules) > 9000 and "co.uk" in psl.rules and "github.io" in psl.rules
    assert registered_domain("xjw3kq9vbn2p.com") == "xjw3kq9vbn2p.com"
    assert registered_domain("a.b.example.co.uk") == "example.co.uk"
    assert registered_domain("x.workers.dev") == "x.workers.dev"  # a private suffix


def test_idn_rules_match_the_xn_form_queries_use():
    # 公司.cn is on the list; a query names it xn--55qx5d.cn
    assert registered_domain("www.xn--85x722f.xn--55qx5d.cn") == "xn--85x722f.xn--55qx5d.cn"
    assert registered_domain("xn--55qx5d.cn") is None


def test_ascii_form():
    assert ascii_form("CO.UK") == "co.uk"
    assert ascii_form("公司.cn") == "xn--55qx5d.cn"
    assert ascii_form("*.公司.cn") == "*.xn--55qx5d.cn"

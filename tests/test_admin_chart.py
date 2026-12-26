import xml.etree.ElementTree as ET

import pytest

from app.admin.chart import HEIGHT, WIDTH, per_hour, step_for


def hours(*lookups):
    return [{"start": i * 3600, "lookups": n, "blocked": 0} for i, n in enumerate(lookups)]


@pytest.mark.parametrize(
    ("most", "step"),
    [(0, 1), (4, 1), (5, 2), (20, 5), (21, 10), (4_800, 2_000), (1_000_000, 500_000)],
)
def test_gridlines_are_round_and_at_most_four(most, step):
    assert step_for(most) == step and most <= 4 * step


@pytest.mark.parametrize("counts", [(), (0,) * 24, (1,), (3, 0, 5_000), (7,) * 24])
def test_the_chart_is_valid_xml_with_a_column_per_busy_hour(counts):
    chart = ET.fromstring(per_hour(hours(*counts)))  # noqa: S314 - our own output
    assert len(chart.findall("g")) == len(counts)
    assert len(chart.findall("g/path")) == sum(1 for n in counts if n)
    for rect in chart.iter("rect"):
        x, y = float(rect.get("x")), float(rect.get("y"))
        assert x >= 0 and x + float(rect.get("width")) <= WIDTH and 0 <= y < HEIGHT


def test_only_the_first_busiest_hour_is_labelled_and_every_hour_has_a_tip():
    text = per_hour(hours(2, 5_000, 5_000))
    assert text.count('class="peak"') == 1 and ">5,000</text>" in text
    assert text.count("<title>") == 3 and "5,000 lookups, 0 blocked" in text

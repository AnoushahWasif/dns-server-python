"""Lookups per hour as an SVG column chart. No JavaScript, and no style attributes, which the
page's CSP would refuse: colours come from classes in the stylesheet.
"""

import html
import time

WIDTH, HEIGHT = 960, 190
LEFT, RIGHT, TOP, BOTTOM = 52, 8, 22, 26
BAR = 24  # the widest a column gets
ROUND = 4


def step_for(most: int) -> int:
    """The gap between gridlines: 1, 2 or 5 times a power of ten, for at most four of them."""
    size = 1
    while True:
        for step in (size, 2 * size, 5 * size):
            if most <= 4 * step:
                return step
        size *= 10


def hour(seconds: float) -> str:
    return time.strftime("%H:%M", time.localtime(seconds))


def per_hour(hours: list[dict]) -> str:
    """`hours` are rows of start, lookups and blocked, oldest first, empty hours included."""
    most = max((h["lookups"] for h in hours), default=0)
    step = step_for(most)
    top = max(step, -(-most // step) * step)
    plot = HEIGHT - TOP - BOTTOM
    floor = TOP + plot
    band = (WIDTH - LEFT - RIGHT) / max(len(hours), 1)
    bar = min(BAR, band - 2)
    parts = []
    for value in range(0, top + 1, step):
        y = floor - plot * value / top
        parts.append(
            f'<line class="grid" x1="{LEFT}" x2="{WIDTH - RIGHT}" y1="{y:.1f}" y2="{y:.1f}"/>'
            f'<text x="{LEFT - 8}" y="{y + 4:.1f}" text-anchor="end">{value:,}</text>'
        )
    labelled = False
    for i, row in enumerate(hours):
        middle = LEFT + band * (i + 0.5)
        tall = plot * row["lookups"] / top
        tip = f"{hour(row['start'])}: {row['lookups']:,} lookups, {row['blocked']:,} blocked"
        mark = ""
        if row["lookups"]:
            r = min(ROUND, tall)
            x, y = middle - bar / 2, floor - tall
            mark = (
                f'<path class="bar" d="M{x:.1f} {floor}V{y + r:.1f}q0 {-r:.1f} {r:.1f} {-r:.1f}'
                f'H{x + bar - r:.1f}q{r:.1f} 0 {r:.1f} {r:.1f}V{floor}z"/>'
            )
            if row["lookups"] == most and not labelled:
                labelled = True
                mark += f'<text class="peak" x="{middle:.1f}" y="{y - 6:.1f}">{most:,}</text>'
        # the hover target is the whole band, so short columns can be pointed at
        parts.append(
            f'<g class="hour"><rect class="hit" x="{middle - band / 2:.1f}" y="{TOP}"'
            f' width="{band:.1f}" height="{plot}"/>{mark}<title>{html.escape(tip)}</title></g>'
        )
        if i % 3 == 0:
            parts.append(
                f'<text x="{middle:.1f}" y="{HEIGHT - 6}" text-anchor="middle">'
                f"{hour(row['start'])}</text>"
            )
    return (
        f'<svg class="chart" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" '
        f'aria-label="Lookups per hour; the numbers are in the table below">{"".join(parts)}</svg>'
    )

"""The DGA model: gradient-boosted trees in JSON, checked on load (docs/SENSOR.md, S8).

JSON, never pickle: loading a pickle runs code, so a swapped model file would be code
execution. A file that doesn't check out is refused; the caller turns detection off and
keeps serving DNS. The checks also make sure a crafted file can't make scoring loop or blow
up: every child node comes after its parent, and sizes are capped.
"""

import json
import math
from dataclasses import dataclass, field
from pathlib import Path

from app.detect.features import ALPHABET, END, FEATURES, START, features, made_up_part

FORMAT = 2  # 1 was logistic regression, never released
MODEL = Path(__file__).with_name("dga_model.json")
MAX_TREES = 2000
MAX_NODES = 4096  # per tree


class ModelError(Exception):
    """The model file can't be used, with the reason."""


@dataclass(frozen=True)
class Tree:
    """sklearn's layout: node i splits on feature[i] at threshold[i] (left if <=), or is a
    leaf (left[i] == -1) worth value[i]."""

    feature: tuple[int, ...]
    threshold: tuple[float, ...]
    left: tuple[int, ...]
    right: tuple[int, ...]
    value: tuple[float, ...]

    def predict(self, x: list[float]) -> float:
        node = 0
        while self.left[node] != -1:
            go_left = x[self.feature[node]] <= self.threshold[node]
            node = self.left[node] if go_left else self.right[node]
        return self.value[node]


@dataclass(frozen=True)
class Model:
    start: float  # the log-odds before any tree
    rate: float  # learning rate: each tree's output is scaled by it
    trees: tuple[Tree, ...]
    bigrams: dict[str, float]
    threshold: float  # a score at or above this is flagged
    trained: dict  # where the data came from, for the record
    floor: float = field(init=False)  # the least likely bigram, for pairs outside the table

    def __post_init__(self):
        object.__setattr__(self, "floor", min(self.bigrams.values()))

    def score(self, name: str) -> float | None:
        """The chance (0 to 1) that the name was made by a DGA, or None if there's nothing
        to judge: the name is a public suffix, or an internationalised (xn--) name, which
        looks random as letters and isn't what DGAs make."""
        part = made_up_part(name)
        if not part or part.startswith("xn--"):
            return None
        x = features(part, self.bigrams, self.floor)
        z = self.start + self.rate * sum(tree.predict(x) for tree in self.trees)
        return 1 / (1 + math.exp(-max(-60.0, min(60.0, z))))

    def flags(self, name: str) -> bool:
        score = self.score(name)
        return score is not None and score >= self.threshold


def number(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise ModelError(f"{what} has a value that isn't a finite number: {value!r}")
    return float(value)


def whole(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ModelError(f"{what} has a value that isn't a whole number: {value!r}")
    return value


def parse_tree(data: object, where: str) -> Tree:
    if not isinstance(data, dict):
        raise ModelError(f"{where} isn't an object")
    columns = {}
    for key in ("feature", "threshold", "left", "right", "value"):
        column = data.get(key)
        if not isinstance(column, list):
            raise ModelError(f"{where} has no list called {key}")
        columns[key] = column
    n = len(columns["left"])
    if not 0 < n <= MAX_NODES or any(len(c) != n for c in columns.values()):
        raise ModelError(f"{where} has columns of different lengths, or too many nodes")
    left = [whole(v, where) for v in columns["left"]]
    right = [whole(v, where) for v in columns["right"]]
    feature = [whole(v, where) for v in columns["feature"]]
    for i in range(n):
        if left[i] == -1:
            if right[i] != -1:
                raise ModelError(f"{where} node {i} has one child")
            continue
        if not (i < left[i] < n and i < right[i] < n):  # children after parents: no loops
            raise ModelError(f"{where} node {i} points somewhere it can't")
        if not 0 <= feature[i] < len(FEATURES):
            raise ModelError(f"{where} node {i} splits on an unknown feature")
    return Tree(
        feature=tuple(feature),
        threshold=tuple(number(v, where) for v in columns["threshold"]),
        left=tuple(left),
        right=tuple(right),
        value=tuple(number(v, where) for v in columns["value"]),
    )


def parse(data: object) -> Model:
    if not isinstance(data, dict):
        raise ModelError("not a JSON object")
    if data.get("format") != FORMAT:
        raise ModelError(f"format {data.get('format')!r}; this code reads format {FORMAT}")
    if data.get("features") != list(FEATURES):
        raise ModelError("its feature list doesn't match this code's; retrain it")
    trees = data.get("trees")
    if not isinstance(trees, list) or not 0 < len(trees) <= MAX_TREES:
        raise ModelError(f"trees should be a list of 1 to {MAX_TREES}")
    bigrams = data.get("bigrams")
    expected = {a + b for a in START + ALPHABET for b in ALPHABET + END}
    if not isinstance(bigrams, dict) or set(bigrams) != expected:
        raise ModelError("the bigram table is missing pairs or has extra ones")
    threshold = number(data.get("threshold"), "threshold")
    if not 0 < threshold < 1:
        raise ModelError("threshold must be between 0 and 1")
    trained = data.get("trained", {})
    return Model(
        start=number(data.get("start"), "start"),
        rate=number(data.get("rate"), "rate"),
        trees=tuple(parse_tree(t, f"tree {i}") for i, t in enumerate(trees)),
        bigrams={k: number(v, f"bigram {k}") for k, v in bigrams.items()},
        threshold=threshold,
        trained=trained if isinstance(trained, dict) else {},
    )


def load(path: Path = MODEL) -> Model:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ModelError(f"can't read {path}: {error}") from None
    return parse(data)

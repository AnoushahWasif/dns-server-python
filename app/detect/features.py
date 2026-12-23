"""Character features of the part of a name a DGA makes up (docs/SENSOR.md, S7).

`xjw3kq9vbn2p` in `cdn.xjw3kq9vbn2p.co.uk`. Pure Python, since the server has no numpy; the
notebook imports this same module, so a feature means the same thing in training and in use.
"""

import math
from collections import Counter
from collections.abc import Iterable

from app.detect.psl import registered_domain

FEATURES = (
    "length",
    "entropy",  # bits per character
    "digits",  # share of characters that are digits
    "vowels",  # share of letters that are vowels
    "consonant_run",  # longest run of consonants
    "digit_run",  # longest run of digits
    "hyphens",
    "unique",  # distinct characters / length
    "hex",  # 1 if every character is 0-9a-f
    "bigram",  # mean log10 chance of each character after the one before, in normal names
)
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-"
START, END = "^", "$"  # around each label in the bigram table
VOWELS = frozenset("aeiou")
LETTERS = frozenset("abcdefghijklmnopqrstuvwxyz")
HEX = frozenset("0123456789abcdef")
CONSONANTS = LETTERS - VOWELS
DIGITS = frozenset("0123456789")


def made_up_part(name: str) -> str | None:
    """The label left of the public suffix, or None if the name is itself a suffix."""
    registered = registered_domain(name)
    return registered.split(".", 1)[0] if registered else None


def entropy(label: str) -> float:
    n = len(label)
    return -sum(c / n * math.log2(c / n) for c in Counter(label).values())


def longest_run(label: str, chars: frozenset[str]) -> int:
    best = run = 0
    for ch in label:
        run = run + 1 if ch in chars else 0
        best = max(best, run)
    return best


def bigram_table(labels: Iterable[str]) -> dict[str, float]:
    """log10 P(next | previous) for every pair over the alphabet, add-one smoothed, from the
    labels of normal names. Kept in the model file, as "ab" -> log10 P(b | a)."""
    pairs: Counter[str] = Counter()
    for label in labels:
        padded = START + label + END
        pairs.update(padded[i : i + 2] for i in range(len(padded) - 1))
    firsts = START + ALPHABET
    seconds = ALPHABET + END
    table = {}
    for a in firsts:
        total = sum(pairs[a + b] for b in seconds) + len(seconds)
        for b in seconds:
            table[a + b] = math.log10((pairs[a + b] + 1) / total)
    return table


def bigram_score(label: str, table: dict[str, float], floor: float | None = None) -> float:
    """Mean log10 chance of the label's transitions. A pair the table doesn't have (a
    character outside the alphabet) counts as the least likely pair it does have; pass that
    as `floor` when scoring many labels, so it isn't looked up each time."""
    if floor is None:
        floor = min(table.values())
    padded = START + label + END
    steps = [table.get(padded[i : i + 2], floor) for i in range(len(padded) - 1)]
    return sum(steps) / len(steps)


def features(label: str, table: dict[str, float], floor: float | None = None) -> list[float]:
    """The values in FEATURES order."""
    if not label:
        raise ValueError("an empty label has no features")
    n = len(label)
    letters = [ch for ch in label if ch in LETTERS]
    return [
        float(n),
        entropy(label),
        sum(ch.isdigit() for ch in label) / n,
        sum(ch in VOWELS for ch in letters) / len(letters) if letters else 0.0,
        float(longest_run(label, CONSONANTS)),
        float(longest_run(label, DIGITS)),
        float(label.count("-")),
        len(set(label)) / n,
        1.0 if set(label) <= HEX else 0.0,
        bigram_score(label, table, floor),
    ]

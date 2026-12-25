"""The registered domain of a name, from the Public Suffix List.

`cdn.evil.co.uk` -> `evil.co.uk`, not `co.uk`. The list is a dated copy in this folder
(public_suffix_list.dat, MPL-2.0, kept unchanged), so detection never fetches anything while
running; scripts/update_psl.py replaces it.
"""

from functools import cache
from pathlib import Path

LIST = Path(__file__).with_name("public_suffix_list.dat")


class SuffixList:
    def __init__(self, text: str):
        self.rules: set[str] = set()
        self.wildcards: set[str] = set()  # "*.ck" is kept as "ck"
        self.exceptions: set[str] = set()  # "!www.ck" is kept as "www.ck"
        # rules from the list's private section (cloudfront.net, github.io): names under them
        # are handed out by a company to its customers, not bought from a registrar
        self.private: set[str] = set()
        in_private = False
        for line in text.splitlines():
            rule = line.strip()
            if "===BEGIN PRIVATE DOMAINS===" in rule:
                in_private = True
            elif "===END PRIVATE DOMAINS===" in rule:
                in_private = False
            if not rule or rule.startswith("//"):
                continue
            rule = ascii_form(rule.split()[0])
            if rule is None:
                continue
            if in_private:
                self.private.add(rule)
            if rule.startswith("!"):
                self.exceptions.add(rule[1:])
            elif rule.startswith("*."):
                self.wildcards.add(rule[2:])
            else:
                self.rules.add(rule)

    def suffix(self, name: str) -> str:
        """The longest public suffix of a lower-case name without a trailing dot."""
        return self.match(name)[0]

    def match(self, name: str) -> tuple[str, str | None]:
        """The public suffix and the rule that gave it (None for the implicit "*")."""
        labels = name.split(".")
        for i in range(len(labels)):
            candidate = ".".join(labels[i:])
            if candidate in self.exceptions:
                return ".".join(labels[i + 1 :]), "!" + candidate
            if candidate in self.rules:
                return candidate, candidate
            parent = ".".join(labels[i + 1 :])
            if i + 1 < len(labels) and parent in self.wildcards:
                return candidate, "*." + parent
        return labels[-1], None  # the implicit "*" rule: any unlisted TLD is a suffix

    def under_private(self, name: str) -> bool:
        """True if the name's suffix comes from the private section, like
        d1a2b3.cloudfront.net or someone.github.io."""
        rule = self.match(name.lower().rstrip("."))[1]
        return rule is not None and rule in self.private

    def registered(self, name: str) -> str | None:
        """The suffix and one label more, or None if the name is itself a suffix."""
        name = name.lower().rstrip(".")
        suffix = self.suffix(name)
        if name == suffix:
            return None
        head = name[: -len(suffix) - 1]
        return f"{head.rsplit('.', 1)[-1]}.{suffix}"


def ascii_form(rule: str) -> str | None:
    """Rules with non-ASCII labels in the xn-- form that queries use; None if impossible."""
    if rule.isascii():
        return rule.lower()
    try:
        return ".".join(
            part if part in ("*", "!") or part.isascii() else part.encode("idna").decode()
            for part in rule.lower().split(".")
        )
    except UnicodeError:
        return None


@cache
def default() -> SuffixList:
    return SuffixList(LIST.read_text(encoding="utf-8"))


def registered_domain(name: str) -> str | None:
    return default().registered(name)


def under_private_suffix(name: str) -> bool:
    return default().under_private(name)

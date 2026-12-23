"""Replace app/detect/public_suffix_list.dat with today's list.

python -m scripts.update_psl
"""

import os
import sys
import tempfile

from app.detect.psl import LIST, SuffixList
from app.feeds import FeedError, download

URL = "https://publicsuffix.org/list/public_suffix_list.dat"


def check(text: str) -> str:
    """The list's version line, or SystemExit if it doesn't look like the list."""
    if "===BEGIN ICANN DOMAINS===" not in text or "===BEGIN PRIVATE DOMAINS===" not in text:
        sys.exit("that doesn't look like the Public Suffix List")
    rules = SuffixList(text).rules
    if len(rules) < 9000 or not {"com", "co.uk", "github.io"} <= rules:
        sys.exit(f"only {len(rules)} rules, or basic ones missing; not replacing the copy")
    return next((line for line in text.splitlines() if "VERSION:" in line), "no version line")


def main() -> None:
    try:
        text = download(URL, max_bytes=5 * 2**20).decode("utf-8")
    except (FeedError, UnicodeDecodeError) as error:
        sys.exit(f"couldn't fetch the list: {error}")
    version = check(text)
    fd, temp = tempfile.mkstemp(dir=LIST.parent, prefix=".psl.")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
        file.write(text)
    os.replace(temp, LIST)
    print(f"updated {LIST.name}: {version.strip('/ ')}")


if __name__ == "__main__":
    main()

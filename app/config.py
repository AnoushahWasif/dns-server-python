"""The config file: the same settings as the command-line flags, in TOML (docs/SENSOR.md, S12).

Keys are the flag names with underscores (`query_log` for `--query-log`). The file is turned
into flags and checked by the same argparse code, so a setting means exactly the same thing
in both places. A setting given both in the file and as a flag is refused, so there's never
a doubt which one is in force.
"""

import argparse
import re
import tomllib
from pathlib import Path


class ConfigError(Exception):
    """The file can't be used, with where and why."""


def line_of(text: str, key: str) -> str:
    match = re.search(rf"^[ \t]*{re.escape(key)}[ \t]*=", text, re.MULTILINE)
    return f"line {text.count(chr(10), 0, match.start()) + 1}" if match else "?"


def options(parser: argparse.ArgumentParser) -> dict[str, argparse.Action]:
    """The parser's options by setting name. argparse has no public way to list them, and
    its action classes below are private too; both have been stable for years."""
    return {
        a.dest: a for a in parser._actions if a.option_strings and a.dest not in ("help", "config")
    }


def flags_from(path: Path, parser: argparse.ArgumentParser) -> list[str]:
    """The file's settings as command-line flags."""
    try:
        text = path.read_text(encoding="utf-8")
        settings = tomllib.loads(text)
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"can't read {path}: {error}") from None
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path}: {error}") from None
    actions = options(parser)
    flags = []
    for key, value in settings.items():
        where = f"{path} {line_of(text, key)}, {key}"
        action = actions.get(key)
        if action is None:
            if key.replace("-", "_") in actions:
                raise ConfigError(
                    f"{where}: unknown setting; did you mean {key.replace('-', '_')}?"
                )
            raise ConfigError(f"{where}: unknown setting (known: {', '.join(sorted(actions))})")
        flag = action.option_strings[0]
        if isinstance(action, argparse._StoreTrueAction):
            if not isinstance(value, bool):
                raise ConfigError(f"{where}: should be true or false")
            if value:
                flags.append(flag)
        elif isinstance(action, argparse._AppendAction):
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ConfigError(f'{where}: should be a list of strings, like ["a", "b"]')
            for item in value:
                flags += [flag, item]
        else:
            if isinstance(value, bool) or not isinstance(value, str | int | float):
                raise ConfigError(f"{where}: should be a string or a number")
            flags += [flag, str(value)]
    return flags


def given(parser: argparse.ArgumentParser, argv: list[str]) -> set[str]:
    """The settings named on the command line. The parser must have allow_abbrev=False, so
    an option can only be spelled one way."""
    named = set()
    for action in options(parser).values():
        for option in action.option_strings:
            if any(arg == option or arg.startswith(option + "=") for arg in argv):
                named.add(action.dest)
    return named

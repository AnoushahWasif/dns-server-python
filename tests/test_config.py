"""--config: the same settings as the flags, from a TOML file."""

from pathlib import Path

import pytest

from app.main import main

EXAMPLE = Path("examples/sensor.toml")


@pytest.fixture
def started(monkeypatch):
    seen = {}
    monkeypatch.setattr("app.main.serve", lambda *args, **kwargs: seen.update(kwargs, args=args))
    monkeypatch.setattr("app.main.build_updater", lambda args: seen.update(cli=args))
    return seen


def write(tmp_path, text):
    path = tmp_path / "sensor.toml"
    path.write_text(text, encoding="utf-8")
    return path


def fails(capsys, *argv):
    with pytest.raises(SystemExit):
        main(list(argv))
    return capsys.readouterr().err


def test_settings_come_from_the_file(started, tmp_path):
    path = write(
        tmp_path,
        'host = "192.168.1.2"\nport = 5353\nforward = ["1.1.1.1", "9.9.9.9:5353"]\n'
        'allow = ["192.168.1.0/24"]\nrate = 0\nlimit_allowed = true\n',
    )
    main(["--config", str(path)])
    assert started["args"][:2] == ("192.168.1.2", 5353)
    assert started["limiter"] is None and started["limit_allowed"] is True
    assert [str(n) for n in started["args"][4]] == ["192.168.1.0/24"]
    assert started["args"][3].upstreams == [("1.1.1.1", 53), ("9.9.9.9", 5353)]


def test_false_means_the_flag_is_left_off(started, tmp_path):
    main(["--config", str(write(tmp_path, "limit_allowed = false\n"))])
    assert started["limit_allowed"] is False


def test_the_example_config_is_valid(started, tmp_path, monkeypatch):
    example = EXAMPLE.resolve()
    monkeypatch.chdir(tmp_path)  # it makes queries.db and its key here
    main(["--config", str(example)])
    cli = started["cli"]
    assert cli.port == 53 and cli.hash_clients and cli.detect
    assert [name for name, _ in cli.feed] == ["urlhaus-filter", "cert-pl"]
    assert (tmp_path / "queries.db").exists()


def test_flags_and_the_file_can_be_mixed(started, tmp_path):
    main(["--config", str(write(tmp_path, "port = 5353\n")), "--host", "192.168.1.2"])
    assert started["args"][:2] == ("192.168.1.2", 5353)


@pytest.mark.parametrize("flag", [["--port", "53"], ["--port=53"]])
def test_the_same_setting_in_both_places_is_refused(tmp_path, capsys, flag):
    path = write(tmp_path, "port = 5353\n")
    assert "and as a flag: port" in fails(capsys, "--config", str(path), *flag)


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("colour = 'blue'\n", "line 1, colour: unknown setting"),
        (
            "port = 53\n\nquery-log = 'q.db'\n",
            "line 3, query-log: unknown setting; did you mean query_log?",
        ),
        ("detect = 'yes'\n", "detect: should be true or false"),
        ("forward = '1.1.1.1'\n", "forward: should be a list of strings"),
        ("forward = [1]\n", "forward: should be a list of strings"),
        ("port = true\n", "port: should be a string or a number"),
        ("[server]\nport = 53\n", "server: unknown setting"),
        ("port = \n", "line 1"),  # TOML syntax error, with its position
        (
            "port = 'fifty'\n",
            "sensor.toml): error: argument --port: invalid int",
        ),  # argparse's own check, pointing at the file
        ("forward = ['not-an-ip']\n", "isn't an IPv4 address"),
        ("forward = ['1.1.1.1']\nrecursive = true\n", "not allowed with argument"),
        ("hash_clients = true\n", "only make sense with --query-log"),
        ("no_log = '10.0.0.9'\n", "no_log: should be a list of strings"),
    ],
)
def test_a_bad_file_stops_the_start_saying_where(tmp_path, capsys, text, said):
    assert said in fails(capsys, "--config", str(write(tmp_path, text)))


def test_a_missing_or_unreadable_file_is_an_error(tmp_path, capsys):
    assert "can't read" in fails(capsys, "--config", str(tmp_path / "nope.toml"))
    path = tmp_path / "binary.toml"
    path.write_bytes(b"\xff\xfe\x00port")
    assert "can't read" in fails(capsys, "--config", str(path))


def test_abbreviated_flags_are_not_accepted(capsys):
    assert "unrecognized arguments" in fails(capsys, "--que", "q.db")

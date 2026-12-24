"""python -m app.admin: the admin pages, a separate process from the DNS server.

python -m app.admin --set-password              # once
python -m app.admin --db queries.db --allowlist examples/allowlist.txt
"""

import argparse
import getpass
import ipaddress
import logging
import sys
from pathlib import Path

from app.admin.auth import AuthError, Gate, load_password, save_password
from app.admin.data import Store
from app.admin.web import App, make_server

log = logging.getLogger("dns")


def main(argv: list[str] | None = None, ask=getpass.getpass) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.admin", allow_abbrev=False)
    parser.add_argument("--db", type=Path, help="the query log the DNS server writes")
    parser.add_argument("--allowlist", type=Path, help="the allowlist file the DNS server reads")
    parser.add_argument("--password-file", type=Path, default=Path("admin.json"))
    parser.add_argument("--audit", type=Path, help="who allowed what (default: next to --db)")
    parser.add_argument(
        "--verdicts", type=Path, help="real / false-alarm marks on flags (default: next to --db)"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8053)
    parser.add_argument(
        "--secure-cookie", action="store_true", help="mark the cookie Secure (behind HTTPS)"
    )
    parser.add_argument("--set-password", action="store_true", help="set the admin password")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

    if args.set_password:
        password = ask("New admin password: ")
        if password != ask("Again: "):
            sys.exit("the two didn't match")
        try:
            save_password(args.password_file, password)
        except (AuthError, OSError) as error:
            sys.exit(str(error))
        print(f"saved to {args.password_file}")
        return

    if args.db is None:
        parser.error("--db is needed (the query log the DNS server writes)")
    if not args.db.exists():
        sys.exit(f"{args.db} doesn't exist; start the DNS server with --query-log first")
    try:
        record = load_password(args.password_file)
    except AuthError as error:
        sys.exit(f"{error}\nset one with: python -m app.admin --set-password")
    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = args.host == "localhost"
    if not loopback:
        log.warning(
            "admin: listening on %s, not loopback: the password crosses the network "
            "in the clear unless HTTPS is in front",
            args.host,
        )
    hosts = {f"{h}:{args.port}" for h in (args.host, "localhost", "127.0.0.1")}
    app = App(
        Gate(record),
        Store(args.db),
        args.allowlist,
        args.audit or args.db.with_name("admin-audit.jsonl"),
        frozenset(hosts),
        args.secure_cookie,
        args.verdicts or args.db.with_name("verdicts.jsonl"),
    )
    server = make_server(app, args.host, args.port)
    log.info(
        "admin: http://%s:%d/%s",
        args.host,
        args.port,
        "" if args.allowlist else " (no --allowlist: the Allow button is off)",
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("admin: stopped")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

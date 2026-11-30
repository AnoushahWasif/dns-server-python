import argparse
import logging
import socket

from app.server import handle

log = logging.getLogger("dns")


def serve(host: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((host, port))
        log.info("listening on %s:%d/udp", host, port)
        while True:
            try:
                packet, client = sock.recvfrom(512)
            except ConnectionResetError:
                # Windows reports an earlier reply's "port unreachable" here; nothing to do.
                continue
            try:
                reply = handle(packet)
            except Exception:  # one bad packet must never stop the server
                log.exception("failed on a packet from %s", client[0])
                continue
            if reply is None:
                continue
            try:
                sock.sendto(reply, client)
            except OSError as error:  # an unreachable client is its problem, not ours
                log.warning("couldn't reply to %s: %s", client[0], error)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.main")
    # Loopback by default: a DNS server open to the internet is an amplification tool.
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2053)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    serve(args.host, args.port)


if __name__ == "__main__":
    main()

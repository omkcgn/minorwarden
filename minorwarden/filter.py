# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Started by Postfix (pipe) for every message. Any error yields 75 = try again later.

Usage: filter out|in s=<sender> u=<smtp-login> q=<queue-id> c=<ip> h=<helo> n=<host> r=<rcpt>... o=<original>...
"""
import logging
import logging.handlers
import sys

EX_OK, EX_TEMPFAIL = 0, 75


def setup_log(cfg, name):
    h = logging.StreamHandler() if cfg.log_stderr else logging.handlers.SysLogHandler(
        "/dev/log", facility=logging.handlers.SysLogHandler.LOG_MAIL)
    h.setFormatter(logging.Formatter(f"minorwarden/{name}: %(levelname)s %(message)s"))
    root = logging.getLogger("minorwarden")
    root.handlers[:] = [h]
    root.setLevel(logging.INFO)


def run(argv, stream):
    from . import config, core, db
    cfg = config.load()
    setup_log(cfg, "filter")
    args = {}
    for a in argv[1:]:
        key, _, val = a.partition("=")
        args.setdefault(key, []).append(val)
    one = lambda k: args.get(k, [""])[0]
    raw = stream.read()
    if not raw:
        raise core.TempFail("empty input")
    con = db.connect(cfg)
    try:
        if argv[0] == "out":
            rcpt, orig = args.get("r", []), args.get("o", [])
            rcpts = [o or r for r, o in zip(rcpt, orig)] if len(rcpt) == len(orig) else rcpt
            return core.process_outgoing(cfg, con, one("u"), one("s"), rcpts, one("q"), raw)
        if argv[0] == "in":
            if len(args.get("r", [])) != 1:
                raise core.TempFail("exactly one recipient expected")
            unknown = lambda v: "" if v == "unknown" else v
            return core.process_incoming(cfg, con, {
                "recipient": one("r"), "sender": one("s"), "sasl_user": one("u"), "queue_id": one("q"),
                "client_ip": unknown(one("c")), "helo": one("h"), "hostname": unknown(one("n"))}, raw)
        raise core.TempFail("unknown direction")
    finally:
        con.close()


def main():
    try:
        result = run(sys.argv[1:], sys.stdin.buffer)
        logging.getLogger("minorwarden").info("%s queue=%s result=%s", sys.argv[1], next(
            (a[2:] for a in sys.argv if a.startswith("q=")), ""), result)
        return EX_OK
    except BaseException as e:  # fail closed
        logging.getLogger("minorwarden").error("TEMPFAIL %s: %s", type(e).__name__, e)
        print("4.3.0 Local mail processing temporarily unavailable")  # may appear in bounces: keep it neutral
        return EX_TEMPFAIL


if __name__ == "__main__":
    sys.exit(main())

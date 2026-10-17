"""Command-line interface: python -m ffsync <command>."""

from __future__ import annotations

import argparse
import json
import sys

from .client import StorageError
from .connector import FSyncConnector
from .fxa import FxAError


def _json_print(data, pretty: bool = True):
    print(json.dumps(data, indent=2 if pretty else None, ensure_ascii=False, default=str))


_opts: dict[str, str] = {}


def _connector() -> FSyncConnector:
    kw = {}
    if _opts.get("session"):
        kw["session_path"] = _opts["session"]
    if _opts.get("token_server"):
        kw["token_server"] = _opts["token_server"]
    return FSyncConnector(**kw)


def cmd_login(args):
    conn = _connector()
    conn.login(mail=args.mail or None)
    if not conn.logged_in:
        return 1
    return 0


def cmd_status(args):
    conn = _connector()
    if not conn.logged_in:
        print("Not logged in. Run: python -m ffsync login")
        return 1
    _json_print(conn.status())
    return 0


def cmd_refresh(args):
    conn = _connector().connect()
    conn._c().oauth_refresh()
    print(f"Access token refreshed, now valid until {conn.status()['expires_at']}")
    return 0


def cmd_collections(args):
    conn = _connector().connect()
    data = conn.collections(counts=args.counts, usage=args.usage)
    if args.usage:
        quota = data["quota"]
        for name, modified in sorted(data["collections"].items(), key=lambda kv: -kv[1]):
            print(f"{name:<25} last: {modified:.0f}")
        if quota:
            used, total = quota
            print(f"\nquota: {used/1e6:.1f} MB" + (f" / {total/1e6:.0f} MB" if total else ""))
    elif args.counts:
        for name, count in sorted(data.items(), key=lambda kv: -kv[1]):
            print(f"{name:<25} {count}")
    else:
        collections = conn.collections()
        for name, modified in sorted(collections.items(), key=lambda kv: -kv[1]):
            import datetime as dt
            ts = dt.datetime.fromtimestamp(modified).strftime("%Y-%m-%d %H:%M")
            print(f"{name:<25} {ts}")
    return 0


def cmd_tabs(args):
    conn = _connector().connect()
    tabs = conn.tabs()
    for t in tabs:
        if args.all and args.client and args.client.lower() not in t["client_name"].lower():
            continue
        ts = t["lastUsed"] or "     ?"
        print(f"[{t['client_name']}] {ts}  {t['title']}")
        print(f"  {t['url']}")
    if not tabs:
        print("(no tab data - is another Firefox with Sync online?)")
    return 0


def cmd_bookmarks(args):
    conn = _connector().connect()
    marks = conn.bookmarks(include_deleted=args.include_deleted)
    out = []
    for b in marks:
        if args.deleted_only and not b.get("deleted"):
            continue
        rec = {
            "id": b.get("id"),
            "type": b.get("type"),
            "deleted": bool(b.get("deleted")),
            "title": b.get("title"),
            "uri": b.get("bmkUri"),
            "parent": b.get("parentid"),
        }
        if b.get("type") == "folder":
            rec["children"] = b.get("children")
        if args.show_all:
            rec = b
        out.append(rec)
    _json_print(out)
    return 0


def cmd_passwords(args):
    conn = _connector().connect()
    pws = conn.passwords(show_passwords=args.show_passwords)
    if not args.tsv:
        _json_print(pws)
        return 0
    for p in pws:
        print(f"{p.get('hostname','')}\t{p.get('username','')}\t{p.get('password','')}")
    return 0


def cmd_list(args):
    conn = _connector().connect()
    kwargs = {}
    if args.limit:
        kwargs["limit"] = args.limit
    if args.after:
        kwargs["after"] = args.after
    records = conn.list_records(args.collection, id_only=args.ids, sort=args.sort, **kwargs)
    if args.ids:
        for r in records:
            print(r["id"])
        return 0
    out = []
    for r in records:
        try:
            decoded = conn._c().decrypt_record(r, args.collection)
        except Exception as exc:
            decoded = f"<decode failed: {exc}>"
        r["decoded"] = decoded
        out.append(r)
    _json_print(out)
    return 0


def cmd_get(args):
    conn = _connector().connect()
    rec = conn.get_record(args.collection, args.record_id, decode=not args.raw)
    _json_print(rec)
    return 0


def cmd_quota(args):
    conn = _connector().connect()
    used, total = conn.quota()
    print(f"used:  {used/1e6:.2f} MB")
    if total:
        print(f"total: {total/1e6:.0f} MB ({used/total*100:.1f}%)")
    return 0


def cmd_logout(args):
    _connector().disconnect()
    print("Logged out (local session removed).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ffsync",
        description="Firefox Sync connector - browser-login based, pure Python. "
                    "Login once with 'ffsync login' (opens your browser).",
    )
    p.add_argument("--session", default=None, help="session file path (default: <repo>/session.json)")
    p.add_argument("--token-server", default=None, metavar="URL",
                   help="token server override, e.g. a self-hosted syncstorage-rs "
                        "(https://nas.local:8132); persisted at login")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("login", help="interactive browser login")
    s.add_argument("--mail", help="just for labeling in the session file")
    s.set_defaults(func=cmd_login)

    s = sub.add_parser("status", help="show session status")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("refresh", help="force OAuth token refresh")
    s.set_defaults(func=cmd_refresh)

    s = sub.add_parser("logout", help="remove session (and revoke refresh token)")
    s.set_defaults(func=cmd_logout)

    s = sub.add_parser("collections", help="list collections")
    s.add_argument("--counts", action="store_true", help="show record counts")
    s.add_argument("--usage", action="store_true", help="show last-modified + quota")
    s.set_defaults(func=cmd_collections)

    s = sub.add_parser("tabs", help="list open tabs from all devices")
    s.add_argument("--client", help="filter by client name (case-insensitive, with --all)")
    s.add_argument("--all", action="store_true", help="show all tab history entries' data")
    s.set_defaults(func=cmd_tabs)

    s = sub.add_parser("bookmarks", help="list bookmarks (json)")
    s.add_argument("--include-deleted", action="store_true")
    s.add_argument("--deleted-only", action="store_true")
    s.add_argument("--show-all", action="store_true", help="raw fields, not the summary")
    s.set_defaults(func=cmd_bookmarks)

    s = sub.add_parser("passwords", help="list saved logins (json)")
    s.add_argument("--show-passwords", action="store_true")
    s.add_argument("--tsv", action="store_true", help="hostname<TAB>user<TAB>password")
    s.set_defaults(func=cmd_passwords)

    s = sub.add_parser("list", help="list records of a collection (decoded)")
    s.add_argument("collection")
    s.add_argument("--ids", action="store_true", help="only print record IDs")
    s.add_argument("--limit", type=int)
    s.add_argument("--after", type=float, help="only records newer than this unix timestamp")
    s.add_argument("--sort", default="index", choices=["index", "newest", "oldest"])
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("get", help="get one record (decoded payload)")
    s.add_argument("collection")
    s.add_argument("record_id")
    s.add_argument("--raw", action="store_true", help="do not decrypt the payload")
    s.set_defaults(func=cmd_get)

    s = sub.add_parser("quota", help="storage quota")
    s.set_defaults(func=cmd_quota)
    return p


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    _opts["session"] = getattr(args, "session", None)
    _opts["token_server"] = getattr(args, "token_server", None)

    if getattr(args, "command", None) is None:
        parser.print_help()
        return 0
    try:
        return args.func(args) or 0
    except (FxAError, StorageError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        if getattr(exc, "body", None):
            print(json.dumps(exc.body, indent=2, default=str)[:2000], file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
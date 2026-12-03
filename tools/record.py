"""Record decisions and events in one local task directory. Python 3.9+."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import stat
import sys
from uuid import uuid4


DATABASE_NAME = "task-authority.sqlite3"
CREATE_RECORDS = """
    CREATE TABLE IF NOT EXISTS records (
        id TEXT NOT NULL UNIQUE,
        request TEXT NOT NULL UNIQUE,
        recorded_at TEXT NOT NULL
    )
"""


def nonempty(value):
    if not value.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return value


def card_version(value):
    name, marker, version = value.rpartition("@")
    if not marker or not name.strip() or not version.strip():
        raise argparse.ArgumentTypeError("expected card name@version")
    return value


def source_timestamp(value):
    match = re.fullmatch(
        r"(?P<clock>\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(?::\d{2})?)"
        r"(?:[.,]\d+)?(?P<zone>[Zz]|[+-](?:[01]\d|2[0-3])(?::?[0-5]\d)?)?",
        value,
        flags=re.ASCII,
    )
    if match is None:
        raise argparse.ArgumentTypeError("expected an ISO 8601 datetime with a valid time zone")
    if match["zone"] is None:
        raise argparse.ArgumentTypeError("source datetime must include a time zone")
    try:
        datetime.fromisoformat(match["clock"])
    except ValueError as error:
        raise argparse.ArgumentTypeError("invalid source date or time") from error
    return value


def record_id(value):
    if not re.fullmatch(r"(?:DEC|EVT)-[0-9a-f]{32}", value):
        raise argparse.ArgumentTypeError("expected a DEC- or EVT- record ID")
    return value


def decision_id(value):
    if not record_id(value).startswith("DEC-"):
        raise argparse.ArgumentTypeError("expected a DEC- record ID")
    return value


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    decision = commands.add_parser("decision", help="record a decision")
    event = commands.add_parser("event", help="record an event")
    check = commands.add_parser("check", help="check a decision reference before acting")
    show = commands.add_parser("show", help="read a record by ID")
    listing = commands.add_parser("list", help="read all records in insertion order")

    for command in (decision, event, check, show, listing):
        command.add_argument("--dir", required=True, type=Path, help="existing task directory")
    for command in (decision, event):
        command.add_argument("--card", required=True, type=card_version)
        for field in ("actor", "by", "source"):
            command.add_argument(f"--{field}", required=True, type=nonempty)
        command.add_argument("--at", type=source_timestamp, help="source time with time zone")

    decision.add_argument("--quote", required=True, type=nonempty)
    decision.add_argument("--scope", required=True, type=nonempty)
    decision.add_argument("--supersedes", type=decision_id)
    event.add_argument("--name", required=True, type=nonempty)
    event.add_argument("--decision", type=decision_id, help="related decision in this task")
    check.add_argument("--card", required=True, type=card_version)
    check.add_argument("--decision", required=True, type=decision_id)
    show.add_argument("--id", required=True, type=record_id)
    return parser


def database_path(directory):
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("--dir must point to an existing directory")
    path = directory / DATABASE_NAME
    # Keep the database and SQLite's companion files in this task directory.
    for suffix in ("", "-journal", "-wal", "-shm"):
        candidate = path.with_name(path.name + suffix)
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            raise ValueError(f"{candidate.name} must be a regular file without symbolic or hard links")
    return path


def format_record(row):
    identifier, request, recorded_at = row
    return {"id": identifier, **json.loads(request), "recorded_at": recorded_at}


def append_record(path, args):
    request = {
        "kind": args.command,
        "card": args.card,
        "actor": args.actor,
        "by": args.by,
        "source": args.source,
        "at": args.at,
    }
    prefix = "EVT"
    if args.command == "decision":
        prefix = "DEC"
        request.update(quote=args.quote, scope=args.scope, supersedes=args.supersedes)
    else:
        request.update(name=args.name, decision=args.decision)

    referenced_id = request.get("supersedes") or request.get("decision")
    if referenced_id and not path.exists():
        raise ValueError("referenced decision was not found in this task directory")

    payload = json.dumps(request, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    with closing(sqlite3.connect(path, timeout=15)) as database, database:
        database.execute("BEGIN IMMEDIATE")
        database.execute(CREATE_RECORDS)
        existing = database.execute(
            "SELECT id, request, recorded_at FROM records WHERE request = ?", (payload,)
        ).fetchone()
        if existing is not None:
            return format_record(existing)

        if referenced_id and database.execute(
            "SELECT 1 FROM records WHERE id = ?", (referenced_id,)
        ).fetchone() is None:
            raise ValueError("referenced decision was not found in this task directory")

        identifier = f"{prefix}-{uuid4().hex}"
        recorded_at = datetime.now(timezone.utc).isoformat()
        database.execute(
            "INSERT INTO records (id, request, recorded_at) VALUES (?, ?, ?)",
            (identifier, payload, recorded_at),
        )

    return format_record((identifier, payload, recorded_at))


def read_records(path, identifier=None):
    if not path.exists():
        if identifier is None:
            return []
        raise ValueError("record not found in this task directory")

    uri = path.as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=15)) as database:
        initialized = database.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'records'"
        ).fetchone()
        if identifier is None:
            if initialized is None:
                return []
            rows = database.execute("SELECT id, request, recorded_at FROM records ORDER BY rowid")
            return [format_record(row) for row in rows]

        if initialized:
            row = database.execute(
                "SELECT id, request, recorded_at FROM records WHERE id = ?", (identifier,)
            ).fetchone()
            if row is not None:
                return format_record(row)
        raise ValueError("record not found in this task directory")


def check_decision(path, card, identifier):
    records = read_records(path)
    decision = next((record for record in records if record["id"] == identifier), None)
    if decision is None:
        raise ValueError("decision not found in this task directory")
    if decision["card"] != card:
        raise ValueError("decision is for a different card or version")
    if any(record.get("supersedes") == identifier for record in records):
        raise ValueError("decision has been superseded")
    return {"id": identifier, "card": card, "reference": "ok"}


def main():
    sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = build_parser()
    args = parser.parse_args()
    try:
        path = database_path(args.dir)
        if args.command in ("decision", "event"):
            result = append_record(path, args)
        elif args.command == "check":
            result = check_decision(path, args.card, args.decision)
        else:
            result = read_records(path, getattr(args, "id", None))
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"record.py: {error}\n")

    sys.stdout.buffer.write((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()

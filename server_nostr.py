"""SQLite-backed Nostr relay for signed notes, long-form articles, and queries.

The relay exposes a standard Nostr WebSocket endpoint and a small HTTP interface.
Writes require a valid NIP-42 AUTH event for the current connection. Stored events
are local to this relay and are persisted in ``nostr_server_sql.db``.
"""

import asyncio
import contextlib
import hashlib
import json
import os
import secrets
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from coincurve import PublicKeyXOnly
from fastapi import FastAPI, Header, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(title="Nostr Relay")

# Keep this relay intentionally focused on text notes, deletion events, and articles.
SUPPORTED_KINDS = {1, 5, 30023}
# Store the SQLite database beside this Python file, independent of the launch directory.
DATABASE_PATH = Path(__file__).resolve().with_name("nostr_server_sql.db")
# This lock keeps event writes and subscription changes ordered within one process.
event_lock = asyncio.Lock()
# Each connected socket owns subscriptions identified by the client's subscription ID.
active_subscriptions: dict[WebSocket, dict[str, list[dict[str, Any]]]] = {}
# Set this when the relay is behind a proxy or has a public URL different from its socket URL.
RELAY_URL = os.getenv("NOSTR_RELAY_URL", "")


def connect_database() -> sqlite3.Connection:
    """Open a short-lived SQLite connection with rows addressable by column name."""
    connection = sqlite3.connect(DATABASE_PATH, timeout=30)
    connection.row_factory = sqlite3.Row
    return connection


@contextlib.contextmanager
def database_connection() -> Iterator[sqlite3.Connection]:
    """Commit successful database work, roll back failures, and always close the connection."""
    connection = connect_database()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database() -> None:
    """Create the event tables and lookup indexes if this is a fresh installation."""
    with database_connection() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, created_at INTEGER NOT NULL, kind INTEGER NOT NULL, event_json TEXT NOT NULL)")
        connection.execute("CREATE INDEX IF NOT EXISTS events_pubkey_idx ON events(pubkey)")
        connection.execute("CREATE INDEX IF NOT EXISTS events_created_at_idx ON events(created_at)")
        connection.execute("CREATE TABLE IF NOT EXISTS deleted_events (id TEXT PRIMARY KEY, deleted_by TEXT NOT NULL)")


def load_events() -> list[dict[str, Any]]:
    """Load all currently stored event JSON for NIP-01 filter matching."""
    with database_connection() as connection:
        rows = connection.execute("SELECT event_json FROM events ORDER BY created_at DESC, id DESC").fetchall()
    stored_events: list[dict[str, Any]] = []
    for row in rows:
        stored_events.append(json.loads(row["event_json"]))
    return stored_events


def find_event(event_id: str) -> dict[str, Any] | None:
    """Return one event by its full ID, or ``None`` when it is absent or deleted."""
    with database_connection() as connection:
        row = connection.execute("SELECT event_json FROM events WHERE id = ?", (event_id,)).fetchone()
    return json.loads(row["event_json"]) if row else None


def find_author_events(public_key: str) -> list[dict[str, Any]]:
    """Return all active events authored by the supplied full public key."""
    with database_connection() as connection:
        rows = connection.execute(
            "SELECT event_json FROM events WHERE pubkey = ? ORDER BY created_at DESC, id DESC",
            (public_key,),
        ).fetchall()
    author_events: list[dict[str, Any]] = []
    for row in rows:
        author_events.append(json.loads(row["event_json"]))
    return author_events


def store_event(event: dict[str, Any]) -> bool:
    """Persist an event once and apply owned NIP-09 ``e``-tag deletions atomically.

    A deletion event only removes a target already in the database and authored by
    the deletion event's public key. Deleted IDs are retained as tombstones so a
    previously removed event cannot be published again after a server restart.
    """
    event_id = event["id"]
    with database_connection() as connection:
        existing = connection.execute("SELECT 1 FROM events WHERE id = ?", (event_id,)).fetchone()
        deleted = connection.execute("SELECT 1 FROM deleted_events WHERE id = ?", (event_id,)).fetchone()
        if existing or deleted:
            return False
        if event["kind"] == 5:
            for tag in event["tags"]:
                if len(tag) > 1 and tag[0] == "e":
                    target = connection.execute("SELECT pubkey FROM events WHERE id = ?", (tag[1],)).fetchone()
                    if target and target["pubkey"] == event["pubkey"]:
                        connection.execute("DELETE FROM events WHERE id = ?", (tag[1],))
                        connection.execute(
                            "INSERT OR IGNORE INTO deleted_events (id, deleted_by) VALUES (?, ?)",
                            (tag[1], event["pubkey"]),
                        )
        connection.execute(
            "INSERT INTO events (id, pubkey, created_at, kind, event_json) VALUES (?, ?, ?, ?, ?)",
            (event_id, event["pubkey"], event["created_at"], event["kind"], json.dumps(event, ensure_ascii=False, separators=(",", ":"))),
        )
    return True


# Initialize the local schema during import so both Uvicorn and direct startup work.
initialize_database()


def sha256_hex(value: bytes) -> str:
    """Return the lowercase SHA-256 digest used for Nostr event identifiers."""
    return hashlib.sha256(value).hexdigest()


def event_identifier(event: dict[str, Any]) -> str:
    """Calculate the NIP-01 ID from the canonical six-field event serialization."""
    serialized_event = json.dumps(
        [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return sha256_hex(serialized_event)


def verify_schnorr_signature(public_key: str, message: str, signature: str) -> bool:
    """Verify a BIP-340 Schnorr signature with coincurve's secp256k1 implementation."""
    try:
        return PublicKeyXOnly(bytes.fromhex(public_key)).verify(bytes.fromhex(signature), bytes.fromhex(message))
    except (ValueError, TypeError):
        return False


def valid_event(event: Any) -> bool:
    """Validate the NIP-01 event shape, hex fields, canonical ID, and signature."""
    if not isinstance(event, dict):
        return False
    if set(event) != {"id", "pubkey", "created_at", "kind", "tags", "content", "sig"}:
        return False
    if not isinstance(event["pubkey"], str) or len(event["pubkey"]) != 64:
        return False
    if not isinstance(event["id"], str) or len(event["id"]) != 64:
        return False
    if not isinstance(event["sig"], str) or len(event["sig"]) != 128:
        return False
    if type(event["created_at"]) is not int or type(event["kind"]) is not int:
        return False
    if not isinstance(event["tags"], list) or not all(
        isinstance(tag, list) and all(isinstance(item, str) for item in tag)
        for tag in event["tags"]
    ):
        return False
    if not isinstance(event["content"], str):
        return False
    try:
        bytes.fromhex(event["pubkey"])
        bytes.fromhex(event["id"])
        bytes.fromhex(event["sig"])
    except ValueError:
        return False
    return event_identifier(event) == event["id"] and verify_schnorr_signature(
        event["pubkey"], event["id"], event["sig"]
    )


def filter_matches(event: dict[str, Any], event_filter: dict[str, Any]) -> bool:
    """Check the NIP-01 IDs, authors, kinds, time bounds, and single-letter tag filters."""
    for field in ("ids", "authors", "kinds"):
        if field in event_filter:
            values = event_filter[field]
            if not isinstance(values, list):
                return False
            event_value = {
                "ids": event["id"],
                "authors": event["pubkey"],
                "kinds": event["kind"],
            }[field]
            if field == "kinds":
                if not any(type(value) is int and value == event_value for value in values):
                    return False
            elif not any(isinstance(value, str) and event_value.startswith(value) for value in values):
                return False
    for field in ("since", "until"):
        if field in event_filter:
            bound = event_filter[field]
            if type(bound) is not int:
                return False
            if field == "since" and event["created_at"] < bound:
                return False
            if field == "until" and event["created_at"] > bound:
                return False

    for field, expected in event_filter.items():
        if not field.startswith("#"):
            continue
        if not isinstance(expected, list):
            return False
        tag_name = field[1:]
        if not any(
            len(tag) > 1 and tag[0] == tag_name and tag[1] in expected
            for tag in event["tags"]
        ):
            return False
    return True


def matches_filters(event: dict[str, Any], filters: list[dict[str, Any]]) -> bool:
    """Return true when an event matches at least one filter in a subscription."""
    for event_filter in filters:
        if isinstance(event_filter, dict) and filter_matches(event, event_filter):
            return True
    return False


def search_events(filters: list[dict[str, Any]], stored_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Apply each filter's own limit, merge duplicate results, and sort newest first."""
    matching_events: dict[str, dict[str, Any]] = {}
    for event_filter in filters:
        if not isinstance(event_filter, dict):
            continue
        filter_results: list[dict[str, Any]] = []
        for event in stored_events:
            if filter_matches(event, event_filter):
                filter_results.append(event)
        filter_results.sort(key=lambda item: (item["created_at"], item["id"]), reverse=True)
        limit = event_filter.get("limit")
        if type(limit) is int:
            filter_results = filter_results[:max(0, limit)]
        for event in filter_results:
            matching_events[event["id"]] = event
    results = list(matching_events.values())
    results.sort(key=lambda item: (item["created_at"], item["id"]), reverse=True)
    return results


def message_json(message: list[Any]) -> str:
    """Serialize a Nostr protocol array compactly for WebSocket transport."""
    return json.dumps(message, ensure_ascii=False, separators=(",", ":"))


@app.get("/", response_class=HTMLResponse)
async def homepage(accept: str | None = Header(default=None)) -> Any:
    """Serve a human-readable homepage or NIP-11 JSON based on the Accept header."""
    if accept and "application/nostr+json" in accept:
        return JSONResponse({
            "name": "FastAPI Nostr Relay",
            "description": "SQLite-backed relay for short-form notes and long-form articles.",
            "supported_nips": [1, 9, 11, 23, 42],
            "software": "fastapi-nostr-relay",
            "version": "1.0.0",
        }, media_type="application/nostr+json")
    return "<html><body><h1>Nostr relay</h1><p>Supported protocols: NIP-01, NIP-09, NIP-11, NIP-23, and NIP-42.</p><p>Event kinds: 1 (short-form text notes), 5 (event deletion), and 30023 (long-form articles).</p></body></html>"


@app.get("/events/{event_id}")
async def get_event(event_id: str) -> dict[str, Any] | None:
    """HTTP convenience endpoint for looking up one stored event by ID."""
    async with event_lock:
        return find_event(event_id)


@app.get("/authors/{public_key}/events")
async def get_author_events(public_key: str) -> list[dict[str, Any]]:
    """HTTP convenience endpoint for listing events from one public key."""
    async with event_lock:
        return find_author_events(public_key)


@app.websocket("/")
async def nostr_websocket(websocket: WebSocket) -> None:
    """Run a NIP-01 relay session and require a valid NIP-42 challenge before writes."""
    await websocket.accept()
    challenge = secrets.token_hex(32)
    authenticated = False
    subscriptions: dict[str, list[dict[str, Any]]] = {}
    async with event_lock:
        active_subscriptions[websocket] = subscriptions
    await websocket.send_text(message_json(["AUTH", challenge]))
    try:
        while True:
            raw_message = await websocket.receive_text()
            try:
                message = json.loads(raw_message)
            except json.JSONDecodeError:
                await websocket.send_text(message_json(["NOTICE", "invalid JSON message"]))
                continue
            if not isinstance(message, list) or not message or not isinstance(message[0], str):
                await websocket.send_text(message_json(["NOTICE", "invalid message format"]))
                continue
            command = message[0]
            if command == "AUTH":
                # Bind authentication to this connection's fresh challenge and relay URL.
                auth_event = message[1] if len(message) == 2 else None
                valid_auth = valid_event(auth_event) and auth_event["kind"] == 22242
                challenge_matches = valid_auth and ["challenge", challenge] in auth_event["tags"]
                relay_url = RELAY_URL or f"{websocket.url.scheme}://{websocket.url.netloc}{websocket.url.path.rstrip('/')}"
                relay_matches = valid_auth and ["relay", relay_url] in auth_event["tags"]
                if not challenge_matches or not relay_matches:
                    await websocket.send_text(message_json(["NOTICE", "invalid AUTH event"]))
                    continue
                authenticated = True
                challenge = ""
                await websocket.send_text(message_json(["OK", auth_event["id"], True, "auth-required: challenge accepted"]))
                continue
            if command == "EVENT":
                # Authenticate before validating or storing any client-supplied event.
                event = message[1] if len(message) == 2 else None
                event_id = event.get("id", "") if isinstance(event, dict) else ""
                if not authenticated:
                    await websocket.send_text(message_json(["OK", event_id, False, "auth-required: send AUTH before publishing events"]))
                    continue
                if not valid_event(event):
                    await websocket.send_text(message_json(["OK", event_id, False, "invalid: event validation failed"]))
                    continue
                if event["kind"] not in SUPPORTED_KINDS:
                    await websocket.send_text(message_json(["OK", event_id, False, "unsupported: event kind not supported"]))
                    continue
                async with event_lock:
                    accepted = store_event(event)
                    if accepted:
                        destinations: list[tuple[WebSocket, str]] = []
                        for subscriber, subscriber_map in active_subscriptions.items():
                            for subscriber_id, subscriber_filters in subscriber_map.items():
                                if matches_filters(event, subscriber_filters):
                                    destinations.append((subscriber, subscriber_id))
                    else:
                        destinations = []
                if not accepted:
                    await websocket.send_text(message_json(["OK", event_id, True, "duplicate: already have this event"]))
                else:
                    await websocket.send_text(message_json(["OK", event_id, True, ""]))
                    for subscriber, subscriber_id in destinations:
                        try:
                            await subscriber.send_text(message_json(["EVENT", subscriber_id, event]))
                        except (RuntimeError, WebSocketDisconnect):
                            pass
                continue
            if command == "REQ":
                # Send the current snapshot, then retain the filters for future live events.
                if len(message) < 3 or not isinstance(message[1], str):
                    await websocket.send_text(message_json(["NOTICE", "invalid REQ message"]))
                    continue
                subscription_id = message[1]
                filters = message[2:]
                valid_filters: list[dict[str, Any]] = []
                for event_filter in filters:
                    if isinstance(event_filter, dict):
                        valid_filters.append(event_filter)
                async with event_lock:
                    stored_events = load_events()
                    subscriptions[subscription_id] = valid_filters
                selected_events = search_events(valid_filters, stored_events)
                for selected_event in selected_events:
                    await websocket.send_text(message_json(["EVENT", subscription_id, selected_event]))
                await websocket.send_text(message_json(["EOSE", subscription_id]))
                continue
            if command == "CLOSE":
                if len(message) == 2 and isinstance(message[1], str):
                    subscriptions.pop(message[1], None)
                continue
            await websocket.send_text(message_json(["NOTICE", "unsupported message type"]))
    except WebSocketDisconnect:
        pass
    finally:
        async with event_lock:
            active_subscriptions.pop(websocket, None)


if __name__ == "__main__":
    import uvicorn

    # Run with ``py -3 server_nostr.py``; clients can connect to ws://localhost:8000/.
    uvicorn.run("server_nostr:app", host="0.0.0.0", port=8000, reload=False)

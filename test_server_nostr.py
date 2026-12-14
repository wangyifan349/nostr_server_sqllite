"""Run a self-contained WebSocket smoke test against a local Nostr relay.

The script signs every event with a temporary secp256k1 key, authenticates with
the server's NIP-42 challenge, creates five starter posts, and then performs a
repeatable randomized mix of publishing, NIP-09 deletion, and NIP-01 queries.
"""

import argparse
import asyncio
import hashlib
import json
import random
import time
import uuid
from urllib.parse import urlsplit
from typing import Any

import websockets
from coincurve import PrivateKey


def canonical_event_id(event: dict[str, Any]) -> str:
    """Calculate a NIP-01 event ID from its canonical serialized fields."""
    serialized_event = json.dumps(
        [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(serialized_event).hexdigest()


def create_signed_event(private_key: PrivateKey, kind: int, content: str, tags: list[list[str]]) -> dict:
    """Build and BIP-340-sign an event using the test's temporary private key."""
    public_key = private_key.public_key.format(compressed=False)[1:33].hex()
    event = {
        "pubkey": public_key,
        "created_at": int(time.time()),
        "kind": kind,
        "tags": tags,
        "content": content,
    }
    event["id"] = canonical_event_id(event)
    event["sig"] = private_key.sign_schnorr(bytes.fromhex(event["id"])).hex()
    return event


def relay_tag_url(relay_url: str) -> str:
    """Format the relay URL exactly as expected in a NIP-42 ``relay`` tag."""
    parsed_url = urlsplit(relay_url)
    return f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path.rstrip('/')}"


async def receive_auth_challenge(connection) -> str:
    """Read the server's initial AUTH challenge and fail if it sent another message."""
    challenge_message = json.loads(await connection.recv())
    if len(challenge_message) != 2 or challenge_message[0] != "AUTH":
        raise AssertionError(f"Expected NIP-42 AUTH challenge, received: {challenge_message}")
    return challenge_message[1]


async def authenticate(connection, private_key: PrivateKey, relay_url: str) -> None:
    """Sign and submit a kind-22242 event containing relay and challenge tags."""
    challenge = await receive_auth_challenge(connection)
    auth_event = create_signed_event(
        private_key,
        22242,
        "",
        [["relay", relay_tag_url(relay_url)], ["challenge", challenge]],
    )
    await connection.send(json.dumps(["AUTH", auth_event]))
    response = json.loads(await connection.recv())
    if len(response) < 4 or response[0] != "OK" or response[1] != auth_event["id"] or response[2] is not True:
        raise AssertionError(f"NIP-42 authentication failed: {response}")


async def publish_event(connection, event: dict) -> None:
    """Publish one signed event and require a successful NIP-01 OK response."""
    await connection.send(json.dumps(["EVENT", event]))
    response = json.loads(await connection.recv())
    if len(response) < 4 or response[0] != "OK" or response[1] != event["id"] or response[2] is not True:
        raise AssertionError(f"Event was not accepted: {response}")


async def query_events(connection, event_filter: dict) -> list[dict]:
    """Run a one-shot REQ, collect matching EVENT messages, and stop at EOSE."""
    subscription_id = uuid.uuid4().hex
    await connection.send(json.dumps(["REQ", subscription_id, event_filter]))
    found_events: list[dict] = []
    while True:
        response = json.loads(await connection.recv())
        if len(response) >= 2 and response[0] == "EVENT" and response[1] == subscription_id:
            found_events.append(response[2])
        elif len(response) >= 2 and response[0] == "EOSE" and response[1] == subscription_id:
            return found_events
        elif len(response) >= 2 and response[0] == "NOTICE":
            raise AssertionError(f"Relay rejected query: {response}")


async def run_test(relay_url: str, seed: int | None) -> None:
    """Authenticate once, seed five posts, and exercise randomized relay operations."""
    generator = random.Random(seed)
    private_key = PrivateKey()
    active_events: dict[str, dict] = {}

    async with websockets.connect(relay_url) as connection:
        # Every write on this connection follows successful NIP-42 authentication.
        await authenticate(connection, private_key, relay_url)
        print("NIP-42 authentication passed.")

        # Seed five signed short-form or long-form posts before random operations.
        for item_number in range(5):
            kind = generator.choice([1, 30023])
            tags = [["d", f"test-{uuid.uuid4().hex}"]] if kind == 30023 else []
            event = create_signed_event(private_key, kind, f"Initial test post {item_number + 1}", tags)
            await publish_event(connection, event)
            active_events[event["id"]] = event
        print("Created five initial posts.")

        # Shuffle four rounds so each action is exercised multiple times per run.
        actions = ["create", "delete", "query"] * 4
        generator.shuffle(actions)
        for action in actions:
            if action == "create" or not active_events and action == "delete":
                kind = generator.choice([1, 30023])
                tags = [["d", f"test-{uuid.uuid4().hex}"]] if kind == 30023 else []
                event = create_signed_event(private_key, kind, f"Random test post {uuid.uuid4().hex}", tags)
                await publish_event(connection, event)
                active_events[event["id"]] = event
                print(f"Created kind {kind}: {event['id'][:12]}")
            elif action == "delete" and active_events:
                # NIP-09 uses a signed kind-5 event with an e-tag naming the target.
                target_id = generator.choice(list(active_events))
                deletion_event = create_signed_event(
                    private_key,
                    5,
                    "Test deletion",
                    [["e", target_id]],
                )
                await publish_event(connection, deletion_event)
                del active_events[target_id]
                # A deleted event must no longer be returned by an ID query.
                results = await query_events(connection, {"ids": [target_id]})
                if results:
                    raise AssertionError(f"Deleted event is still queryable: {target_id}")
                print(f"Deleted and verified: {target_id[:12]}")
            else:
                if active_events and generator.choice([True, False]):
                    # An exact ID filter checks that an active event is retrievable.
                    target_id = generator.choice(list(active_events))
                    results = await query_events(connection, {"ids": [target_id]})
                    if not any(event["id"] == target_id for event in results):
                        raise AssertionError(f"ID query did not return active event: {target_id}")
                    print(f"Queried by event ID: {target_id[:12]}")
                else:
                    # An authors filter checks the public-key search path and kinds.
                    public_key = private_key.public_key.format(compressed=False)[1:33].hex()
                    results = await query_events(connection, {"authors": [public_key], "kinds": [1, 30023], "limit": 100})
                    result_ids: set[str] = set()
                    for event in results:
                        result_ids.add(event["id"])
                    expected_ids: set[str] = set()
                    for event_id, event in active_events.items():
                        if event["pubkey"] == public_key:
                            expected_ids.add(event_id)
                    if result_ids != expected_ids:
                        raise AssertionError(f"Author query mismatch. Expected {expected_ids}, received {result_ids}")
                    print(f"Queried by public key: {len(results)} active posts")

    print(f"All randomized checks passed. {len(active_events)} posts remain active.")


def main() -> None:
    """Parse command-line options and report connection failures cleanly."""
    parser = argparse.ArgumentParser(description="Test a Nostr relay using NIP-42 authentication.")
    parser.add_argument("--relay", default="ws://127.0.0.1:8000/", help="Relay WebSocket URL")
    parser.add_argument("--seed", type=int, default=None, help="Optional random seed for repeatable runs")
    arguments = parser.parse_args()
    try:
        asyncio.run(run_test(arguments.relay, arguments.seed))
    except (OSError, websockets.exceptions.WebSocketException) as error:
        raise SystemExit(f"Could not complete the relay test: {error}") from error


if __name__ == "__main__":
    main()

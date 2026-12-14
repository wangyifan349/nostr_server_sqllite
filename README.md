# 🟣 FastAPI Nostr Relay

A compact 📡 Nostr relay for **short-form notes** and **long-form articles**, built with FastAPI and SQLite. Clients use the standard Nostr WebSocket protocol to publish and query events. The relay verifies each event ID and BIP-340 Schnorr signature, and requires NIP-42 authentication before accepting writes.

> **Project scope:** a small, single-process relay for learning, development, and modest personal use. It is not a complete implementation of every Nostr NIP and has not been security-audited.

## ✨ What it supports

| NIP | Implemented behavior | Important scope note |
| --- | --- | --- |
| **NIP-01 — Basic protocol** | WebSocket `EVENT`, `REQ`, and `CLOSE`; `OK`, `NOTICE`, and `EOSE` responses; signed event validation; event-ID and author-prefix searches; `kinds`, `since`, `until`, and `#tag` filters; initial results and matching live events. | Filter lists are ORed; fields inside an individual filter are ANDed. Reads do not require authentication. |
| **NIP-09 — Event deletion** | Accepts kind `5` deletion events and removes an existing event named by an `e` tag when the target and deletion event have the same author. A tombstone prevents the removed ID from being re-published. | This is basic `e`-tag support. Addressable-event (`a`-tag) deletion and broader deletion policies are not implemented. |
| **NIP-11 — Relay information** | Returns relay metadata from `GET /` when the request has `Accept: application/nostr+json`. | The same HTTP path serves the human-readable homepage for normal browser requests. |
| **NIP-23 — Long-form content** | Stores and serves signed kind `30023` events through normal NIP-01 queries. | The relay stores article events as events; it does not render articles or enforce every NIP-23 convention. |
| **NIP-42 — Client authentication** | Sends a fresh challenge when a WebSocket connection opens. Requires a valid signed kind `22242` `AUTH` event with matching `challenge` and `relay` tags before any event write. | Authentication is per WebSocket connection. |

Supported event kinds are **1** (short-form note), **5** (deletion), and **30023** (long-form article). Other kinds are rejected for publishing.

## 🗂️ Files

| File | Description |
| --- | --- |
| `server_nostr.py` | FastAPI application: Nostr WebSocket protocol, NIP-42 challenge handling, event and signature validation, HTTP convenience routes, and SQLite persistence. Run this file to start the relay. |
| `test_server_nostr.py` | Ready-to-run Python 3 smoke test. It creates a temporary signing key, handles the NIP-42 challenge, creates five starter posts, then randomly publishes, deletes, and queries events. |
| `nostr_server_sql.db` | Runtime SQLite database created automatically beside `server_nostr.py` on startup. It is generated data, not application source. |
| `LICENSE` | Full MIT License text. |

## 🪟 Start on Windows with PowerShell

Open PowerShell in the project directory and paste this block. The optional environment-variable line is only needed when the relay's public URL differs from the URL visible to the application, such as behind a reverse proxy.

```powershell
py -3 -m pip install fastapi uvicorn coincurve websockets
# Optional: set the public relay URL when using a reverse proxy.
# $env:NOSTR_RELAY_URL = "wss://relay.example.com"
py -3 server_nostr.py
```

The process listens on port **8000**. Keep this terminal open while using the relay.

| Purpose | Local address |
| --- | --- |
| Nostr WebSocket relay | `ws://127.0.0.1:8000/` |
| Browser homepage | `http://127.0.0.1:8000/` |
| NIP-11 information | `http://127.0.0.1:8000/` with `Accept: application/nostr+json` |

For a public deployment, the built-in Uvicorn command does not configure TLS. Put the app behind a correctly configured HTTPS/WSS reverse proxy, set `NOSTR_RELAY_URL` to the public WebSocket URL, and protect the host and database.

## 🧪 Run the smoke test

With the relay still running, open a **second** PowerShell window in the project directory and run:

```powershell
py -3 test_server_nostr.py --seed 1234
```

The optional seed makes the action order repeatable. To test another relay, pass its WebSocket URL with `--relay`; omit `--seed` for a different random order. For example: `py -3 test_server_nostr.py --relay wss://relay.example.com/`.

The test key is generated for that run and does not use a personal Nostr key. Test posts are written to the relay's SQLite database and remain there afterward. Use a disposable database if you want isolated test data.

## 🔌 How connections and routes work

### Standard Nostr connection

Nostr clients connect to the WebSocket endpoint at `/`. NIP-01 messages share this connection by design; `EVENT`, `REQ`, and `AUTH` are protocol message types, not separate WebSocket URLs.

1. The relay sends `['AUTH', challenge]` when the connection opens.
2. Before publishing, the client signs and sends a kind `22242` event containing the exact challenge and relay URL tags.
3. After successful authentication, the client may publish supported events with `EVENT`.
4. The client searches with `REQ` and one or more filters. The relay returns matching `EVENT` messages followed by `EOSE`, then keeps the subscription open for future matches.
5. The client ends a subscription by sending `CLOSE` with its subscription ID.

The relay verifies the canonical NIP-01 event ID and verifies its Schnorr signature using **coincurve**. Each write—including kind `5` deletion events—requires authentication. A query does not.

### Additional HTTP routes

These HTTP endpoints are convenience APIs. Standard Nostr apps should use WebSocket `REQ` for searches.

| Method and path | Result |
| --- | --- |
| `GET /` | Homepage, or NIP-11 JSON when `Accept: application/nostr+json` is supplied. |
| `GET /events/{event_id}` | One event by its complete ID; returns JSON `null` when it is not present. |
| `GET /authors/{public_key}/events` | Events authored by the complete public key. |

## 💾 Local database

The relay creates **`nostr_server_sql.db`** in the same directory as `server_nostr.py`; the current working directory does not change its location. SQLite stores complete event JSON in the `events` table and removed event IDs in the `deleted_events` tombstone table. Public-key and creation-time indexes support lookups, and SQLite write-ahead logging is enabled.

Back up the database if its contents matter. Do not edit or remove the database while the relay is running. There is no replication, retention policy, or migration/import tool for data held by an older in-memory version of the server.

## 📱 Nostr clients and project links

These are independent Nostr clients, not bundled with this relay. Add the relay WebSocket address (`ws://…` locally or `wss://…` for a TLS-protected public relay) in the client's relay settings. Client features and links may change; this project does not guarantee that every client has been tested against it.

| Client | Platforms | Official site or app | GitHub / source |
| --- | --- | --- | --- |
| **🤖 Amethyst** | Android | [amethyst.social](http://amethyst.social/) | [vitorpamplona/amethyst](https://github.com/vitorpamplona/amethyst) |
| **🟣 Primal** | Web, Android, iOS | [primal.net](https://primal.net/) · [Official downloads](https://primal.net/download) | [Web](https://github.com/PrimalHQ/primal-web-app) · [Android](https://github.com/PrimalHQ/primal-android-app) · [iOS](https://github.com/PrimalHQ/primal-ios-app) |
| **🍇 Damus** | iOS | [damus.io](https://damus.io/) | [damus-io/damus](https://github.com/damus-io/damus) |
| **🐦 Snort** | Web | [snort.social](https://snort.social/) | [v0l/snort](https://github.com/v0l/snort) |
| **🧭 Nostrudel** | Web | [nostrudel.ninja](https://nostrudel.ninja/) | [hzrd149/nostrudel](https://github.com/hzrd149/nostrudel) |
| **🪸 Coracle** | Web | [coracle.social](https://coracle.social/) | [coracle-social/coracle](https://github.com/coracle-social/coracle) |

## ⚖️ License

Released under the **MIT License**. See [`LICENSE`](LICENSE).

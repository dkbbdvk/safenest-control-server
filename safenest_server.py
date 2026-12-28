"""Pure Python stdlib asyncio HTTP + RFC 6455 WebSocket server for SafeNest."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import json
import logging
import os
import signal
import struct
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from db import SafeNestDB, now_ms


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("safenest")

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_HTTP_BODY = 3 * 1024 * 1024  # 3 MB per request/chunk
MAX_MEDIA_FILE_BYTES = 200 * 1024 * 1024  # 200 MB per media item safety cap
MAX_RELAY_CACHE_BYTES = 250 * 1024 * 1024  # 250 MB ephemeral relay cap


@dataclass
class FileDownload:
    path: Path
    mime_type: str
    filename: str
    size: int


@dataclass(eq=False)
class WsClient:
    role: str  # "parent" | "child"
    family_id: str
    child_id: str | None
    writer: asyncio.StreamWriter
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send_json(self, payload: dict[str, Any]) -> bool:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        frame = encode_ws_frame(0x1, data)
        try:
            async with self.lock:
                self.writer.write(frame)
                await self.writer.drain()
            return True
        except Exception:
            return False


def encode_ws_frame(opcode: int, payload: bytes) -> bytes:
    """Encode an unmasked server-to-client RFC 6455 frame."""
    header = bytearray()
    header.append(0x80 | (opcode & 0x0F))
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    return bytes(header) + payload


async def read_ws_frame(reader: asyncio.StreamReader) -> tuple[int, bytes] | None:
    """Read a single RFC 6455 frame from client (handles fragmentation)."""
    fragments = bytearray()
    final_opcode: int | None = None

    while True:
        try:
            head = await reader.readexactly(2)
        except (asyncio.IncompleteReadError, ConnectionError):
            return None

        b1, b2 = head[0], head[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F

        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]

        if length > MAX_HTTP_BODY:
            raise ValueError("WebSocket frame too large")

        mask_key = await reader.readexactly(4) if masked else b""
        payload = bytearray(await reader.readexactly(length))
        if masked:
            for i in range(length):
                payload[i] ^= mask_key[i % 4]

        # Handle control frames immediately even if interleaved in fragments
        if opcode in (0x8, 0x9, 0xA):
            return opcode, bytes(payload)

        if final_opcode is None:
            final_opcode = opcode
        fragments.extend(payload)
        if fin:
            return final_opcode, bytes(fragments)


class SafeNestServer:
    """Combined HTTP REST + WebSocket server for SafeNest."""

    def __init__(self, db_path: str | Path) -> None:
        self.db = SafeNestDB(db_path)
        self.relay_dir = Path(self.db.db_path).resolve().parent / "media_relay"
        self.relay_dir.mkdir(parents=True, exist_ok=True)
        self.parent_sockets: dict[str, set[WsClient]] = {}
        self.child_sockets: dict[str, set[WsClient]] = {}
        self._server: asyncio.AbstractServer | None = None

    def _safe_relay_stem(self, child_id: str, media_id: str) -> Path:
        safe_cid = "".join(c if c.isalnum() or c in "-_" else "_" for c in child_id)
        safe_mid = "".join(c if c.isalnum() or c in "-_" else "_" for c in media_id)
        return self.relay_dir / f"{safe_cid}__{safe_mid}"

    def _cleanup_relay_cache(self, max_age_sec: int = 1200) -> None:
        try:
            now = time.time()
            entries: list[tuple[float, int, Path]] = []
            total = 0
            for p in self.relay_dir.iterdir():
                if not p.is_file():
                    continue
                st = p.stat()
                if now - st.st_mtime > max_age_sec:
                    p.unlink(missing_ok=True)
                    continue
                total += st.st_size
                entries.append((st.st_mtime, st.st_size, p))
            if total > MAX_RELAY_CACHE_BYTES:
                entries.sort(key=lambda x: x[0])
                for _, sz, p in entries:
                    if total <= MAX_RELAY_CACHE_BYTES:
                        break
                    p.unlink(missing_ok=True)
                    total -= sz
        except Exception:
            pass

    async def start(self, host: str = "0.0.0.0", port: int = 8765) -> int:
        self._server = await asyncio.start_server(self._handle_connection, host, port)
        sockets = self._server.sockets or []
        bound_port = sockets[0].getsockname()[1] if sockets else port
        log.info("SafeNest server listening on http://%s:%s (ws://%s:%s/ws)", host, bound_port, host, bound_port)
        return bound_port

    async def stop(self) -> None:
        for group in list(self.parent_sockets.values()) + list(self.child_sockets.values()):
            for client in list(group):
                try:
                    client.writer.close()
                except Exception:
                    pass
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        self.db.close()

    async def push_to_parents(self, family_id: str, event: dict[str, Any]) -> None:
        clients = list(self.parent_sockets.get(family_id, set()))
        for client in clients:
            ok = await client.send_json(event)
            if not ok:
                self.parent_sockets.get(family_id, set()).discard(client)

    async def push_to_child(self, child_id: str, event: dict[str, Any]) -> bool:
        clients = list(self.child_sockets.get(child_id, set()))
        delivered = False
        for client in clients:
            ok = await client.send_json(event)
            if ok:
                delivered = True
            else:
                self.child_sockets.get(child_id, set()).discard(client)
        return delivered

    def is_child_ws_online(self, child_id: str) -> bool:
        return len(self.child_sockets.get(child_id, set())) > 0

    # ---------- Low-level HTTP / WS Connection Dispatcher ----------

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
        except Exception:
            writer.close()
            return

        head_text = raw_head.decode("iso-8859-1", errors="replace")
        lines = head_text.split("\r\n")
        if not lines or " " not in lines[0]:
            await self._send_http(writer, 400, {"error": "Malformed HTTP request"})
            writer.close()
            return

        parts = lines[0].split(" ")
        method = parts[0].upper()
        target = parts[1]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed = urllib.parse.urlparse(target)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if headers.get("upgrade", "").lower() == "websocket" and path == "/ws":
            await self._handle_websocket(reader, writer, headers, query)
            return

        content_length = int(headers.get("content-length", "0") or "0")
        if content_length > MAX_HTTP_BODY:
            await self._send_http(writer, 413, {"error": "Payload too large"})
            writer.close()
            return

        body_bytes = b""
        if content_length > 0:
            try:
                body_bytes = await asyncio.wait_for(reader.readexactly(content_length), timeout=20.0)
            except Exception:
                writer.close()
                return

        try:
            status, payload, content_type = await self._dispatch_http(
                method, path, query, headers, body_bytes
            )
            await self._send_http(writer, status, payload, content_type=content_type)
        except Exception as exc:
            log.exception("Unhandled error for %s %s", method, path)
            await self._send_http(writer, 500, {"error": f"Internal server error: {exc}"})
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _send_http(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: Any,
        content_type: str = "application/json; charset=utf-8",
    ) -> None:
        reasons = {
            200: "OK",
            201: "Created",
            202: "Accepted",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            409: "Conflict",
            410: "Gone",
            413: "Payload Too Large",
            500: "Internal Server Error",
        }
        if isinstance(payload, FileDownload):
            safe_name = payload.filename.replace('"', "_").replace("\r", "").replace("\n", "")
            header_lines = [
                f"HTTP/1.1 {status} {reasons.get(status, 'OK')}",
                f"Content-Type: {payload.mime_type or 'application/octet-stream'}",
                f"Content-Length: {payload.size}",
                f'Content-Disposition: attachment; filename="{safe_name}"',
                "Access-Control-Allow-Origin: *",
                "Connection: close",
            ]
            writer.write(("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii"))
            await writer.drain()
            with payload.path.open("rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
            return

        if isinstance(payload, (dict, list)):
            body = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, bytes):
            body = payload
        else:
            body = str(payload).encode("utf-8")

        header_lines = [
            f"HTTP/1.1 {status} {reasons.get(status, 'OK')}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Access-Control-Allow-Origin: *",
            "Access-Control-Allow-Headers: Content-Type, Authorization",
            "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS",
            "Connection: close",
        ]
        writer.write(("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii") + body)
        await writer.drain()

    # ---------- WebSocket Handling ----------

    async def _handle_websocket(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        query: dict[str, list[str]],
    ) -> None:
        ws_key = headers.get("sec-websocket-key", "")
        token = (query.get("token", [""])[0] or self._extract_bearer(headers)).strip()
        role = (query.get("role", [""])[0]).strip().lower()

        if not ws_key or not token or role not in ("parent", "child"):
            await self._send_http(writer, 401, {"error": "Invalid WebSocket credentials"})
            writer.close()
            return

        client: WsClient | None = None
        if role == "parent":
            family = self.db.get_family_by_token(token)
            if not family:
                await self._send_http(writer, 401, {"error": "Invalid parent token"})
                writer.close()
                return
            client = WsClient(role="parent", family_id=family["id"], child_id=None, writer=writer)
            self.parent_sockets.setdefault(family["id"], set()).add(client)
        else:
            child = self.db.get_child_by_token(token)
            if not child:
                await self._send_http(writer, 401, {"error": "Invalid child token"})
                writer.close()
                return
            client = WsClient(role="child", family_id=child["family_id"], child_id=child["id"], writer=writer)
            self.child_sockets.setdefault(child["id"], set()).add(client)

        accept_val = base64.b64encode(
            hashlib.sha1((ws_key + WS_MAGIC_GUID).encode("ascii")).digest()
        ).decode("ascii")
        handshake = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
        ).encode("ascii")
        writer.write(handshake)
        await writer.drain()

        if client.role == "child" and client.child_id:
            await self.push_to_parents(
                client.family_id,
                {"type": "CHILD_ONLINE", "child_id": client.child_id, "online": True, "ts": now_ms()},
            )
            policy = self.db.get_policy_for_child(client.child_id, include_pin_verifier=True)
            pending = self.db.get_pending_commands(client.child_id)
            await client.send_json({"type": "WELCOME", "policy": policy, "pending_commands": pending})
        else:
            await client.send_json({"type": "WELCOME", "family_id": client.family_id, "ts": now_ms()})

        try:
            while True:
                frame = await read_ws_frame(reader)
                if frame is None:
                    break
                opcode, payload = frame
                if opcode == 0x8:  # Close
                    async with client.lock:
                        writer.write(encode_ws_frame(0x8, b""))
                        await writer.drain()
                    break
                if opcode == 0x9:  # Ping -> Pong
                    async with client.lock:
                        writer.write(encode_ws_frame(0xA, payload))
                        await writer.drain()
                    continue
                if opcode == 0xA:  # Pong
                    continue
                if opcode == 0x1:  # Text JSON
                    try:
                        msg = json.loads(payload.decode("utf-8"))
                    except Exception:
                        continue
                    await self._handle_ws_message(client, msg)
        except Exception:
            pass
        finally:
            if client.role == "parent":
                self.parent_sockets.get(client.family_id, set()).discard(client)
            elif client.child_id:
                self.child_sockets.get(client.child_id, set()).discard(client)
                if not self.is_child_ws_online(client.child_id):
                    await self.push_to_parents(
                        client.family_id,
                        {"type": "CHILD_ONLINE", "child_id": client.child_id, "online": False, "ts": now_ms()},
                    )
            try:
                writer.close()
            except Exception:
                pass

    async def _handle_ws_message(self, client: WsClient, msg: dict[str, Any]) -> None:
        mtype = str(msg.get("type", "")).upper()
        if mtype == "PING":
            await client.send_json({"type": "PONG", "ts": now_ms()})
            return

        if client.role == "child" and client.child_id:
            if mtype == "ACK" and msg.get("command_id"):
                cmd_id = str(msg["command_id"])
                status = str(msg.get("status", "ACKED"))
                if self.db.mark_command_status(client.child_id, cmd_id, status):
                    await self.push_to_parents(
                        client.family_id,
                        {"type": "COMMAND_ACK", "child_id": client.child_id, "command_id": cmd_id, "status": status},
                    )
            elif mtype == "HEARTBEAT":
                child_state = self.db.update_heartbeat(client.child_id, msg)
                child_state["ws_online"] = True
                await self.push_to_parents(
                    client.family_id,
                    {"type": "CHILD_STATUS", "child": child_state},
                )

    # ---------- HTTP REST Dispatch ----------

    @staticmethod
    def _extract_bearer(headers: dict[str, str]) -> str:
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    @staticmethod
    def _parse_json(body_bytes: bytes) -> dict[str, Any]:
        if not body_bytes:
            return {}
        data = json.loads(body_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _auth_parent(self, headers: dict[str, str]) -> dict[str, Any] | None:
        token = self._extract_bearer(headers)
        return self.db.get_family_by_token(token) if token else None

    def _auth_child(self, headers: dict[str, str]) -> dict[str, Any] | None:
        token = self._extract_bearer(headers)
        return self.db.get_child_by_token(token) if token else None

    async def _dispatch_http(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body_bytes: bytes,
    ) -> tuple[int, Any, str]:
        if method == "OPTIONS":
            return 200, {"ok": True}, "application/json; charset=utf-8"

        if method == "GET" and path == "/health":
            return 200, {"ok": True, "service": "SafeNest", "version": "1.3.0", "time_ms": now_ms()}, "application/json; charset=utf-8"

        if method == "GET" and path == "/":
            return 200, self._render_status_html(), "text/html; charset=utf-8"

        # Binary media chunk upload from child (must bypass JSON parsing)
        parts = [p for p in path.split("/") if p]
        if method == "POST" and len(parts) == 5 and parts[:3] == ["api", "child", "media"] and parts[4] == "chunk":
            child = self._auth_child(headers)
            if not child:
                return 401, {"error": "Child authentication required"}, "application/json; charset=utf-8"
            return await self._handle_child_media_chunk(child, parts[3], query, body_bytes)

        try:
            body = self._parse_json(body_bytes) if method in ("POST", "PUT", "PATCH") else {}
        except Exception as exc:
            return 400, {"error": f"Invalid JSON: {exc}"}, "application/json; charset=utf-8"

        # ---- Public / Auth endpoints ----
        if method == "POST" and path == "/api/family/create":
            name = str(body.get("family_name", "")).strip()
            pin = str(body.get("pin", "")).strip()
            if not name or len(pin) < 4 or len(pin) > 8 or not pin.isdigit():
                return 400, {"error": "Provide family_name and numeric 4-8 digit pin"}, "application/json; charset=utf-8"
            created = self.db.create_family(name, pin)
            return 201, {"ok": True, **created}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/family/login":
            family_id = str(body.get("family_id", "")).strip()
            pin = str(body.get("pin", "")).strip()
            auth = self.db.login_family(family_id, pin)
            if not auth:
                return 401, {"error": "Invalid family ID or PIN"}, "application/json; charset=utf-8"
            children = self._attach_ws_online(self.db.list_children_for_family(auth["family_id"]))
            return 200, {"ok": True, **auth, "children": children}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/child/pair":
            code = str(body.get("pairing_code", "")).strip()
            dev_name = str(body.get("device_name", "")).strip()
            model = str(body.get("model", "")).strip()
            android_ver = str(body.get("android_version", "")).strip()
            if not code:
                return 400, {"error": "pairing_code is required"}, "application/json; charset=utf-8"
            paired = self.db.pair_child(code, dev_name, model, android_ver)
            if not paired:
                return 400, {"error": "Pairing code invalid, expired, or already used"}, "application/json; charset=utf-8"
            await self.push_to_parents(
                paired["family_id"],
                {"type": "CHILD_PAIRED", "child_id": paired["child_id"], "child_name": paired["child_name"]},
            )
            return 201, {"ok": True, **paired}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/family/restore":
            fid = str(body.get("family_id", "")).strip()
            fname = str(body.get("family_name", "")).strip() or "Family"
            ptoken = str(body.get("parent_token", "")).strip() or self._extract_bearer(headers)
            psalt = str(body.get("pin_salt", "")).strip()
            phash = str(body.get("pin_hash", "")).strip()
            children_data = body.get("children") if isinstance(body.get("children"), list) else []
            if not fid or not ptoken or not psalt or not phash:
                return 400, {"error": "Missing restore family fields"}, "application/json; charset=utf-8"
            restored = self.db.restore_family_and_children(fid, fname, ptoken, psalt, phash, children_data)
            if not restored:
                return 403, {"error": "Family restore rejected: token mismatch"}, "application/json; charset=utf-8"
            restored["children"] = self._attach_ws_online(restored["children"])
            return 200, {"ok": True, **restored}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/child/restore":
            cid = str(body.get("child_id", "")).strip()
            ctoken = str(body.get("child_token", "")).strip() or self._extract_bearer(headers)
            fid = str(body.get("family_id", "")).strip()
            dev_name = str(body.get("device_name", "")).strip()
            model = str(body.get("model", "")).strip()
            android_ver = str(body.get("android_version", "")).strip()
            if not cid or not ctoken or not fid:
                return 400, {"error": "Missing restore child fields"}, "application/json; charset=utf-8"
            if self.db.is_child_revoked(cid):
                return 410, {"ok": False, "unpaired": True, "error": "Device unpaired by parent"}, "application/json; charset=utf-8"
            restored = self.db.restore_child(cid, ctoken, fid, dev_name, model, android_ver)
            if not restored:
                return 404, {"error": "Family not yet restored on server"}, "application/json; charset=utf-8"
            return 200, {"ok": True, **restored}, "application/json; charset=utf-8"

        # ---- Parent-only endpoints ----
        if path.startswith("/api/family/") or path.startswith("/api/parent/"):
            family = self._auth_parent(headers)
            if not family:
                return 401, {"error": "Parent authentication required"}, "application/json; charset=utf-8"
            return await self._dispatch_parent(method, path, query, body, family)

        # ---- Child-only endpoints ----
        if path.startswith("/api/child/"):
            child = self._auth_child(headers)
            if not child:
                return 401, {"error": "Child authentication required"}, "application/json; charset=utf-8"
            return await self._dispatch_child(method, path, body, child)

        return 404, {"error": f"Endpoint not found: {method} {path}"}, "application/json; charset=utf-8"

    def _attach_ws_online(self, children: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for c in children:
            c["ws_online"] = self.is_child_ws_online(c["id"])
        return children

    async def _dispatch_parent(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body: dict[str, Any],
        family: dict[str, Any],
    ) -> tuple[int, Any, str]:
        fid = family["id"]

        if method == "POST" and path == "/api/family/verify-pin":
            pin = str(body.get("pin", "")).strip()
            return 200, {"ok": self.db.verify_family_pin(fid, pin)}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/family/change-pin":
            old_pin = str(body.get("old_pin", "")).strip()
            new_pin = str(body.get("new_pin", "")).strip()
            if not self.db.verify_family_pin(fid, old_pin):
                return 403, {"error": "Current PIN is incorrect"}, "application/json; charset=utf-8"
            if len(new_pin) < 4 or len(new_pin) > 8 or not new_pin.isdigit():
                return 400, {"error": "New PIN must be 4-8 numeric digits"}, "application/json; charset=utf-8"
            self.db.change_family_pin(fid, new_pin)
            for c in self.db.list_children_for_family(fid):
                pol = self.db.get_policy_for_child(c["id"], include_pin_verifier=True)
                await self.push_to_child(c["id"], {"type": "POLICY_UPDATED", "policy": pol})
            return 200, {"ok": True}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/family/pairing-code":
            pairing = self.db.create_pairing_code(fid)
            return 200, {"ok": True, **pairing}, "application/json; charset=utf-8"

        if method == "GET" and path == "/api/family/overview":
            children = self._attach_ws_online(self.db.list_children_for_family(fid))
            return 200, {
                "ok": True,
                "family_id": fid,
                "family_name": family["name"],
                "children": children,
            }, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/parent/notice":
            title = str(body.get("title", "SYSTEM NOTICE")).strip() or "SYSTEM NOTICE"
            message = str(body.get("message", "")).strip()
            if not message:
                return 400, {"error": "Notice message is required"}, "application/json; charset=utf-8"
            payload = {
                "title": title,
                "message": message,
                "priority": str(body.get("priority", "HIGH")).upper(),
                "play_sound": bool(body.get("play_sound", True)),
                "require_ack": bool(body.get("require_ack", True)),
            }
            requested_ids = body.get("child_ids")
            all_children = self.db.list_children_for_family(fid)
            target_ids = (
                [c["id"] for c in all_children if c["id"] in requested_ids]
                if isinstance(requested_ids, list) and requested_ids
                else [c["id"] for c in all_children]
            )
            sent_count = 0
            live_count = 0
            for cid in target_ids:
                cmd = self.db.enqueue_command(cid, "SEND_NOTICE", payload)
                delivered = await self.push_to_child(cid, {"type": "COMMAND", "command": cmd})
                if delivered:
                    self.db.mark_command_status(cid, cmd["id"], "DELIVERED")
                    live_count += 1
                sent_count += 1
            return 200, {"ok": True, "sent_count": sent_count, "live_count": live_count}, "application/json; charset=utf-8"

        # /api/parent/child/<child_id>[/action]
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 4 and parts[:3] == ["api", "parent", "child"]:
            child_id = parts[3]
            child = self.db.get_child(child_id)
            if not child or child["family_id"] != fid:
                return 404, {"error": "Child device not found"}, "application/json; charset=utf-8"

            sub = "/".join(parts[4:])
            if method == "GET" and sub == "":
                date_str = query.get("date", [None])[0]
                sanitized = self.db._sanitize_child(child)
                sanitized["ws_online"] = self.is_child_ws_online(child_id)
                return 200, {
                    "ok": True,
                    "child": sanitized,
                    "policy": self.db.get_policy_for_child(child_id, include_pin_verifier=False),
                    "installed_apps": self.db.get_installed_apps(child_id),
                    "usage": self.db.get_usage_for_date(child_id, date_str),
                    "locations": self.db.get_recent_locations(child_id, limit=20),
                    "alerts": self.db.get_alerts(child_id, limit=30),
                }, "application/json; charset=utf-8"

            if method == "DELETE" and sub == "":
                await self.push_to_child(child_id, {"type": "COMMAND", "command": {"id": "", "command_type": "UNPAIR_NOW", "payload": {}}})
                self.db.delete_child(child_id, revoke=True)
                await self.push_to_parents(fid, {"type": "CHILD_REMOVED", "child_id": child_id})
                return 200, {"ok": True}, "application/json; charset=utf-8"

            if method == "POST" and sub == "rename":
                new_name = str(body.get("name", "")).strip()
                updated = self.db.rename_child(child_id, new_name)
                if not updated:
                    return 400, {"error": "Valid device name required"}, "application/json; charset=utf-8"
                await self.push_to_parents(fid, {"type": "CHILD_STATUS", "child": updated})
                return 200, {"ok": True, "child": updated}, "application/json; charset=utf-8"

            if method == "PUT" and sub == "policy":
                policy = self.db.update_policy(child_id, body)
                cmd = self.db.enqueue_command(child_id, "UPDATE_POLICY", {})
                delivered = await self.push_to_child(
                    child_id,
                    {"type": "POLICY_UPDATED", "policy": policy, "command": cmd},
                )
                return 200, {"ok": True, "policy": policy, "delivered_live": delivered}, "application/json; charset=utf-8"

            if method == "POST" and sub == "command":
                cmd_type = str(body.get("command_type", "")).strip().upper()
                payload = body.get("payload") if isinstance(body.get("payload"), dict) else {}
                allowed = {
                    "LOCK_NOW",
                    "UNLOCK_NOW",
                    "GRANT_BONUS",
                    "RING_ALARM",
                    "STOP_ALARM",
                    "REQUEST_LOCATION",
                    "SYNC_NOW",
                    "SEND_NOTICE",
                    "SCAN_MEDIA",
                    "TRANSFER_MEDIA",
                    "RELEASE_DEVICE_OWNER",
                    "UNPAIR_NOW",
                    "FOCUS_MODE",
                }
                if cmd_type not in allowed:
                    return 400, {"error": f"Unsupported command_type: {cmd_type}"}, "application/json; charset=utf-8"

                if cmd_type == "UNPAIR_NOW":
                    cmd = self.db.enqueue_command(child_id, "UNPAIR_NOW", payload)
                    delivered = await self.push_to_child(child_id, {"type": "COMMAND", "command": cmd})
                    self.db.delete_child(child_id, revoke=True)
                    await self.push_to_parents(fid, {"type": "CHILD_REMOVED", "child_id": child_id})
                    return 200, {"ok": True, "command": cmd, "delivered_live": delivered}, "application/json; charset=utf-8"

                updated_policy = None
                if cmd_type == "LOCK_NOW":
                    mins = int(payload.get("minutes", 0) or 0)
                    until = now_ms() + mins * 60_000 if mins > 0 else -1
                    updated_policy = self.db.update_policy(child_id, {"force_lock_until": until})
                elif cmd_type == "UNLOCK_NOW":
                    updated_policy = self.db.update_policy(child_id, {"force_lock_until": 0})
                elif cmd_type == "FOCUS_MODE":
                    mins = int(payload.get("minutes", 0) or 0)
                    f_until = (now_ms() + mins * 60_000) if mins > 0 else (0 if mins == 0 else -1)
                    updates: dict[str, Any] = {"focus_until": f_until}
                    if isinstance(payload.get("allowed_packages"), list):
                        updates["focus_allowed_packages"] = payload["allowed_packages"]
                    updated_policy = self.db.update_policy(child_id, updates)
                elif cmd_type == "GRANT_BONUS":
                    add_mins = max(1, int(payload.get("minutes", 15) or 15))
                    cur_pol = self.db.get_policy_for_child(child_id, include_pin_verifier=False)
                    cur_bonus = cur_pol["bonus_minutes_today"] if cur_pol else 0
                    updated_policy = self.db.update_policy(
                        child_id,
                        {"bonus_minutes_today": cur_bonus + add_mins, "force_lock_until": 0},
                    )

                cmd = self.db.enqueue_command(child_id, cmd_type, payload)
                ws_msg: dict[str, Any] = {"type": "COMMAND", "command": cmd}
                if updated_policy is not None:
                    ws_msg["policy"] = updated_policy
                delivered = await self.push_to_child(child_id, ws_msg)
                if delivered:
                    self.db.mark_command_status(child_id, cmd["id"], "DELIVERED")
                return 200, {
                    "ok": True,
                    "command": cmd,
                    "policy": updated_policy,
                    "delivered_live": delivered,
                }, "application/json; charset=utf-8"

            if method == "POST" and sub == "alerts/read":
                self.db.mark_alerts_read(child_id)
                return 200, {"ok": True}, "application/json; charset=utf-8"

            if method == "GET" and sub == "media":
                mtype = query.get("type", ["all"])[0].lower()
                if mtype not in ("photo", "video"):
                    mtype = None
                limit = int(query.get("limit", ["120"])[0] or "120")
                offset = int(query.get("offset", ["0"])[0] or "0")
                res = self.db.list_child_media(child_id, mtype, limit=limit, offset=offset)
                return 200, {"ok": True, **res}, "application/json; charset=utf-8"

            if method == "POST" and sub == "media/scan":
                force = bool(body.get("force", True))
                cmd = self.db.enqueue_command(child_id, "SCAN_MEDIA", {"force": force})
                delivered = await self.push_to_child(child_id, {"type": "COMMAND", "command": cmd})
                if delivered:
                    self.db.mark_command_status(child_id, cmd["id"], "DELIVERED")
                return 200, {"ok": True, "delivered_live": delivered}, "application/json; charset=utf-8"

            if method == "POST" and sub == "media/request":
                media_ids = body.get("media_ids", [])
                if not isinstance(media_ids, list) or not media_ids:
                    return 400, {"error": "media_ids list required"}, "application/json; charset=utf-8"
                clean_ids = [str(m).strip() for m in media_ids[:25] if str(m).strip()]
                need_upload, already_ready = self.db.request_child_media(child_id, clean_ids)
                delivered = False
                if need_upload:
                    cmd = self.db.enqueue_command(child_id, "TRANSFER_MEDIA", {"media_ids": need_upload})
                    delivered = await self.push_to_child(child_id, {"type": "COMMAND", "command": cmd})
                    if delivered:
                        self.db.mark_command_status(child_id, cmd["id"], "DELIVERED")
                return 200, {
                    "ok": True,
                    "requested": clean_ids,
                    "queued_upload": need_upload,
                    "already_ready": already_ready,
                    "delivered_live": delivered,
                }, "application/json; charset=utf-8"

            if len(parts) == 7 and parts[4] == "media" and parts[6] == "download" and method == "GET":
                media_id = parts[5]
                item = self.db.get_child_media_item(child_id, media_id)
                if not item:
                    return 404, {"error": "Media item not found"}, "application/json; charset=utf-8"
                rpath = Path(item["relay_path"]) if item["relay_path"] else Path("")
                if item["relay_state"] == "READY" and item["relay_path"] and rpath.exists():
                    return 200, FileDownload(
                        path=rpath,
                        mime_type=item["mime_type"] or "application/octet-stream",
                        filename=item["display_name"] or f"{media_id}.bin",
                        size=rpath.stat().st_size,
                    ), item["mime_type"] or "application/octet-stream"
                if item["relay_state"] == "FAILED":
                    return 409, {"ok": False, "error": item["relay_error"] or "Upload failed on child device"}, "application/json; charset=utf-8"
                if item["relay_state"] not in ("REQUESTED", "UPLOADING"):
                    need_upload, _ = self.db.request_child_media(child_id, [media_id])
                    if need_upload:
                        cmd = self.db.enqueue_command(child_id, "TRANSFER_MEDIA", {"media_ids": need_upload})
                        await self.push_to_child(child_id, {"type": "COMMAND", "command": cmd})
                return 202, {"ok": False, "pending": True, "status": item["relay_state"]}, "application/json; charset=utf-8"

            if len(parts) == 7 and parts[4] == "media" and parts[6] == "ack" and method == "POST":
                media_id = parts[5]
                item = self.db.get_child_media_item(child_id, media_id)
                if item and item["relay_path"]:
                    try:
                        Path(item["relay_path"]).unlink(missing_ok=True)
                    except Exception:
                        pass
                stem = self._safe_relay_stem(child_id, media_id)
                for suffix in (".part", ".ready"):
                    try:
                        Path(str(stem) + suffix).unlink(missing_ok=True)
                    except Exception:
                        pass
                self.db.set_media_relay_state(child_id, media_id, "DELIVERED", "", "")
                return 200, {"ok": True}, "application/json; charset=utf-8"

        return 404, {"error": "Parent route not found"}, "application/json; charset=utf-8"

    async def _dispatch_child(
        self,
        method: str,
        path: str,
        body: dict[str, Any],
        child: dict[str, Any],
    ) -> tuple[int, Any, str]:
        cid = child["id"]
        fid = child["family_id"]

        if method == "POST" and path == "/api/child/heartbeat":
            child_state = self.db.update_heartbeat(cid, body)
            child_state["ws_online"] = self.is_child_ws_online(cid)
            policy = self.db.get_policy_for_child(cid, include_pin_verifier=True)
            pending = self.db.get_pending_commands(cid)
            pending_media = self.db.get_requested_media_ids(cid, limit=15)
            await self.push_to_parents(fid, {"type": "CHILD_STATUS", "child": child_state})
            return 200, {
                "ok": True,
                "policy": policy,
                "pending_commands": pending,
                "pending_media_ids": pending_media,
            }, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/child/apps":
            apps = body.get("apps", [])
            if not isinstance(apps, list):
                return 400, {"error": "apps must be a list"}, "application/json; charset=utf-8"
            count = self.db.replace_installed_apps(cid, apps)
            return 200, {"ok": True, "count": count}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/child/usage":
            date_str = str(body.get("date_str", time.strftime("%Y-%m-%d")))
            items = body.get("usage", [])
            if not isinstance(items, list):
                return 400, {"error": "usage must be a list"}, "application/json; charset=utf-8"
            count = self.db.upsert_usage(cid, date_str, items)
            total = self.db.get_today_total_minutes(cid)
            await self.push_to_parents(
                fid,
                {"type": "USAGE_UPDATE", "child_id": cid, "date_str": date_str, "today_minutes": total},
            )
            return 200, {"ok": True, "count": count, "today_minutes": total}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/child/location":
            if "lat" not in body or "lng" not in body:
                return 400, {"error": "lat and lng required"}, "application/json; charset=utf-8"
            loc = self.db.add_location(
                cid,
                float(body["lat"]),
                float(body["lng"]),
                float(body.get("accuracy_m", 0) or 0),
                str(body.get("provider", "")),
            )
            await self.push_to_parents(fid, {"type": "LOCATION_UPDATE", "child_id": cid, "location": loc})
            return 200, {"ok": True, "location": loc}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/child/alert":
            alert_type = str(body.get("alert_type", "INFO"))
            message = str(body.get("message", "")).strip() or alert_type
            meta = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
            alert = self.db.add_alert(cid, alert_type, message, meta)
            await self.push_to_parents(fid, {"type": "ALERT", "child_id": cid, "alert": alert})
            return 200, {"ok": True, "alert": alert}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/child/command-ack":
            cmd_id = str(body.get("command_id", "")).strip()
            status = str(body.get("status", "ACKED")).strip().upper()
            ok = self.db.mark_command_status(cid, cmd_id, status)
            if ok:
                await self.push_to_parents(
                    fid,
                    {"type": "COMMAND_ACK", "child_id": cid, "command_id": cmd_id, "status": status},
                )
            return 200, {"ok": ok}, "application/json; charset=utf-8"

        if method == "POST" and path == "/api/child/media/index":
            items = body.get("items", [])
            if not isinstance(items, list):
                return 400, {"error": "items list required"}, "application/json; charset=utf-8"
            count = self.db.upsert_child_media(cid, items[:100])
            pending_media = self.db.get_requested_media_ids(cid, limit=15)
            await self.push_to_parents(
                fid,
                {"type": "MEDIA_INDEX_UPDATED", "child_id": cid, "count": count},
            )
            return 200, {"ok": True, "count": count, "pending_media_ids": pending_media}, "application/json; charset=utf-8"

        child_parts = [p for p in path.split("/") if p]
        if method == "POST" and len(child_parts) == 5 and child_parts[:3] == ["api", "child", "media"] and child_parts[4] == "failed":
            media_id = child_parts[3]
            err_msg = str(body.get("error", "Upload failed")).strip()[:200]
            stem = self._safe_relay_stem(cid, media_id)
            for suffix in (".part", ".ready"):
                try:
                    Path(str(stem) + suffix).unlink(missing_ok=True)
                except Exception:
                    pass
            self.db.set_media_relay_state(cid, media_id, "FAILED", "", err_msg)
            await self.push_to_parents(
                fid,
                {"type": "MEDIA_FAILED", "child_id": cid, "media_id": media_id, "error": err_msg},
            )
            return 200, {"ok": True}, "application/json; charset=utf-8"

        return 404, {"error": "Child route not found"}, "application/json; charset=utf-8"

    async def _handle_child_media_chunk(
        self,
        child: dict[str, Any],
        media_id: str,
        query: dict[str, list[str]],
        body_bytes: bytes,
    ) -> tuple[int, Any, str]:
        cid = child["id"]
        fid = child["family_id"]
        self._cleanup_relay_cache()
        item = self.db.get_child_media_item(cid, media_id)
        if not item:
            return 404, {"error": "Media item not indexed yet"}, "application/json; charset=utf-8"

        offset = max(0, int(query.get("offset", ["0"])[0] or "0"))
        total = max(0, int(query.get("total", [str(len(body_bytes))])[0] or "0"))
        is_final = query.get("final", ["1"])[0] in ("1", "true", "True")

        if total > MAX_MEDIA_FILE_BYTES or offset + len(body_bytes) > MAX_MEDIA_FILE_BYTES:
            return 413, {"error": "Media file exceeds 200 MB relay cap"}, "application/json; charset=utf-8"

        stem = self._safe_relay_stem(cid, media_id)
        part_path = Path(str(stem) + ".part")
        ready_path = Path(str(stem) + ".ready")

        if offset == 0:
            part_path.unlink(missing_ok=True)
            ready_path.unlink(missing_ok=True)
            self.db.set_media_relay_state(cid, media_id, "UPLOADING", str(part_path), "")

        mode = "r+b" if part_path.exists() else "wb"
        with part_path.open(mode) as fh:
            fh.seek(offset)
            fh.write(body_bytes)

        if is_final:
            part_path.replace(ready_path)
            self.db.set_media_relay_state(cid, media_id, "READY", str(ready_path), "")
            await self.push_to_parents(
                fid,
                {
                    "type": "MEDIA_READY",
                    "child_id": cid,
                    "media_id": media_id,
                    "size_bytes": ready_path.stat().st_size,
                },
            )
            return 200, {"ok": True, "ready": True, "bytes": ready_path.stat().st_size}, "application/json; charset=utf-8"

        return 200, {"ok": True, "ready": False, "received_until": offset + len(body_bytes)}, "application/json; charset=utf-8"

    def _render_status_html(self) -> str:
        fam_count = self.db.conn.execute("SELECT COUNT(*) FROM families").fetchone()[0]
        child_count = self.db.conn.execute("SELECT COUNT(*) FROM children").fetchone()[0]
        online_count = sum(1 for s in self.child_sockets.values() if s)
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SafeNest Control Server</title>
    <style>
    body {{ font-family: monospace; background: #020604; color: #c8facc; margin: 0; padding: 24px; }}
    .card {{ max-width: 580px; margin: 32px auto; background: #07110b; border: 1px solid #00ff66; border-radius: 12px; padding: 24px; box-shadow: 0 0 24px rgba(0,255,102,0.18); }}
    h1 {{ margin: 0 0 8px; color: #00ff66; font-size: 22px; }}
    p {{ color: #6ee7b7; line-height: 1.5; }}
    .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 20px; }}
    .stat {{ background: #020604; border: 1px solid #14532d; border-radius: 8px; padding: 14px; text-align: center; }}
    .num {{ font-size: 24px; font-weight: 700; color: #00ff66; }}
    .lbl {{ font-size: 12px; color: #6ee7b7; margin-top: 4px; }}
    code {{ background: #020604; padding: 2px 6px; border: 1px solid #14532d; border-radius: 4px; color: #00ff66; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>[ SAFENEST // C2 SERVER ONLINE ]</h1>
    <p>&gt; Uplink active for <strong>SafeNest Parent</strong> &amp; <strong>SafeNest Kids</strong> nodes.</p>
    <div class="grid">
      <div class="stat"><div class="num">{html.escape(str(fam_count))}</div><div class="lbl">Families</div></div>
      <div class="stat"><div class="num">{html.escape(str(child_count))}</div><div class="lbl">Paired Devices</div></div>
      <div class="stat"><div class="num">{html.escape(str(online_count))}</div><div class="lbl">Live WebSockets</div></div>
    </div>
    <p style="margin-top:20px;font-size:13px;">Health endpoint: <code>GET /health</code> &middot; WebSocket endpoint: <code>/ws</code></p>
  </div>
</body>
</html>"""


async def main() -> None:
    port = int(os.environ.get("PORT", "8765"))
    host = os.environ.get("HOST", "0.0.0.0")
    db_path = os.environ.get(
        "SAFENEST_DB",
        str(Path(__file__).resolve().parent / "safenest.db"),
    )
    server = SafeNestServer(db_path)
    await server.start(host=host, port=port)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    await stop_event.wait()
    await server.stop()


if __name__ == "__main__":
    asyncio.run(main())

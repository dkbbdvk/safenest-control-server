"""End-to-end automated tests for SafeNest HTTP REST + WebSocket server."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import struct
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from db import _pbkdf2_sha256
from safenest_server import SafeNestServer, encode_ws_frame, read_ws_frame


def encode_masked_ws_frame(opcode: int, payload: bytes) -> bytes:
    """Encode a masked client-to-server RFC 6455 frame."""
    header = bytearray()
    header.append(0x80 | (opcode & 0x0F))
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    mask = secrets.token_bytes(4)
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


class WsTestClient:
    """Minimal asyncio WebSocket client for integration tests."""

    def __init__(self, host: str, port: int, path: str) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self.writer.write(req)
        await self.writer.drain()
        head = await asyncio.wait_for(self.reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        assert b"101 Switching Protocols" in head, f"Unexpected WS handshake: {head!r}"

    async def recv_json(self, timeout: float = 5.0) -> dict:
        assert self.reader is not None
        frame = await asyncio.wait_for(read_ws_frame(self.reader), timeout=timeout)
        assert frame is not None, "WebSocket closed unexpectedly"
        opcode, payload = frame
        assert opcode == 0x1, f"Expected text frame, got opcode={opcode}"
        return json.loads(payload.decode("utf-8"))

    async def send_json(self, data: dict) -> None:
        assert self.writer is not None
        raw = json.dumps(data).encode("utf-8")
        self.writer.write(encode_masked_ws_frame(0x1, raw))
        await self.writer.drain()

    async def close(self) -> None:
        if self.writer:
            try:
                self.writer.write(encode_masked_ws_frame(0x8, b""))
                await self.writer.drain()
                self.writer.close()
            except Exception:
                pass


class SafeNestServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test.db"
        self.server = SafeNestServer(self.db_path)
        self.port = await self.server.start(host="127.0.0.1", port=0)
        self.base_url = f"http://127.0.0.1:{self.port}"

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.tmpdir.cleanup()

    def _http(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        token: str | None = None,
    ) -> tuple[int, dict]:
        def _sync() -> tuple[int, dict]:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            req = urllib.request.Request(f"{self.base_url}{path}", data=data, method=method)
            if data is not None:
                req.add_header("Content-Type", "application/json")
            if token:
                req.add_header("Authorization", f"Bearer {token}")
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                with err:
                    return err.code, json.loads(err.read().decode("utf-8"))

        return _sync()

    async def _http_async(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        token: str | None = None,
    ) -> tuple[int, dict]:
        return await asyncio.to_thread(self._http, method, path, body, token)

    async def test_full_parent_child_lifecycle_and_realtime_ws(self) -> None:
        # 1. Health check
        status, health = await self._http_async("GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(health["ok"])

        # 2. Create family
        status, fam = await self._http_async(
            "POST",
            "/api/family/create",
            {"family_name": "Sharma Family", "pin": "2580"},
        )
        self.assertEqual(status, 201)
        parent_token = fam["parent_token"]
        family_id = fam["family_id"]
        pairing_code = fam["pairing_code"]
        self.assertEqual(len(pairing_code), 6)

        # 3. Verify wrong login fails, right login works
        status, _ = await self._http_async(
            "POST",
            "/api/family/login",
            {"family_id": family_id, "pin": "0000"},
        )
        self.assertEqual(status, 401)

        status, login_res = await self._http_async(
            "POST",
            "/api/family/login",
            {"family_id": family_id, "pin": "2580"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(login_res["parent_token"], parent_token)

        # 4. Pair child device
        status, child_pair = await self._http_async(
            "POST",
            "/api/child/pair",
            {
                "pairing_code": pairing_code,
                "device_name": "Aarav Phone",
                "model": "Pixel 8",
                "android_version": "15",
            },
        )
        self.assertEqual(status, 201)
        child_id = child_pair["child_id"]
        child_token = child_pair["child_token"]
        self.assertIn("pin_hash", child_pair["policy"])

        # Same active pairing code can pair unlimited child devices; invalid code fails
        status, second_pair = await self._http_async(
            "POST",
            "/api/child/pair",
            {"pairing_code": pairing_code, "device_name": "Second Phone"},
        )
        self.assertEqual(status, 201)
        self.assertNotEqual(second_pair["child_id"], child_id)

        status, _ = await self._http_async(
            "POST",
            "/api/child/pair",
            {"pairing_code": "INVALID", "device_name": "Bad"},
        )
        self.assertEqual(status, 400)

        # Child token cannot access parent endpoints
        status, _ = await self._http_async(
            "GET",
            "/api/family/overview",
            token=child_token,
        )
        self.assertEqual(status, 401)

        # 5. Connect Parent & Child WebSockets
        parent_ws = WsTestClient("127.0.0.1", self.port, f"/ws?role=parent&token={parent_token}")
        await parent_ws.connect()
        p_welcome = await parent_ws.recv_json()
        self.assertEqual(p_welcome["type"], "WELCOME")

        child_ws = WsTestClient("127.0.0.1", self.port, f"/ws?role=child&token={child_token}")
        await child_ws.connect()
        c_welcome = await child_ws.recv_json()
        self.assertEqual(c_welcome["type"], "WELCOME")

        # Parent receives CHILD_ONLINE notification
        p_online = await parent_ws.recv_json()
        self.assertEqual(p_online["type"], "CHILD_ONLINE")
        self.assertTrue(p_online["online"])

        # 6. Child uploads installed apps, usage, location, alert
        status, apps_res = await self._http_async(
            "POST",
            "/api/child/apps",
            {
                "apps": [
                    {"package_name": "com.google.android.youtube", "app_name": "YouTube", "is_system": False},
                    {"package_name": "com.dts.freefireth", "app_name": "Free Fire", "is_system": False},
                ]
            },
            token=child_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(apps_res["count"], 2)

        status, usage_res = await self._http_async(
            "POST",
            "/api/child/usage",
            {
                "date_str": "2026-12-28",
                "usage": [
                    {"package_name": "com.google.android.youtube", "app_name": "YouTube", "minutes_used": 45},
                    {"package_name": "com.dts.freefireth", "app_name": "Free Fire", "minutes_used": 25},
                ],
            },
            token=child_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(usage_res["today_minutes"], 70)
        p_usage = await parent_ws.recv_json()
        self.assertEqual(p_usage["type"], "USAGE_UPDATE")

        status, _ = await self._http_async(
            "POST",
            "/api/child/location",
            {"lat": 28.6139, "lng": 77.2090, "accuracy_m": 12.5, "provider": "gps"},
            token=child_token,
        )
        self.assertEqual(status, 200)
        p_loc = await parent_ws.recv_json()
        self.assertEqual(p_loc["type"], "LOCATION_UPDATE")
        self.assertAlmostEqual(p_loc["location"]["lat"], 28.6139, places=4)

        status, _ = await self._http_async(
            "POST",
            "/api/child/alert",
            {"alert_type": "TAMPER_ATTEMPT", "message": "Opened Device Admin settings"},
            token=child_token,
        )
        self.assertEqual(status, 200)
        p_alert = await parent_ws.recv_json()
        self.assertEqual(p_alert["type"], "ALERT")

        # 7. Parent updates policy -> Child receives POLICY_UPDATED over WS
        status, pol_res = await self._http_async(
            "PUT",
            f"/api/parent/child/{child_id}/policy",
            {
                "daily_limit_minutes": 120,
                "bedtime_enabled": True,
                "bedtime_start": "21:30",
                "bedtime_end": "06:30",
                "blocked_packages": ["com.dts.freefireth"],
                "app_limits": {"com.google.android.youtube": 30},
                "blocked_domains": ["tiktok.com", "reddit.com"],
                "block_adult_categories": True,
                "uninstall_protection": True,
            },
            token=parent_token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(pol_res["delivered_live"])
        c_pol = await child_ws.recv_json()
        self.assertEqual(c_pol["type"], "POLICY_UPDATED")
        self.assertIn("com.dts.freefireth", c_pol["policy"]["blocked_packages"])
        self.assertEqual(c_pol["policy"]["app_limits"]["com.google.android.youtube"], 30)

        # 8. Parent sends LOCK_NOW & GRANT_BONUS commands
        status, lock_res = await self._http_async(
            "POST",
            f"/api/parent/child/{child_id}/command",
            {"command_type": "LOCK_NOW", "payload": {}},
            token=parent_token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(lock_res["delivered_live"])
        c_lock = await child_ws.recv_json()
        self.assertEqual(c_lock["type"], "COMMAND")
        self.assertEqual(c_lock["command"]["command_type"], "LOCK_NOW")
        self.assertEqual(c_lock["policy"]["force_lock_until"], -1)

        # Child ACKs via WS -> Parent sees COMMAND_ACK
        await child_ws.send_json({"type": "ACK", "command_id": c_lock["command"]["id"], "status": "ACKED"})
        p_ack = await parent_ws.recv_json()
        self.assertEqual(p_ack["type"], "COMMAND_ACK")
        self.assertEqual(p_ack["status"], "ACKED")

        # Parent grants +15 bonus minutes
        status, bonus_res = await self._http_async(
            "POST",
            f"/api/parent/child/{child_id}/command",
            {"command_type": "GRANT_BONUS", "payload": {"minutes": 15}},
            token=parent_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(bonus_res["policy"]["bonus_minutes_today"], 15)
        self.assertEqual(bonus_res["policy"]["force_lock_until"], 0)
        _ = await child_ws.recv_json()

        # 9. Verify full snapshot endpoint for Parent
        status, snap = await self._http_async(
            "GET",
            f"/api/parent/child/{child_id}?date=2026-12-28",
            token=parent_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(snap["installed_apps"]), 2)
        self.assertEqual(len(snap["usage"]), 2)
        self.assertEqual(len(snap["locations"]), 1)
        self.assertGreaterEqual(len(snap["alerts"]), 2)

        # Broadcast notice to all paired children -> live child receives SEND_NOTICE
        status, notice_res = await self._http_async(
            "POST",
            "/api/parent/notice",
            {"title": "HOMEWORK", "message": "Stop gaming and study now!"},
            token=parent_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(notice_res["sent_count"], 2)
        c_notice = await child_ws.recv_json()
        self.assertEqual(c_notice["type"], "COMMAND")
        self.assertEqual(c_notice["command"]["command_type"], "SEND_NOTICE")
        self.assertEqual(c_notice["command"]["payload"]["title"], "HOMEWORK")

        await child_ws.close()
        await parent_ws.close()

    async def test_restore_after_ephemeral_db_reset(self) -> None:
        # Simulate restoring family + 2 children onto a fresh/restarted DB
        status, hijack_attempt = await self._http_async(
            "POST",
            "/api/family/restore",
            {
                "family_id": "fam_custom01",
                "family_name": "Hacker Family",
                "parent_token": "tok_parent_custom_1",
                "pin_salt": "00112233445566778899aabbccddeeff",
                "pin_hash": "deadbeef" * 8,
                "children": [
                    {"id": "child_a", "name": "Phone A", "model": "Redmi"},
                    {"id": "child_b", "name": "Phone B", "model": "Realme"},
                ],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(hijack_attempt["children"]), 2)

        # Wrong token cannot hijack existing family_id
        status, bad_restore = await self._http_async(
            "POST",
            "/api/family/restore",
            {
                "family_id": "fam_custom01",
                "family_name": "Evil",
                "parent_token": "wrong_token",
                "pin_salt": "00112233445566778899aabbccddeeff",
                "pin_hash": "deadbeef" * 8,
            },
        )
        self.assertEqual(status, 403)
        self.assertIn("error", bad_restore)

        # Child device re-binds its own token after server restart
        status, child_restore = await self._http_async(
            "POST",
            "/api/child/restore",
            {
                "child_id": "child_a",
                "child_token": "tok_child_a_secret",
                "family_id": "fam_custom01",
                "device_name": "Phone A",
                "model": "Redmi",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(child_restore["family_id"], "fam_custom01")

        # Restored child token now authenticates heartbeat
        status, hb = await self._http_async(
            "POST",
            "/api/child/heartbeat",
            {"battery_pct": 88},
            token="tok_child_a_secret",
        )
        self.assertEqual(status, 200)
        self.assertTrue(hb["ok"])

    async def test_pbkdf2_rfc_vectors_and_pin_rotation(self) -> None:
        self.assertEqual(
            _pbkdf2_sha256(b"password", b"salt", 1, 32).hex(),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
        )
        self.assertEqual(
            _pbkdf2_sha256(b"password", b"salt", 2, 32).hex(),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
        )

        status, fam = await self._http_async(
            "POST",
            "/api/family/create",
            {"family_name": "Verma Family", "pin": "1111"},
        )
        self.assertEqual(status, 201)
        token = fam["parent_token"]

        status, res = await self._http_async(
            "POST",
            "/api/family/change-pin",
            {"old_pin": "1111", "new_pin": "9876"},
            token=token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(res["ok"])

        status, verify_old = await self._http_async(
            "POST", "/api/family/verify-pin", {"pin": "1111"}, token=token
        )
        self.assertEqual(status, 200)
        self.assertFalse(verify_old["ok"])

        status, verify_new = await self._http_async(
            "POST", "/api/family/verify-pin", {"pin": "9876"}, token=token
        )
        self.assertEqual(status, 200)
        self.assertTrue(verify_new["ok"])

        status, code_res = await self._http_async(
            "POST", "/api/family/pairing-code", {}, token=token
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(code_res["code"]), 6)


if __name__ == "__main__":
    unittest.main()

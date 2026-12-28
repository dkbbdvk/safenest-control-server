"""SQLite persistence layer for the SafeNest Parental Control server."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import time
from pathlib import Path
from typing import Any


PBKDF2_ITERATIONS = 5_000


def now_ms() -> int:
    return int(time.time() * 1000)


def _pbkdf2_sha256(password: bytes, salt: bytes, iterations: int, dklen: int = 32) -> bytes:
    """RFC 2898 PBKDF2-HMAC-SHA256 with pure-Python fallback for stripped OpenSSL builds."""
    pbkdf2_fn = getattr(hashlib, "pbkdf2_hmac", None)
    if pbkdf2_fn is not None:
        return pbkdf2_fn("sha256", password, salt, iterations, dklen)

    derived = bytearray()
    block_index = 1
    while len(derived) < dklen:
        u = hmac.new(password, salt + struct.pack(">I", block_index), hashlib.sha256).digest()
        t = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac.new(password, u, hashlib.sha256).digest()
            for j in range(len(t)):
                t[j] ^= u[j]
        derived.extend(t)
        block_index += 1
    return bytes(derived[:dklen])


def hash_pin(pin: str, salt: str | None = None) -> tuple[str, str]:
    """Return (salt_hex, hash_hex) using PBKDF2-HMAC-SHA256."""
    use_salt = salt or secrets.token_hex(16)
    digest = _pbkdf2_sha256(
        pin.encode("utf-8"),
        bytes.fromhex(use_salt),
        PBKDF2_ITERATIONS,
    )
    return use_salt, digest.hex()


def verify_pin_hash(pin: str, salt_hex: str, expected_hash_hex: str) -> bool:
    _, computed = hash_pin(pin, salt_hex)
    return hmac.compare_digest(computed, expected_hash_hex)


def generate_pairing_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(6))


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def generate_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


class SafeNestDB:
    """SQLite database manager for SafeNest."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS families (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                pin_hash TEXT NOT NULL,
                pin_salt TEXT NOT NULL,
                parent_token TEXT UNIQUE NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pairing_codes (
                code TEXT PRIMARY KEY,
                family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL,
                used_by_child_id TEXT
            );

            CREATE TABLE IF NOT EXISTS children (
                id TEXT PRIMARY KEY,
                family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                model TEXT NOT NULL DEFAULT '',
                android_version TEXT NOT NULL DEFAULT '',
                child_token TEXT UNIQUE NOT NULL,
                battery_pct INTEGER NOT NULL DEFAULT -1,
                is_charging INTEGER NOT NULL DEFAULT 0,
                is_screen_on INTEGER NOT NULL DEFAULT 0,
                is_locked_now INTEGER NOT NULL DEFAULT 0,
                alarm_active INTEGER NOT NULL DEFAULT 0,
                vpn_active INTEGER NOT NULL DEFAULT 0,
                admin_active INTEGER NOT NULL DEFAULT 0,
                accessibility_active INTEGER NOT NULL DEFAULT 0,
                usage_access_active INTEGER NOT NULL DEFAULT 0,
                location_perm_active INTEGER NOT NULL DEFAULT 0,
                media_perm_active INTEGER NOT NULL DEFAULT 0,
                device_owner_active INTEGER NOT NULL DEFAULT 0,
                last_seen_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policies (
                child_id TEXT PRIMARY KEY REFERENCES children(id) ON DELETE CASCADE,
                daily_limit_minutes INTEGER NOT NULL DEFAULT 180,
                bonus_minutes_today INTEGER NOT NULL DEFAULT 0,
                bonus_date TEXT NOT NULL DEFAULT '',
                bedtime_enabled INTEGER NOT NULL DEFAULT 0,
                bedtime_start TEXT NOT NULL DEFAULT '22:00',
                bedtime_end TEXT NOT NULL DEFAULT '06:30',
                blocked_packages_json TEXT NOT NULL DEFAULT '[]',
                app_limits_json TEXT NOT NULL DEFAULT '{}',
                blocked_domains_json TEXT NOT NULL DEFAULT '[]',
                safe_search_enabled INTEGER NOT NULL DEFAULT 1,
                block_adult_categories INTEGER NOT NULL DEFAULT 1,
                uninstall_protection INTEGER NOT NULL DEFAULT 1,
                force_lock_until INTEGER NOT NULL DEFAULT 0,
                auto_media_sync INTEGER NOT NULL DEFAULT 0,
                hard_lock_enabled INTEGER NOT NULL DEFAULT 0,
                focus_until INTEGER NOT NULL DEFAULT 0,
                focus_allowed_packages_json TEXT NOT NULL DEFAULT '[]',
                geofence_enabled INTEGER NOT NULL DEFAULT 0,
                geofence_name TEXT NOT NULL DEFAULT 'Home',
                geofence_lat REAL NOT NULL DEFAULT 0,
                geofence_lng REAL NOT NULL DEFAULT 0,
                geofence_radius_m INTEGER NOT NULL DEFAULT 300,
                break_interval_minutes INTEGER NOT NULL DEFAULT 0,
                bedtime_warning_enabled INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS revoked_children (
                child_id TEXT PRIMARY KEY,
                revoked_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS installed_apps (
                child_id TEXT NOT NULL REFERENCES children(id) ON DELETE CASCADE,
                package_name TEXT NOT NULL,
                app_name TEXT NOT NULL,
                is_system INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (child_id, package_name)
            );

            CREATE TABLE IF NOT EXISTS usage_logs (
                child_id TEXT NOT NULL REFERENCES children(id) ON DELETE CASCADE,
                date_str TEXT NOT NULL,
                package_name TEXT NOT NULL,
                app_name TEXT NOT NULL,
                minutes_used INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (child_id, date_str, package_name)
            );

            CREATE TABLE IF NOT EXISTS locations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                child_id TEXT NOT NULL REFERENCES children(id) ON DELETE CASCADE,
                lat REAL NOT NULL,
                lng REAL NOT NULL,
                accuracy_m REAL NOT NULL DEFAULT 0,
                provider TEXT NOT NULL DEFAULT '',
                recorded_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS commands (
                id TEXT PRIMARY KEY,
                child_id TEXT NOT NULL REFERENCES children(id) ON DELETE CASCADE,
                command_type TEXT NOT NULL,
                payload_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'PENDING',
                created_at INTEGER NOT NULL,
                acked_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                child_id TEXT NOT NULL REFERENCES children(id) ON DELETE CASCADE,
                alert_type TEXT NOT NULL,
                message TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at INTEGER NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS child_media (
                child_id TEXT NOT NULL REFERENCES children(id) ON DELETE CASCADE,
                media_id TEXT NOT NULL,
                media_type TEXT NOT NULL,
                display_name TEXT NOT NULL,
                mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
                size_bytes INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                date_taken_ms INTEGER NOT NULL DEFAULT 0,
                thumb_b64 TEXT NOT NULL DEFAULT '',
                relay_state TEXT NOT NULL DEFAULT 'INDEXED',
                relay_path TEXT NOT NULL DEFAULT '',
                relay_error TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (child_id, media_id)
            );

            CREATE INDEX IF NOT EXISTS idx_locations_child_time ON locations(child_id, recorded_at DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_child_time ON alerts(child_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_commands_child_status ON commands(child_id, status, created_at ASC);
            CREATE INDEX IF NOT EXISTS idx_child_media_time ON child_media(child_id, date_taken_ms DESC);
            """
        )
        # Safe additive migrations for pre-existing DBs
        for alter_sql in (
            "ALTER TABLE children ADD COLUMN media_perm_active INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE children ADD COLUMN device_owner_active INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE policies ADD COLUMN auto_media_sync INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE policies ADD COLUMN hard_lock_enabled INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE policies ADD COLUMN focus_until INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE policies ADD COLUMN focus_allowed_packages_json TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE policies ADD COLUMN geofence_enabled INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE policies ADD COLUMN geofence_name TEXT NOT NULL DEFAULT 'Home'",
            "ALTER TABLE policies ADD COLUMN geofence_lat REAL NOT NULL DEFAULT 0",
            "ALTER TABLE policies ADD COLUMN geofence_lng REAL NOT NULL DEFAULT 0",
            "ALTER TABLE policies ADD COLUMN geofence_radius_m INTEGER NOT NULL DEFAULT 300",
            "ALTER TABLE policies ADD COLUMN break_interval_minutes INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE policies ADD COLUMN bedtime_warning_enabled INTEGER NOT NULL DEFAULT 1",
        ):
            try:
                self.conn.execute(alter_sql)
            except sqlite3.OperationalError:
                pass
        self.conn.commit()

    # ---------- Family & Auth ----------

    def create_family(self, name: str, pin: str) -> dict[str, Any]:
        family_id = generate_id("fam")
        pin_salt, pin_hash = hash_pin(pin)
        parent_token = generate_token()
        ts = now_ms()
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO families (id, name, pin_hash, pin_salt, parent_token, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (family_id, name.strip(), pin_hash, pin_salt, parent_token, ts),
            )
        pairing = self.create_pairing_code(family_id)
        return {
            "family_id": family_id,
            "family_name": name.strip(),
            "parent_token": parent_token,
            "pin_salt": pin_salt,
            "pin_hash": pin_hash,
            "pairing_code": pairing["code"],
            "pairing_expires_at": pairing["expires_at"],
        }

    def login_family(self, family_id: str, pin: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM families WHERE id = ?",
            (family_id.strip(),),
        ).fetchone()
        if not row or not verify_pin_hash(pin, row["pin_salt"], row["pin_hash"]):
            return None
        return {
            "family_id": row["id"],
            "family_name": row["name"],
            "parent_token": row["parent_token"],
            "pin_salt": row["pin_salt"],
            "pin_hash": row["pin_hash"],
        }

    def get_family_by_token(self, token: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM families WHERE parent_token = ?",
            (token,),
        ).fetchone()
        return dict(row) if row else None

    def get_family_by_id(self, family_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM families WHERE id = ?",
            (family_id,),
        ).fetchone()
        return dict(row) if row else None

    def verify_family_pin(self, family_id: str, pin: str) -> bool:
        row = self.conn.execute(
            "SELECT pin_salt, pin_hash FROM families WHERE id = ?",
            (family_id,),
        ).fetchone()
        if not row:
            return False
        return verify_pin_hash(pin, row["pin_salt"], row["pin_hash"])

    def change_family_pin(self, family_id: str, new_pin: str) -> tuple[str, str]:
        pin_salt, pin_hash = hash_pin(new_pin)
        with self.conn:
            self.conn.execute(
                "UPDATE families SET pin_hash = ?, pin_salt = ? WHERE id = ?",
                (pin_hash, pin_salt, family_id),
            )
            self.conn.execute(
                "UPDATE policies SET updated_at = ? WHERE child_id IN (SELECT id FROM children WHERE family_id = ?)",
                (now_ms(), family_id),
            )
        return pin_salt, pin_hash

    def create_pairing_code(self, family_id: str, ttl_seconds: int = 86400) -> dict[str, Any]:
        ts = now_ms()
        expires_at = ts + ttl_seconds * 1000
        for _ in range(10):
            code = generate_pairing_code()
            exists = self.conn.execute(
                "SELECT code FROM pairing_codes WHERE code = ?",
                (code,),
            ).fetchone()
            if not exists:
                with self.conn:
                    self.conn.execute(
                        "DELETE FROM pairing_codes WHERE expires_at < ? OR family_id = ?",
                        (ts, family_id),
                    )
                    self.conn.execute(
                        "INSERT INTO pairing_codes (code, family_id, expires_at) VALUES (?, ?, ?)",
                        (code, family_id, expires_at),
                    )
                return {"code": code, "expires_at": expires_at}
        raise RuntimeError("Could not allocate unique pairing code")

    # ---------- Child Pairing & Lookup ----------

    def pair_child(
        self,
        pairing_code: str,
        device_name: str,
        model: str = "",
        android_version: str = "",
    ) -> dict[str, Any] | None:
        code = pairing_code.strip().upper()
        ts = now_ms()
        row = self.conn.execute(
            "SELECT * FROM pairing_codes WHERE code = ?",
            (code,),
        ).fetchone()
        if not row or row["expires_at"] < ts:
            return None

        family = self.get_family_by_id(row["family_id"])
        if not family:
            return None

        child_id = generate_id("child")
        child_token = generate_token()
        clean_name = device_name.strip() or model.strip() or "Child Device"
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO children (
                    id, family_id, name, model, android_version, child_token, last_seen_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    child_id,
                    family["id"],
                    clean_name,
                    model.strip(),
                    android_version.strip(),
                    child_token,
                    ts,
                    ts,
                ),
            )
            self.conn.execute(
                "INSERT INTO policies (child_id, updated_at) VALUES (?, ?)",
                (child_id, ts),
            )
        self.add_alert(
            child_id,
            "DEVICE_PAIRED",
            f"{clean_name} paired with family {family['name']}.",
            {"model": model, "android_version": android_version},
        )
        return {
            "child_id": child_id,
            "child_token": child_token,
            "family_id": family["id"],
            "family_name": family["name"],
            "child_name": clean_name,
            "policy": self.get_policy_for_child(child_id, include_pin_verifier=True),
        }

    def restore_family_and_children(
        self,
        family_id: str,
        family_name: str,
        parent_token: str,
        pin_salt: str,
        pin_hash: str,
        children_data: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        existing = self.get_family_by_id(family_id)
        if existing:
            if not hmac.compare_digest(existing["parent_token"], parent_token):
                return None
        else:
            ts = now_ms()
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO families (id, name, pin_hash, pin_salt, parent_token, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (family_id, family_name.strip() or "Family", pin_hash, pin_salt, parent_token, ts),
                )

        for item in children_data:
            cid = str(item.get("id", "")).strip()
            if not cid:
                continue
            c_exists = self.get_child(cid)
            if not c_exists:
                ts = now_ms()
                temp_tok = str(item.get("child_token", "")).strip() or generate_token()
                with self.conn:
                    self.conn.execute(
                        """
                        INSERT INTO children (
                            id, family_id, name, model, android_version, child_token, last_seen_at, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            cid,
                            family_id,
                            str(item.get("name", "Child Device")).strip() or "Child Device",
                            str(item.get("model", "")).strip(),
                            str(item.get("android_version", "")).strip(),
                            temp_tok,
                            int(item.get("last_seen_at", 0) or 0),
                            ts,
                        ),
                    )
                    self.conn.execute(
                        "INSERT OR IGNORE INTO policies (child_id, updated_at) VALUES (?, ?)",
                        (cid, ts),
                    )
                if isinstance(item.get("policy"), dict):
                    self.update_policy(cid, item["policy"])
        return {
            "family_id": family_id,
            "family_name": family_name.strip() or "Family",
            "children": self.list_children_for_family(family_id),
        }

    def restore_child(
        self,
        child_id: str,
        child_token: str,
        family_id: str,
        device_name: str,
        model: str = "",
        android_version: str = "",
    ) -> dict[str, Any] | None:
        family = self.get_family_by_id(family_id)
        if not family:
            return None
        existing = self.get_child(child_id)
        if existing:
            if existing["family_id"] != family_id:
                return None
            # Allow the physical child phone holding this child_id to re-bind its token if it was restored via parent cache
            if not hmac.compare_digest(existing["child_token"], child_token):
                if existing["last_seen_at"] == 0:
                    with self.conn:
                        self.conn.execute(
                            "UPDATE children SET child_token = ? WHERE id = ?",
                            (child_token, child_id),
                        )
                else:
                    return None
        else:
            ts = now_ms()
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO children (
                        id, family_id, name, model, android_version, child_token, last_seen_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        child_id,
                        family_id,
                        device_name.strip() or model.strip() or "Child Device",
                        model.strip(),
                        android_version.strip(),
                        child_token,
                        ts,
                        ts,
                    ),
                )
                self.conn.execute(
                    "INSERT OR IGNORE INTO policies (child_id, updated_at) VALUES (?, ?)",
                    (child_id, ts),
                )
        return {
            "child_id": child_id,
            "family_id": family_id,
            "family_name": family["name"],
            "policy": self.get_policy_for_child(child_id, include_pin_verifier=True),
        }

    def get_child_by_token(self, token: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM children WHERE child_token = ?",
            (token,),
        ).fetchone()
        return dict(row) if row else None

    def get_child(self, child_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM children WHERE id = ?",
            (child_id,),
        ).fetchone()
        return dict(row) if row else None

    def list_children_for_family(self, family_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM children WHERE family_id = ? ORDER BY created_at ASC",
            (family_id,),
        ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = self._sanitize_child(dict(row))
            item["latest_location"] = self.get_latest_location(row["id"])
            item["unread_alerts"] = self.count_unread_alerts(row["id"])
            item["today_minutes"] = self.get_today_total_minutes(row["id"])
            item["policy"] = self.get_policy_for_child(row["id"], include_pin_verifier=False)
            result.append(item)
        return result

    def delete_child(self, child_id: str, revoke: bool = True) -> bool:
        ts = now_ms()
        with self.conn:
            if revoke:
                self.conn.execute(
                    "INSERT OR REPLACE INTO revoked_children (child_id, revoked_at) VALUES (?, ?)",
                    (child_id, ts),
                )
            cur = self.conn.execute("DELETE FROM children WHERE id = ?", (child_id,))
        return cur.rowcount > 0

    def is_child_revoked(self, child_id: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM revoked_children WHERE child_id = ?",
            (child_id,),
        ).fetchone()
        return row is not None

    def rename_child(self, child_id: str, new_name: str) -> dict[str, Any] | None:
        clean = new_name.strip()[:60]
        if not clean:
            return None
        with self.conn:
            cur = self.conn.execute("UPDATE children SET name = ? WHERE id = ?", (clean, child_id))
        if cur.rowcount <= 0:
            return None
        row = self.get_child(child_id)
        return self._sanitize_child(row) if row else None

    @staticmethod
    def _sanitize_child(child: dict[str, Any]) -> dict[str, Any]:
        sanitized = dict(child)
        sanitized.pop("child_token", None)
        for bool_col in (
            "is_charging",
            "is_screen_on",
            "is_locked_now",
            "alarm_active",
            "vpn_active",
            "admin_active",
            "accessibility_active",
            "usage_access_active",
            "location_perm_active",
            "media_perm_active",
            "device_owner_active",
        ):
            sanitized[bool_col] = bool(sanitized.get(bool_col, 0))
        return sanitized

    # ---------- Policies ----------

    def get_policy_for_child(
        self, child_id: str, include_pin_verifier: bool = False
    ) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM policies WHERE child_id = ?",
            (child_id,),
        ).fetchone()
        if not row:
            return None
        today_str = time.strftime("%Y-%m-%d")
        bonus_minutes = row["bonus_minutes_today"] if row["bonus_date"] == today_str else 0
        policy: dict[str, Any] = {
            "child_id": row["child_id"],
            "daily_limit_minutes": row["daily_limit_minutes"],
            "bonus_minutes_today": bonus_minutes,
            "bonus_date": today_str if bonus_minutes > 0 else row["bonus_date"],
            "bedtime_enabled": bool(row["bedtime_enabled"]),
            "bedtime_start": row["bedtime_start"],
            "bedtime_end": row["bedtime_end"],
            "blocked_packages": json.loads(row["blocked_packages_json"] or "[]"),
            "app_limits": json.loads(row["app_limits_json"] or "{}"),
            "blocked_domains": json.loads(row["blocked_domains_json"] or "[]"),
            "safe_search_enabled": bool(row["safe_search_enabled"]),
            "block_adult_categories": bool(row["block_adult_categories"]),
            "uninstall_protection": bool(row["uninstall_protection"]),
            "force_lock_until": row["force_lock_until"],
            "auto_media_sync": bool(row["auto_media_sync"]),
            "hard_lock_enabled": bool(row["hard_lock_enabled"]),
            "focus_until": row["focus_until"],
            "focus_allowed_packages": json.loads(row["focus_allowed_packages_json"] or "[]"),
            "geofence_enabled": bool(row["geofence_enabled"]),
            "geofence_name": row["geofence_name"] or "Home",
            "geofence_lat": float(row["geofence_lat"] or 0.0),
            "geofence_lng": float(row["geofence_lng"] or 0.0),
            "geofence_radius_m": int(row["geofence_radius_m"] or 300),
            "break_interval_minutes": int(row["break_interval_minutes"] or 0),
            "bedtime_warning_enabled": bool(row["bedtime_warning_enabled"]),
            "updated_at": row["updated_at"],
        }
        if include_pin_verifier:
            fam = self.conn.execute(
                """
                SELECT f.pin_salt, f.pin_hash
                FROM families f
                JOIN children c ON c.family_id = f.id
                WHERE c.id = ?
                """,
                (child_id,),
            ).fetchone()
            if fam:
                policy["pin_salt"] = fam["pin_salt"]
                policy["pin_hash"] = fam["pin_hash"]
                policy["pin_iterations"] = PBKDF2_ITERATIONS
        return policy

    def update_policy(self, child_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_policy_for_child(child_id, include_pin_verifier=False)
        if not existing:
            return None

        today_str = time.strftime("%Y-%m-%d")
        daily_limit = max(0, int(updates.get("daily_limit_minutes", existing["daily_limit_minutes"])))
        bonus_minutes = existing["bonus_minutes_today"]
        bonus_date = existing["bonus_date"]
        if "bonus_minutes_today" in updates:
            bonus_minutes = max(0, int(updates["bonus_minutes_today"]))
            bonus_date = today_str

        bedtime_enabled = 1 if updates.get("bedtime_enabled", existing["bedtime_enabled"]) else 0
        bedtime_start = str(updates.get("bedtime_start", existing["bedtime_start"]))[:5]
        bedtime_end = str(updates.get("bedtime_end", existing["bedtime_end"]))[:5]

        blocked_packages = updates.get("blocked_packages", existing["blocked_packages"])
        if not isinstance(blocked_packages, list):
            blocked_packages = existing["blocked_packages"]
        blocked_packages = sorted({str(p).strip() for p in blocked_packages if str(p).strip()})

        raw_limits = updates.get("app_limits", existing["app_limits"])
        app_limits: dict[str, int] = {}
        if isinstance(raw_limits, dict):
            for pkg, mins in raw_limits.items():
                pkg_clean = str(pkg).strip()
                if pkg_clean:
                    try:
                        val = int(mins)
                        if val > 0:
                            app_limits[pkg_clean] = val
                    except (TypeError, ValueError):
                        pass

        blocked_domains = updates.get("blocked_domains", existing["blocked_domains"])
        if not isinstance(blocked_domains, list):
            blocked_domains = existing["blocked_domains"]
        blocked_domains = sorted(
            {
                str(d).strip().lower().lstrip("*.")
                for d in blocked_domains
                if str(d).strip()
            }
        )

        safe_search = 1 if updates.get("safe_search_enabled", existing["safe_search_enabled"]) else 0
        block_adult = 1 if updates.get("block_adult_categories", existing["block_adult_categories"]) else 0
        uninstall_prot = 1 if updates.get("uninstall_protection", existing["uninstall_protection"]) else 0
        force_lock_until = int(updates.get("force_lock_until", existing["force_lock_until"]))
        auto_media_sync = 1 if updates.get("auto_media_sync", existing["auto_media_sync"]) else 0
        hard_lock_enabled = 1 if updates.get("hard_lock_enabled", existing["hard_lock_enabled"]) else 0
        focus_until = int(updates.get("focus_until", existing["focus_until"]))
        raw_focus_pkgs = updates.get("focus_allowed_packages", existing["focus_allowed_packages"])
        if not isinstance(raw_focus_pkgs, list):
            raw_focus_pkgs = existing["focus_allowed_packages"]
        focus_allowed = sorted({str(p).strip() for p in raw_focus_pkgs if str(p).strip()})

        geofence_enabled = 1 if updates.get("geofence_enabled", existing["geofence_enabled"]) else 0
        geofence_name = str(updates.get("geofence_name", existing["geofence_name"]))[:40] or "Home"
        geofence_lat = float(updates.get("geofence_lat", existing["geofence_lat"]) or 0.0)
        geofence_lng = float(updates.get("geofence_lng", existing["geofence_lng"]) or 0.0)
        geofence_radius_m = max(100, min(50000, int(updates.get("geofence_radius_m", existing["geofence_radius_m"]) or 300)))
        break_interval_minutes = max(0, min(180, int(updates.get("break_interval_minutes", existing["break_interval_minutes"]) or 0)))
        bedtime_warning_enabled = 1 if updates.get("bedtime_warning_enabled", existing["bedtime_warning_enabled"]) else 0
        ts = now_ms()

        with self.conn:
            self.conn.execute(
                """
                UPDATE policies
                SET daily_limit_minutes = ?,
                    bonus_minutes_today = ?,
                    bonus_date = ?,
                    bedtime_enabled = ?,
                    bedtime_start = ?,
                    bedtime_end = ?,
                    blocked_packages_json = ?,
                    app_limits_json = ?,
                    blocked_domains_json = ?,
                    safe_search_enabled = ?,
                    block_adult_categories = ?,
                    uninstall_protection = ?,
                    force_lock_until = ?,
                    auto_media_sync = ?,
                    hard_lock_enabled = ?,
                    focus_until = ?,
                    focus_allowed_packages_json = ?,
                    geofence_enabled = ?,
                    geofence_name = ?,
                    geofence_lat = ?,
                    geofence_lng = ?,
                    geofence_radius_m = ?,
                    break_interval_minutes = ?,
                    bedtime_warning_enabled = ?,
                    updated_at = ?
                WHERE child_id = ?
                """,
                (
                    daily_limit,
                    bonus_minutes,
                    bonus_date,
                    bedtime_enabled,
                    bedtime_start,
                    bedtime_end,
                    json.dumps(blocked_packages),
                    json.dumps(app_limits),
                    json.dumps(blocked_domains),
                    safe_search,
                    block_adult,
                    uninstall_prot,
                    force_lock_until,
                    auto_media_sync,
                    hard_lock_enabled,
                    focus_until,
                    json.dumps(focus_allowed),
                    geofence_enabled,
                    geofence_name,
                    geofence_lat,
                    geofence_lng,
                    geofence_radius_m,
                    break_interval_minutes,
                    bedtime_warning_enabled,
                    ts,
                    child_id,
                ),
            )
        return self.get_policy_for_child(child_id, include_pin_verifier=True)

    # ---------- Telemetry & Reports ----------

    def update_heartbeat(self, child_id: str, data: dict[str, Any]) -> dict[str, Any]:
        ts = now_ms()
        with self.conn:
            self.conn.execute(
                """
                UPDATE children
                SET battery_pct = ?,
                    is_charging = ?,
                    is_screen_on = ?,
                    is_locked_now = ?,
                    alarm_active = ?,
                    vpn_active = ?,
                    admin_active = ?,
                    accessibility_active = ?,
                    usage_access_active = ?,
                    location_perm_active = ?,
                    media_perm_active = ?,
                    device_owner_active = ?,
                    last_seen_at = ?
                WHERE id = ?
                """,
                (
                    int(data.get("battery_pct", -1)),
                    1 if data.get("is_charging") else 0,
                    1 if data.get("is_screen_on") else 0,
                    1 if data.get("is_locked_now") else 0,
                    1 if data.get("alarm_active") else 0,
                    1 if data.get("vpn_active") else 0,
                    1 if data.get("admin_active") else 0,
                    1 if data.get("accessibility_active") else 0,
                    1 if data.get("usage_access_active") else 0,
                    1 if data.get("location_perm_active") else 0,
                    1 if data.get("media_perm_active") else 0,
                    1 if data.get("device_owner_active") else 0,
                    ts,
                    child_id,
                ),
            )
        row = self.get_child(child_id)
        return self._sanitize_child(row) if row else {}

    def replace_installed_apps(self, child_id: str, apps: list[dict[str, Any]]) -> int:
        ts = now_ms()
        cleaned: list[tuple[str, str, str, int, int]] = []
        for item in apps:
            pkg = str(item.get("package_name", "")).strip()
            name = str(item.get("app_name", pkg)).strip() or pkg
            if not pkg:
                continue
            cleaned.append((child_id, pkg, name, 1 if item.get("is_system") else 0, ts))
        with self.conn:
            self.conn.execute("DELETE FROM installed_apps WHERE child_id = ?", (child_id,))
            self.conn.executemany(
                """
                INSERT INTO installed_apps (child_id, package_name, app_name, is_system, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                cleaned,
            )
        return len(cleaned)

    def get_installed_apps(self, child_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT package_name, app_name, is_system, updated_at FROM installed_apps WHERE child_id = ? ORDER BY LOWER(app_name) ASC",
            (child_id,),
        ).fetchall()
        return [
            {
                "package_name": r["package_name"],
                "app_name": r["app_name"],
                "is_system": bool(r["is_system"]),
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def upsert_usage(self, child_id: str, date_str: str, items: list[dict[str, Any]]) -> int:
        ts = now_ms()
        clean_date = (date_str or time.strftime("%Y-%m-%d"))[:10]
        rows: list[tuple[str, str, str, str, int, int]] = []
        for item in items:
            pkg = str(item.get("package_name", "")).strip()
            if not pkg:
                continue
            name = str(item.get("app_name", pkg)).strip() or pkg
            mins = max(0, int(item.get("minutes_used", 0)))
            rows.append((child_id, clean_date, pkg, name, mins, ts))
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO usage_logs (child_id, date_str, package_name, app_name, minutes_used, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(child_id, date_str, package_name)
                DO UPDATE SET app_name = excluded.app_name,
                              minutes_used = excluded.minutes_used,
                              updated_at = excluded.updated_at
                """,
                rows,
            )
        return len(rows)

    def get_usage_for_date(self, child_id: str, date_str: str | None = None) -> list[dict[str, Any]]:
        target_date = (date_str or time.strftime("%Y-%m-%d"))[:10]
        rows = self.conn.execute(
            """
            SELECT package_name, app_name, minutes_used, updated_at
            FROM usage_logs
            WHERE child_id = ? AND date_str = ?
            ORDER BY minutes_used DESC, LOWER(app_name) ASC
            """,
            (child_id, target_date),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_today_total_minutes(self, child_id: str) -> int:
        target_date = time.strftime("%Y-%m-%d")
        row = self.conn.execute(
            "SELECT COALESCE(SUM(minutes_used), 0) AS total FROM usage_logs WHERE child_id = ? AND date_str = ?",
            (child_id, target_date),
        ).fetchone()
        return int(row["total"]) if row else 0

    def add_location(
        self,
        child_id: str,
        lat: float,
        lng: float,
        accuracy_m: float = 0.0,
        provider: str = "",
        recorded_at: int | None = None,
    ) -> dict[str, Any]:
        ts = recorded_at or now_ms()
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO locations (child_id, lat, lng, accuracy_m, provider, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (child_id, float(lat), float(lng), float(accuracy_m), provider.strip(), ts),
            )
            # Keep only the latest 200 location entries per child
            self.conn.execute(
                """
                DELETE FROM locations
                WHERE child_id = ? AND id NOT IN (
                    SELECT id FROM locations WHERE child_id = ? ORDER BY recorded_at DESC LIMIT 200
                )
                """,
                (child_id, child_id),
            )
        return {
            "id": cur.lastrowid,
            "child_id": child_id,
            "lat": float(lat),
            "lng": float(lng),
            "accuracy_m": float(accuracy_m),
            "provider": provider.strip(),
            "recorded_at": ts,
        }

    def get_latest_location(self, child_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT id, child_id, lat, lng, accuracy_m, provider, recorded_at FROM locations WHERE child_id = ? ORDER BY recorded_at DESC LIMIT 1",
            (child_id,),
        ).fetchone()
        return dict(row) if row else None

    def get_recent_locations(self, child_id: str, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, child_id, lat, lng, accuracy_m, provider, recorded_at FROM locations WHERE child_id = ? ORDER BY recorded_at DESC LIMIT ?",
            (child_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    # ---------- Commands & Alerts ----------

    def enqueue_command(
        self, child_id: str, command_type: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        cmd_id = generate_id("cmd")
        ts = now_ms()
        payload_dict = payload or {}
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO commands (id, child_id, command_type, payload_json, status, created_at)
                VALUES (?, ?, ?, ?, 'PENDING', ?)
                """,
                (cmd_id, child_id, command_type.strip().upper(), json.dumps(payload_dict), ts),
            )
        return {
            "id": cmd_id,
            "child_id": child_id,
            "command_type": command_type.strip().upper(),
            "payload": payload_dict,
            "status": "PENDING",
            "created_at": ts,
        }

    def get_pending_commands(self, child_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT id, child_id, command_type, payload_json, status, created_at
            FROM commands
            WHERE child_id = ? AND status IN ('PENDING', 'DELIVERED')
            ORDER BY created_at ASC
            LIMIT 25
            """,
            (child_id,),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "child_id": r["child_id"],
                "command_type": r["command_type"],
                "payload": json.loads(r["payload_json"] or "{}"),
                "status": r["status"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def mark_command_status(self, child_id: str, command_id: str, status: str) -> bool:
        clean_status = status.strip().upper()
        if clean_status not in ("DELIVERED", "ACKED", "FAILED"):
            return False
        ts = now_ms() if clean_status in ("ACKED", "FAILED") else 0
        with self.conn:
            cur = self.conn.execute(
                "UPDATE commands SET status = ?, acked_at = ? WHERE id = ? AND child_id = ?",
                (clean_status, ts, command_id, child_id),
            )
        return cur.rowcount > 0

    def add_alert(
        self,
        child_id: str,
        alert_type: str,
        message: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        alert_id = generate_id("alt")
        ts = now_ms()
        meta = metadata or {}
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO alerts (id, child_id, alert_type, message, metadata_json, created_at, is_read)
                VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (alert_id, child_id, alert_type.strip().upper(), message.strip(), json.dumps(meta), ts),
            )
        return {
            "id": alert_id,
            "child_id": child_id,
            "alert_type": alert_type.strip().upper(),
            "message": message.strip(),
            "metadata": meta,
            "created_at": ts,
            "is_read": False,
        }

    def get_alerts(self, child_id: str, limit: int = 30) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT id, child_id, alert_type, message, metadata_json, created_at, is_read
            FROM alerts
            WHERE child_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (child_id, limit),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "child_id": r["child_id"],
                "alert_type": r["alert_type"],
                "message": r["message"],
                "metadata": json.loads(r["metadata_json"] or "{}"),
                "created_at": r["created_at"],
                "is_read": bool(r["is_read"]),
            }
            for r in rows
        ]

    def count_unread_alerts(self, child_id: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS cnt FROM alerts WHERE child_id = ? AND is_read = 0",
            (child_id,),
        ).fetchone()
        return int(row["cnt"]) if row else 0

    def mark_alerts_read(self, child_id: str) -> None:
        with self.conn:
            self.conn.execute("UPDATE alerts SET is_read = 1 WHERE child_id = ?", (child_id,))

    # ---------- Media Vault Index & Relay ----------

    def upsert_child_media(self, child_id: str, items: list[dict[str, Any]]) -> int:
        ts = now_ms()
        count = 0
        with self.conn:
            for item in items:
                mid = str(item.get("media_id", "")).strip()
                if not mid:
                    continue
                mtype = str(item.get("media_type", "photo")).strip().lower()
                if mtype not in ("photo", "video"):
                    mtype = "photo"
                name = str(item.get("display_name", mid)).strip() or mid
                mime = str(item.get("mime_type", "application/octet-stream")).strip()
                size_bytes = max(0, int(item.get("size_bytes", 0) or 0))
                duration_ms = max(0, int(item.get("duration_ms", 0) or 0))
                date_taken_ms = max(0, int(item.get("date_taken_ms", 0) or 0))
                thumb_b64 = str(item.get("thumb_b64", "") or "")
                self.conn.execute(
                    """
                    INSERT INTO child_media (
                        child_id, media_id, media_type, display_name, mime_type,
                        size_bytes, duration_ms, date_taken_ms, thumb_b64,
                        relay_state, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'INDEXED', ?)
                    ON CONFLICT(child_id, media_id) DO UPDATE SET
                        media_type = excluded.media_type,
                        display_name = excluded.display_name,
                        mime_type = excluded.mime_type,
                        size_bytes = excluded.size_bytes,
                        duration_ms = excluded.duration_ms,
                        date_taken_ms = excluded.date_taken_ms,
                        thumb_b64 = CASE WHEN length(excluded.thumb_b64) > 0 THEN excluded.thumb_b64 ELSE child_media.thumb_b64 END,
                        updated_at = excluded.updated_at
                    """,
                    (child_id, mid, mtype, name, mime, size_bytes, duration_ms, date_taken_ms, thumb_b64, ts),
                )
                count += 1
        return count

    def list_child_media(
        self,
        child_id: str,
        media_type: str | None = None,
        limit: int = 120,
        offset: int = 0,
    ) -> dict[str, Any]:
        where = "child_id = ?"
        params: list[Any] = [child_id]
        if media_type in ("photo", "video"):
            where += " AND media_type = ?"
            params.append(media_type)
        rows = self.conn.execute(
            f"""
            SELECT media_id, media_type, display_name, mime_type, size_bytes, duration_ms,
                   date_taken_ms, thumb_b64, relay_state, relay_error, updated_at
            FROM child_media
            WHERE {where}
            ORDER BY date_taken_ms DESC, media_id DESC
            LIMIT ? OFFSET ?
            """,
            (*params, max(1, min(limit, 500)), max(0, offset)),
        ).fetchall()
        stats = self.conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN media_type = 'photo' THEN 1 ELSE 0 END) AS photos,
                SUM(CASE WHEN media_type = 'video' THEN 1 ELSE 0 END) AS videos,
                COALESCE(SUM(size_bytes), 0) AS total_bytes,
                SUM(CASE WHEN relay_state = 'DELIVERED' THEN 1 ELSE 0 END) AS delivered
            FROM child_media
            WHERE child_id = ?
            """,
            (child_id,),
        ).fetchone()
        return {
            "items": [dict(r) for r in rows],
            "counts": {
                "total": int(stats["total"] or 0) if stats else 0,
                "photos": int(stats["photos"] or 0) if stats else 0,
                "videos": int(stats["videos"] or 0) if stats else 0,
                "total_bytes": int(stats["total_bytes"] or 0) if stats else 0,
                "delivered": int(stats["delivered"] or 0) if stats else 0,
            },
        }

    def get_child_media_item(self, child_id: str, media_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM child_media WHERE child_id = ? AND media_id = ?",
            (child_id, media_id),
        ).fetchone()
        return dict(row) if row else None

    def request_child_media(self, child_id: str, media_ids: list[str]) -> tuple[list[str], list[str]]:
        ts = now_ms()
        need_upload: list[str] = []
        already_ready: list[str] = []
        with self.conn:
            for raw_id in media_ids:
                mid = str(raw_id).strip()
                if not mid:
                    continue
                item = self.get_child_media_item(child_id, mid)
                if not item:
                    continue
                if item["relay_state"] == "READY" and item["relay_path"] and os.path.exists(item["relay_path"]):
                    already_ready.append(mid)
                    continue
                self.conn.execute(
                    """
                    UPDATE child_media
                    SET relay_state = 'REQUESTED', relay_error = '', updated_at = ?
                    WHERE child_id = ? AND media_id = ?
                    """,
                    (ts, child_id, mid),
                )
                need_upload.append(mid)
        return need_upload, already_ready

    def get_requested_media_ids(self, child_id: str, limit: int = 20) -> list[str]:
        rows = self.conn.execute(
            """
            SELECT media_id FROM child_media
            WHERE child_id = ? AND relay_state IN ('REQUESTED', 'UPLOADING')
            ORDER BY updated_at ASC
            LIMIT ?
            """,
            (child_id, limit),
        ).fetchall()
        return [r["media_id"] for r in rows]

    def set_media_relay_state(
        self,
        child_id: str,
        media_id: str,
        state: str,
        relay_path: str = "",
        relay_error: str = "",
    ) -> bool:
        ts = now_ms()
        with self.conn:
            cur = self.conn.execute(
                """
                UPDATE child_media
                SET relay_state = ?, relay_path = ?, relay_error = ?, updated_at = ?
                WHERE child_id = ? AND media_id = ?
                """,
                (state, relay_path, relay_error, ts, child_id, media_id),
            )
        return cur.rowcount > 0

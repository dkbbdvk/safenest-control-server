# SafeNest Control Server

Zero-dependency Python 3 (`asyncio` HTTP + WebSocket + SQLite) backend for **SafeNest Parent** and **SafeNest Kids** Android apps.

## Quick Deploy to Render

1. Open [Render Blueprint Deploy](https://render.com/deploy?repo=https://github.com/dkbbdvk/safenest-control-server)
2. Click **Apply** / **Deploy**
3. Copy your `https://safenest-control-server.onrender.com` URL into both Android apps.

## Endpoints
- `GET /health` — Health check
- `GET /ws` — Real-time WebSocket for Parent & Child sync
- `/api/family/*`, `/api/parent/*`, `/api/child/*` — REST API

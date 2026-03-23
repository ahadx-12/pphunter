"""PPHunter Lab — Vulnerable web application for testing PPHunter modules."""

from aiohttp import web, WSMsgType
import json
import socket


# --- Global state (reset between tests via GET /reset) ---
app_state = {
    "proto_pollution": {},
    "users": [{"id": 1, "name": "alice"}, {"id": 2, "name": "bob"}]
}

# Simple session store for auth testing
sessions: dict[str, dict[str, str]] = {
    "lab_session_abc123": {"user": "testuser", "role": "admin"},
}


# --- Vulnerable deep merge (the PP source) ---
def deep_merge(target, source):
    for key, val in source.items():
        if isinstance(val, dict):
            if key not in target:
                target[key] = {}
            deep_merge(target[key], val)
        else:
            target[key] = val


# --- Routes ---

async def handle_index(request):
    """Serves the SPA. The frontend JS has vulnerable hash-param merge."""
    with open("lab/static/index.html") as f:
        return web.Response(text=f.read(), content_type="text/html")


async def handle_api_users(request):
    """
    GET  /api/users  — returns user list
    POST /api/users  — merges request body into app_state (SSPP surface)
    """
    if request.method == "POST":
        body = await request.json()
        deep_merge(app_state["proto_pollution"], body)
        spaces = app_state["proto_pollution"].get("__proto__", {}).get("json spaces", 0)
        return web.Response(
            text=json.dumps({"status": "ok"}, indent=spaces if spaces else None),
            content_type="application/json"
        )
    spaces = app_state["proto_pollution"].get("__proto__", {}).get("json spaces", 0)
    return web.Response(
        text=json.dumps({"users": app_state["users"]}, indent=spaces if spaces else None),
        content_type="application/json"
    )


async def handle_api_config(request):
    """
    GET /api/config — returns app config
    SSPP charset technique target
    """
    ct = app_state["proto_pollution"].get("__proto__", {}).get(
        "content-type", "application/json"
    )
    return web.Response(
        text=json.dumps({"version": "1.0", "debug": False}),
        content_type=ct
    )


async def handle_graphql(request):
    """
    POST /graphql — minimal GraphQL endpoint
    Accepts queries, returns stubbed data. Used for GraphQL recon module.
    Introspection intentionally DISABLED (returns error) to test blind reconstruction.
    """
    body = await request.json()
    query = body.get("query", "")
    if "__schema" in query or "__type" in query:
        return web.Response(
            text=json.dumps({"errors": [{"message": "Introspection disabled"}]}),
            content_type="application/json",
            status=200
        )
    return web.Response(
        text=json.dumps({
            "data": {
                "user": {"id": "1", "email": "alice@example.com", "role": "admin"},
                "users": [{"id": "1", "name": "alice"}, {"id": "2", "name": "bob"}]
            }
        }),
        content_type="application/json"
    )


async def handle_reset(request):
    """GET /reset — clear all state for test isolation."""
    app_state["proto_pollution"].clear()
    return web.Response(text='{"reset": true}', content_type="application/json")


async def handle_login(request):
    """POST /auth/login — accepts {username, password}, sets session cookie."""
    body = await request.json()
    if body.get("username") == "testuser" and body.get("password") == "testpass":
        session_id = "lab_session_abc123"
        sessions[session_id] = {"user": "testuser", "role": "admin"}
        response = web.Response(
            text=json.dumps({"status": "ok", "user": "testuser"}),
            content_type="application/json",
        )
        response.set_cookie("session", session_id)
        return response
    return web.Response(
        text=json.dumps({"error": "invalid credentials"}),
        content_type="application/json",
        status=401,
    )


async def handle_login_page(request):
    """GET /login — serve the HTML login page."""
    with open("lab/static/login.html") as f:
        return web.Response(text=f.read(), content_type="text/html")


async def handle_protected(request):
    """GET /api/protected — requires valid session cookie."""
    session_id = request.cookies.get("session", "")
    if not session_id or session_id not in sessions:
        return web.Response(
            text=json.dumps({"error": "unauthorized"}),
            content_type="application/json",
            status=401,
        )
    return web.Response(
        text=json.dumps({"secret": "admin_data", "users": sessions}),
        content_type="application/json",
    )


async def handle_api_v1_users(request):
    """GET /api/v1/users — versioned API endpoint for endpoint_enumerator."""
    spaces = app_state["proto_pollution"].get("__proto__", {}).get("json spaces", 0)
    return web.Response(
        text=json.dumps({"v1_users": app_state["users"]}, indent=spaces if spaces else None),
        content_type="application/json"
    )


async def handle_api_admin(request):
    """GET /api/admin — returns 401 without auth (interesting endpoint for enumerator)."""
    return web.Response(
        text=json.dumps({"error": "admin panel — authorization required"}),
        content_type="application/json",
        status=401,
    )


async def handle_robots(request):
    """GET /robots.txt — for endpoint_enumerator robots.txt discovery."""
    return web.Response(
        text="User-agent: *\nDisallow: /api/admin\nDisallow: /api/protected\n",
        content_type="text/plain"
    )


async def handle_websocket(request):
    """GET /ws — WebSocket endpoint with vulnerable PP injection."""
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    async for msg in ws:
        if msg.type == WSMsgType.TEXT:
            try:
                data = json.loads(msg.data)
                # Vulnerable: deep_merge merges incoming JSON into shared app state
                deep_merge(app_state["proto_pollution"], data)
                await ws.send_str(json.dumps({"received": True, "state_keys": list(app_state["proto_pollution"].keys())}))
            except Exception:
                await ws.send_str(json.dumps({"error": "parse_error"}))
        elif msg.type == WSMsgType.ERROR:
            pass
    return ws


# --- WAF Simulation Routes (for bypass engine testing) ---

async def handle_waf_cloudflare_sim(request):
    """
    GET/POST /waf/cloudflare_sim — Returns Cloudflare headers for fingerprinting.
    Does not block — just simulates CF response headers.
    """
    return web.Response(
        text='{"status": "ok"}',
        content_type='application/json',
        headers={
            "cf-ray": "fake-ray-id-12345",
            "cf-cache-status": "MISS",
            "cf-request-id": "fake-request-id",
            "server": "cloudflare",
        }
    )


async def handle_waf_akamai_sim(request):
    """GET/POST /waf/akamai_sim — Akamai header simulation."""
    return web.Response(
        text='{"status": "ok"}',
        content_type='application/json',
        headers={
            "x-akamai-request-id": "fake-akamai-req-id",
            "x-check-cacheable": "false",
            "server": "AkamaiGHost",
        }
    )


async def handle_waf_block_sim(request):
    """
    POST /waf/block — Simulates WAF blocking on __proto__ or constructor.
    Returns Cloudflare-style block page with 403.
    Only blocks application/json content types (WAF only inspects JSON bodies).
    """
    ct = request.headers.get("Content-Type", "")
    body = await request.text()
    # Only block JSON content types (WAF behavior — inspects based on Content-Type)
    if "application/json" in ct and ("__proto__" in body or "constructor" in body):
        return web.Response(
            text='<html><title>Attention Required</title><p>Ray ID: fake</p></html>',
            content_type="text/html",
            status=403,
            headers={
                "cf-ray": "blocked-12345",
                "cf-cache-status": "HIT",
                "server": "cloudflare",
            }
        )
    return web.Response(
        text='{"status": "ok"}',
        content_type='application/json',
        headers={"server": "cloudflare", "cf-ray": "passed-through"}
    )


async def handle_waf_sim_json(request):
    """
    POST /waf_sim — Full WAF simulation.
    - Blocks __proto__/constructor in application/json bodies (Cloudflare-style 403)
    - Accepts multipart/form-data without blocking
    - Accepts text/plain without blocking
    - After potential block, still processes the body (backend is vulnerable)
    """
    ct = request.headers.get("Content-Type", "")
    body = await request.text()

    # Block JSON bodies containing prototype pollution patterns
    if "application/json" in ct and ("__proto__" in body or "constructor" in body):
        return web.Response(
            text='<title>Blocked</title><p>Ray ID: fake123</p>',
            status=403,
            content_type="text/html",
            headers={"cf-ray": "blocked", "server": "cloudflare"}
        )

    # Process body regardless of Content-Type (Express behavior)
    try:
        if body:
            data = json.loads(body)
            deep_merge(app_state["proto_pollution"], data)
    except Exception:
        pass

    spaces = app_state["proto_pollution"].get("__proto__", {}).get("json spaces", 0)
    return web.Response(
        text=json.dumps({"status": "ok"}, indent=spaces if spaces else None),
        content_type='application/json',
        headers={"server": "cloudflare", "cf-ray": "passed-through"}
    )


async def handle_waf_sim_multipart(request):
    """
    POST /waf_sim_multipart — Multipart-only WAF sim.
    Always accepts multipart, always processes body.
    Never blocks (for testing multipart bypass strategies).
    """
    try:
        # Parse multipart form — aiohttp doesn't auto-parse without FormData
        # For testing, just do a simple string check and process
        body = await request.text()
        try:
            data = json.loads(body)
            deep_merge(app_state["proto_pollution"], data)
        except Exception:
            pass
    except Exception:
        pass

    spaces = app_state["proto_pollution"].get("__proto__", {}).get("json spaces", 0)
    return web.Response(
        text=json.dumps({"status": "ok"}, indent=spaces if spaces else None),
        content_type='application/json',
    )


# --- App factory ---
def create_app():
    app = web.Application()
    app.router.add_get("/", handle_index)
    app.router.add_get("/api/users", handle_api_users)
    app.router.add_post("/api/users", handle_api_users)
    app.router.add_get("/api/v1/users", handle_api_v1_users)
    app.router.add_get("/api/admin", handle_api_admin)
    app.router.add_get("/api/config", handle_api_config)
    app.router.add_post("/graphql", handle_graphql)
    app.router.add_get("/reset", handle_reset)
    app.router.add_post("/auth/login", handle_login)
    app.router.add_get("/login", handle_login_page)
    app.router.add_get("/api/protected", handle_protected)
    app.router.add_get("/robots.txt", handle_robots)
    app.router.add_get("/ws", handle_websocket)
    # WAF simulation routes for bypass engine testing
    app.router.add_route("*", "/waf/cloudflare_sim", handle_waf_cloudflare_sim)
    app.router.add_route("*", "/waf/akamai_sim", handle_waf_akamai_sim)
    app.router.add_post("/waf/block", handle_waf_block_sim)
    app.router.add_post("/waf_sim", handle_waf_sim_json)
    app.router.add_post("/waf_sim_multipart", handle_waf_sim_multipart)
    # Serve static files from lab/static
    app.router.add_static("/static", "lab/static")
    return app


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

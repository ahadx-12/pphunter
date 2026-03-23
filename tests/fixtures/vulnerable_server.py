"""Simulates an Express-style server vulnerable to json spaces SSPP."""

from aiohttp import web
import json

app_state = {}


async def handle_post(request):
    body = await request.json()

    def deep_merge(target, source):
        for key, val in source.items():
            if isinstance(val, dict):
                target[key] = target.get(key, {})
                deep_merge(target[key], val)
            else:
                target[key] = val

    deep_merge(app_state, body)
    spaces = app_state.get("__proto__", {}).get("json spaces", 0)
    return web.Response(
        text=json.dumps({"status": "ok", "data": {"id": 1}}, indent=spaces if spaces else None),
        content_type='application/json'
    )


async def handle_get(request):
    spaces = app_state.get("__proto__", {}).get("json spaces", 0)
    return web.Response(
        text=json.dumps({"user": {"id": 1}}, indent=spaces if spaces else None),
        content_type='application/json'
    )


async def handle_reset(request):
    app_state.clear()
    return web.Response(text='{"reset": true}', content_type='application/json')


def create_app():
    app = web.Application()
    app.router.add_post('/', handle_post)
    app.router.add_get('/', handle_get)
    app.router.add_get('/reset', handle_reset)
    return app

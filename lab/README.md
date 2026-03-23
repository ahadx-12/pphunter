# PPHunter Lab

Vulnerable web application for testing PPHunter modules. Binds to 127.0.0.1 only.

## Routes

- `GET /` — SPA with vulnerable hash-param merge + postMessage handler
- `GET/POST /api/users` — JSON endpoint, SSPP json_spaces surface
- `GET /api/config` — JSON endpoint, SSPP charset surface
- `POST /graphql` — GraphQL endpoint (introspection disabled)
- `GET /reset` — Clear pollution state

## Running

```bash
cd pphunter
python -c "
import asyncio
from aiohttp import web
from lab.app import create_app, find_free_port
port = find_free_port()
print(f'Lab running on http://127.0.0.1:{port}')
web.run_app(create_app(), host='127.0.0.1', port=port)
"
```

## Vulnerabilities

- **CSPP**: Hash-based routing merges params into Object.prototype
- **CSPP**: postMessage handler merges `data.__proto__` into Object.prototype
- **SSPP**: `/api/users` POST deep-merges JSON body without key sanitization
- **SSPP**: `/api/config` reflects content-type header from pollution state

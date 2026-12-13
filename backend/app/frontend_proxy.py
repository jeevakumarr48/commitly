"""All-in-one deployment: serve the Next.js dashboard through the API's port.

Only GET/HEAD for non-/api paths are forwarded to the internal Next.js server (SF_FRONTEND_PROXY), so one
public port serves both the dashboard and the API, and the live event stream goes straight to FastAPI.
The upstream is fixed by configuration, never taken from the request."""
from __future__ import annotations

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import Response, StreamingResponse

HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate", "host",
       "content-length"}  # content-encoding is kept: the body is relayed exactly as Next.js compressed it


def mount(app: FastAPI, upstream: str) -> None:
    client = httpx.AsyncClient(base_url=upstream.rstrip("/"), timeout=httpx.Timeout(30.0, connect=5.0), follow_redirects=False)

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    async def dashboard(path: str, request: Request):
        if path.startswith("api/") or path == "api":
            return Response(status_code=404)
        headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
        # Ask upstream only for encodings this client accepts; the body is relayed as-is.
        headers["accept-encoding"] = request.headers.get("accept-encoding", "identity")
        req = client.build_request(request.method, "/" + path, params=request.query_params, headers=headers)
        try:
            up = await client.send(req, stream=True)
        except httpx.HTTPError:
            return Response("Dashboard is starting, refresh in a few seconds.", status_code=503, media_type="text/plain")
        out_headers = {k: v for k, v in up.headers.items() if k.lower() not in HOP}

        async def body():
            try:
                async for chunk in up.aiter_raw():
                    yield chunk
            finally:
                await up.aclose()
        return StreamingResponse(body(), status_code=up.status_code, headers=out_headers)

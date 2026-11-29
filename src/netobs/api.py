import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from datetime import timedelta
from hmac import compare_digest
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import FastAPI, Query, Request, Response
from fastapi import Path as PathParameter
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .exporting import ExportFormat, export_measurements
from .lab import local_lab
from .models import Measurement, Summary, Target, TargetInput, TargetUpdate, utc_now
from .service import Observatory
from .settings import Settings
from .storage import ConflictError, NotFoundError

ASSETS = Path(__file__).with_name("static")
TargetID = Annotated[int | None, Query(ge=1, le=2**63 - 1)]
TargetPath = Annotated[int, PathParameter(ge=1, le=2**63 - 1)]
Before = Annotated[int | None, Query(ge=1, le=2**63 - 1)]
Hours = Annotated[int, Query(ge=1, le=720)]


def create_app(
    settings: Settings,
    *,
    monitor: bool = True,
    lab: bool = False,
    observatory: Observatory | None = None,
) -> FastAPI:
    service = observatory or Observatory(settings)
    worker: asyncio.Task[None] | None = None
    allowed_hosts = {host.lower().strip("[]") for host in settings.allowed_hosts}
    token = settings.api_token.get_secret_value().encode() if settings.api_token else None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        nonlocal worker
        async with AsyncExitStack() as stack:
            await asyncio.to_thread(service.initialize)
            if lab:
                await stack.enter_async_context(local_lab())
            if monitor:
                ready = asyncio.Event()
                worker = asyncio.create_task(service.monitor(ready))
                waiting = asyncio.create_task(ready.wait())
                try:
                    await asyncio.wait({worker, waiting}, return_when=asyncio.FIRST_COMPLETED)
                    if worker.done():
                        await worker
                    yield
                finally:
                    waiting.cancel()
                    worker.cancel()
                    with suppress(asyncio.CancelledError):
                        await worker
            else:
                yield

    app = FastAPI(
        title="Internet Observatory",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )

    @app.middleware("http")
    async def security(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        host = request.headers.get("host", "")
        try:
            parsed = urlsplit(f"//{host}")
            valid_host = (
                parsed.hostname in allowed_hosts
                and parsed.netloc == host
                and parsed.username is None
                and (parsed.port is None or 1 <= parsed.port <= 65535)
            )
        except ValueError:
            valid_host = False
        if not valid_host:
            return JSONResponse({"detail": "host is not allowed"}, status_code=400)
        if request.url.path.startswith("/api/") and request.url.path != "/api/health":
            auth = request.headers.get("authorization", "").encode()
            if token and not compare_digest(auth, b"Bearer " + token):
                return JSONResponse(
                    {"detail": "access token required"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                )
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                expected_origin = f"{request.url.scheme}://{host}".lower()
                origin = request.headers.get("origin")
                if (origin and origin.lower() != expected_origin) or request.headers.get(
                    "x-netobs-request"
                ) != "1":
                    return JSONResponse(
                        {"detail": "mutation requires a same-origin request"}, status_code=403
                    )
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, error: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "invalid request fields"}, status_code=422)

    @app.exception_handler(ValueError)
    async def invalid_value(request: Request, error: ValueError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=422)

    @app.exception_handler(NotFoundError)
    async def missing(request: Request, error: NotFoundError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=404)

    @app.exception_handler(ConflictError)
    async def conflict(request: Request, error: ConflictError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=409)

    @app.get("/api/health")
    def health(response: Response) -> dict[str, str]:
        if monitor and (worker is None or worker.done()):
            response.status_code = 503
            return {"status": "unavailable"}
        return {"status": "ok"}

    @app.get("/api/status")
    def status() -> dict[str, bool]:
        return {"monitoring": worker is not None and not worker.done(), "lab": lab}

    @app.get("/api/targets")
    def targets(archived: bool = False) -> list[Target]:
        return service.store.targets(archived)

    @app.post("/api/targets", status_code=201)
    def add(target: TargetInput) -> Target:
        return service.add(target)

    @app.put("/api/targets/{target_id}")
    def update(target_id: TargetPath, target: TargetUpdate) -> Target:
        return service.update(target_id, target)

    @app.delete("/api/targets/{target_id}", status_code=204)
    def archive(target_id: TargetPath) -> Response:
        service.store.archive(target_id)
        return Response(status_code=204)

    @app.get("/api/measurements")
    def measurements(
        target_id: TargetID = None,
        hours: Hours = 24,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
        before: Before = None,
    ) -> list[Measurement]:
        return service.store.measurements(
            target_id=target_id,
            since=utc_now() - timedelta(hours=hours),
            limit=limit,
            before=before,
        )

    @app.get("/api/summary")
    def summary(target_id: TargetID = None, hours: Hours = 24) -> Summary:
        return Summary.model_validate(
            service.store.summary(utc_now() - timedelta(hours=hours), target_id)
        )

    @app.get("/api/export/{format}")
    def export(
        format: ExportFormat,
        target_id: TargetID = None,
        before: Before = None,
        limit: Annotated[int, Query(ge=1, le=10000)] = 1000,
    ) -> Response:
        rows = service.store.measurements(target_id=target_id, limit=limit, before=before)
        return Response(
            export_measurements(rows, format),
            media_type="text/csv" if format == "csv" else "application/json",
            headers={"Content-Disposition": f'attachment; filename="netobs.{format}"'},
        )

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(ASSETS / "index.html")

    app.mount("/assets", StaticFiles(directory=ASSETS), name="assets")
    return app

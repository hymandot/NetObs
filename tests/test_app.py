import asyncio
import csv
import io
import json
import stat
from datetime import timedelta

import httpx
import pytest

from netobs.analysis import assess
from netobs.api import create_app
from netobs.cli import main
from netobs.models import Probe, TargetInput, utc_now
from netobs.service import Observatory
from netobs.settings import Settings
from netobs.storage import ConflictError, NotFoundError


def sample(moment, status=200):
    probes = {
        "dns": Probe(status="skipped", code="address_literal"),
        "tcp": Probe(status="ok", code="connected", latency_ms=1.5),
        "tls": Probe(status="skipped", code="plain_http"),
        "http": Probe(
            status="ok" if status == 200 else "failed",
            code="response_ok" if status == 200 else "http_5xx",
            status_code=status,
            latency_ms=3.4,
        ),
    }
    return assess(probes, [], moment, 30)


def test_storage_summary_retention_pagination_and_permissions(tmp_path):
    service = Observatory(Settings(database=tmp_path / "private" / "readings.db"))
    store = service.store
    service.initialize()
    service.initialize()
    assert len(store.targets()) == 3
    moment = utc_now() - timedelta(minutes=1)
    stored = [
        store.save(1, sample(moment - timedelta(days=12))),
        store.save(1, sample(moment, 503)),
        store.save(1, sample(moment + timedelta(seconds=5), 503)),
        store.save(1, sample(moment + timedelta(seconds=10))),
        store.save(1, sample(moment + timedelta(seconds=20), 503)),
    ]
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.path.parent.stat().st_mode) == 0o700
    page = store.measurements(target_id=1, limit=2)
    assert [row.id for row in page] == [stored[-1].id, stored[-2].id]
    assert store.measurements(before=page[-1].id, limit=1)[0].id == stored[-3].id
    assert store.prune(7) == 1
    data = store.summary(moment - timedelta(seconds=1), 1)
    assert data["outcomes"] == {"disrupted": 3, "healthy": 1}
    assert [row["samples"] for row in data["episodes"]] == [1, 2]
    assert data["episodes"][0]["recovered_at"] is None
    assert data["episodes"][1]["recovered_at"]
    assert data["series"]
    with (
        store.probe_lease(),
        pytest.raises(ConflictError, match="already owns"),
        store.probe_lease(),
    ):
        pytest.fail("worker lease unexpectedly allowed concurrency")
    store.archive(1)
    with pytest.raises(NotFoundError):
        store.save(1, sample(moment))
    assert len(store.measurements(target_id=1)) == 4


def test_external_schedule_is_durable(tmp_path):
    service = Observatory(Settings(database=tmp_path / "test.db"))
    service.initialize()
    moment = utc_now()
    endpoint = "https://8.8.8.8/"
    service.store.claim_external(endpoint, moment, 300)
    with pytest.raises(ConflictError):
        service.store.claim_external(endpoint, moment + timedelta(seconds=299), 300)
    second_service = Observatory(service.settings)
    second_service.store.claim_external(endpoint, moment + timedelta(seconds=300), 300)


async def test_api_auth_scope_mutations_history_and_exports(tmp_path):
    token = "x" * 48
    settings = Settings(database=tmp_path / "api.db", api_token=token)
    service = Observatory(settings)
    app = create_app(settings, monitor=False, observatory=service)
    headers = {"Authorization": f"Bearer {token}"}
    mutate = {**headers, "X-NetObs-Request": "1"}
    target = {"label": "HTTPS lab", "url": "https://localhost:9443/", "interval": 20}
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client,
    ):
        assert (await client.get("/api/health")).json() == {"status": "ok"}
        assert (await client.get("/api/status")).status_code == 401
        assert (
            await client.get("/api/targets", headers={"Host": "other.invalid"})
        ).status_code == 400
        html = await client.get("/")
        assert "Internet Observatory" in html.text
        assert html.headers["Content-Security-Policy"].startswith("default-src 'none'")
        assert (await client.get("/assets/dashboard.js")).status_code == 200
        assert (await client.get("/api/openapi.json", headers=headers)).status_code == 200
        assert (await client.post("/api/targets", json=target, headers=headers)).status_code == 403
        cross_origin = await client.post(
            "/api/targets", json=target, headers={**mutate, "Origin": "https://other.invalid"}
        )
        assert cross_origin.status_code == 403
        invalid = await client.post(
            "/api/targets", json={**target, "url": "https://outside.invalid"}, headers=mutate
        )
        assert invalid.status_code == 422
        invalid = await client.post(
            "/api/targets", json={**target, "unknown": "secret"}, headers=mutate
        )
        assert invalid.status_code == 422
        assert "secret" not in invalid.text

        response = await client.post(
            "/api/targets", json=target, headers={**mutate, "Origin": "http://localhost"}
        )
        assert response.status_code == 201
        target_id = response.json()["id"]
        assert (await client.post("/api/targets", json=target, headers=mutate)).status_code == 409
        url = f"/api/targets/{target_id}"
        result = await client.put(
            url, json={"label": "Renamed", "interval": 15, "enabled": False}, headers=mutate
        )
        assert result.json()["label"] == "Renamed"
        assert not result.json()["enabled"]
        stored = service.store.save(target_id, sample(utc_now()))
        readings = (
            await client.get(f"/api/measurements?target_id={target_id}", headers=headers)
        ).json()
        assert [reading["id"] for reading in readings] == [stored.id]
        assert (await client.get("/api/summary", headers=headers)).json()["outcomes"] == {
            "healthy": 1
        }
        json_export = await client.get("/api/export/json", headers=headers)
        csv_export = await client.get("/api/export/csv", headers=headers)
        assert json_export.json() == readings
        decoded = next(csv.DictReader(io.StringIO(csv_export.text)))
        assert decoded["http_code"] == "response_ok"
        assert json.loads(decoded["probes"])["http"]["status_code"] == 200
        assert csv_export.headers["Content-Disposition"] == 'attachment; filename="netobs.csv"'
        assert (await client.delete(url, headers=mutate)).status_code == 204
        assert (await client.delete(url, headers=mutate)).status_code == 404
        archived = (await client.get("/api/targets?archived=true", headers=headers)).json()
        assert archived[-1]["archived"]
        assert (await client.get("/api/measurements?hours=0", headers=headers)).status_code == 422


async def test_continuous_monitor_lifespan_writes_api_visible_results(lab):
    settings, origin = lab
    service = Observatory(settings)
    service.initialize()
    service.store.archive(1)
    target = service.add(
        TargetInput(label="Real observations", url=origin + "/service", interval=5)
    )
    app = create_app(settings, observatory=service)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client,
    ):
        assert (await client.get("/api/status")).json()["monitoring"]
        async with asyncio.timeout(4):
            while not (rows := (await client.get("/api/measurements")).json()):
                await asyncio.sleep(0.03)
        assert rows[0]["target_id"] == target.id
        assert rows[0]["probes"]["http"]["status_code"] == 503
        assert rows[0]["outcome"] == "disrupted"
        status = await client.get("/api/summary")
        assert status.json()["episodes"][0]["samples"] == 1
    with service.store.probe_lease():
        assert len(service.store.measurements()) == 1


def test_cli_persistent_reporting_and_export(tmp_path, capsys):
    db = tmp_path / "observatory.db"
    args = ["--db", str(db)]
    assert main([*args, "targets", "list"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 3
    assert main([*args, "targets", "add", "Loopback", "http://localhost:8880/"]) == 0
    assert json.loads(capsys.readouterr().out)["label"] == "Loopback"
    service = Observatory(Settings(database=db))
    service.store.save(1, sample(utc_now()))
    assert main([*args, "report"]) == 0
    assert json.loads(capsys.readouterr().out)["outcomes"] == {"healthy": 1}
    private = tmp_path / "export.csv"
    output = [*args, "export", "--format", "csv", "--output", str(private)]
    assert main(output) == 0
    assert stat.S_IMODE(private.stat().st_mode) == 0o600
    saved = private.read_bytes()
    assert main(output) == 2
    assert private.read_bytes() == saved
    assert main([*args, "targets", "archive", "1"]) == 0

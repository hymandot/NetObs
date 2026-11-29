from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from netobs.lab import local_lab
from netobs.settings import Resolver, Settings


@pytest.fixture
async def lab(tmp_path: Path) -> AsyncIterator[tuple[Settings, str]]:
    async with local_lab(http_port=0, dns_port=0) as (http_port, dns_port):
        settings = Settings(
            database=tmp_path / "data" / "test.sqlite",
            primary_dns=Resolver(host="127.0.0.1", port=dns_port),
            requests_per_second=20,
            timeout=0.3,
            max_targets=1,
        )
        yield settings, f"http://web.netobs.test:{http_port}"

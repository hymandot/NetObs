import asyncio
import csv
import os
import shutil
import socket
from pathlib import Path

import httpx
import pytest
import uvicorn
from pydantic import SecretStr

from netobs.api import create_app
from netobs.models import TargetInput
from netobs.service import Observatory


@pytest.mark.browser
async def test_live_dashboard_on_desktop_and_mobile(lab):
    browser_api = pytest.importorskip("playwright.async_api")
    settings, origin = lab
    token = "netobs-browser-local-testing-token-00000"
    settings.api_token = SecretStr(token)
    settings.max_targets = 3
    service = Observatory(settings)
    service.initialize()
    for previous in service.store.targets():
        service.store.archive(previous.id)
    service.add(TargetInput(label="Browser Lab", url=origin))
    service.add(TargetInput(label="Lab Outage", url=origin + "/service"))
    app = create_app(settings, observatory=service)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="warning"))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(8):
                while not server.started:
                    if task.done():
                        await task
                        pytest.fail("dashboard server failed to start")
                    await asyncio.sleep(0.02)
                async with httpx.AsyncClient() as client:
                    while True:
                        summary = await client.get(
                            address + "/api/summary",
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        if summary.json()["outcomes"] == {"healthy": 1, "disrupted": 1}:
                            break
                        await asyncio.sleep(0.03)

            async with browser_api.async_playwright() as playwright:
                executable = os.environ.get("NETOBS_CHROME")
                if not executable and not Path(playwright.chromium.executable_path).is_file():
                    executable = shutil.which("google-chrome") or shutil.which("chromium")
                    if not executable:
                        pytest.skip(
                            "install Chromium with 'uv run --group browser playwright install chromium'"
                        )
                browser = await playwright.chromium.launch(
                    executable_path=executable,
                    args=["--disable-background-networking"],
                )
                try:
                    page = await browser.new_page(viewport={"width": 1440, "height": 900})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    await page.goto(address)
                    await page.get_by_label("API access token").fill(token)
                    await page.get_by_role("button", name="Unlock").click()
                    expect = browser_api.expect
                    await expect(page.locator("#count-total")).to_have_text("2")
                    await expect(page.locator("#count-disrupted")).to_have_text("1")
                    await expect(page.locator("#episodes")).to_contain_text("Lab Outage")
                    canvas = page.get_by_role("img", name="Protocol latency chart", exact=False)
                    await canvas.focus()
                    await page.keyboard.press("ArrowRight")
                    await expect(page.locator("#chart-tooltip")).to_contain_text("HTTP")
                    await page.keyboard.press("Escape")
                    await page.get_by_role("button", name="DNS", exact=True).click()
                    await expect(
                        page.get_by_role("button", name="DNS", exact=True)
                    ).to_have_attribute(
                        "aria-pressed",
                        "false",
                    )
                    await page.locator("#target-filter").select_option(label="Lab Outage")
                    await expect(page.locator("#count-total")).to_have_text("1")
                    await page.locator("#target-filter").select_option("")
                    await expect(page.locator("#count-total")).to_have_text("2")

                    screenshot_dir = os.environ.get("NETOBS_SCREENSHOT_DIR")
                    if screenshot_dir:
                        await page.screenshot(
                            path=Path(screenshot_dir) / "netobs-desktop.png", full_page=True
                        )
                    await page.get_by_role("link", name="Measurements").click()
                    await expect(page.locator("#main")).to_be_focused()
                    outage = page.get_by_role("row").filter(has_text="Lab Outage")
                    await outage.get_by_role("button", name="Evidence").click()
                    await expect(page.locator("#findings")).to_contain_text("HTTP returned 503")
                    await page.locator("#details-modal").get_by_role("button", name="Close").click()
                    async with page.expect_download() as downloaded:
                        await page.get_by_role("button", name="CSV").click()
                    download = await downloaded.value
                    with (await download.path()).open(newline="") as stream:
                        assert {row["outcome"] for row in csv.DictReader(stream)} == {
                            "healthy",
                            "disrupted",
                        }

                    await page.get_by_role("link", name="Targets").click()
                    await page.get_by_role("button", name="Add target").click()
                    await page.get_by_label("Name", exact=True).fill("New Endpoint")
                    await page.get_by_label("Endpoint URL").fill(origin + "/missing")
                    await page.get_by_label("Enable monitoring").uncheck()
                    await page.get_by_role("button", name="Save target").click()
                    row = page.get_by_role("row").filter(has_text="New Endpoint")
                    await expect(row).to_contain_text("Paused")
                    await row.get_by_role("button", name="Edit").click()
                    await page.get_by_label("Name", exact=True).fill("Renamed Endpoint")
                    await page.get_by_role("button", name="Save target").click()
                    renamed = page.get_by_role("row").filter(has_text="Renamed Endpoint")
                    await renamed.get_by_role("button", name="Archive").click()
                    await (
                        page.locator("#archive-modal")
                        .get_by_role("button", name="Archive", exact=True)
                        .click()
                    )
                    await expect(renamed).to_have_count(0)

                    await page.set_viewport_size({"width": 390, "height": 844})
                    await page.get_by_role("link", name="Overview").click()
                    await expect(
                        page.get_by_role("heading", name="Network overview")
                    ).to_be_visible()
                    assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    if screenshot_dir:
                        await page.screenshot(
                            path=Path(screenshot_dir) / "netobs-mobile.png", full_page=True
                        )
                    assert not errors
                finally:
                    await browser.close()
        finally:
            server.should_exit = True
            await task

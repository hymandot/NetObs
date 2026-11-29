import argparse
import asyncio
import json
import sqlite3
import sys
from collections.abc import Callable, Sequence
from contextlib import AsyncExitStack
from datetime import timedelta
from pathlib import Path

import uvicorn
from pydantic import ValidationError

from .api import create_app
from .exporting import export_measurements
from .lab import local_lab, run_lab
from .models import TargetInput, TargetUpdate, utc_now
from .service import Observatory, configure_logging, output_file
from .settings import LOOPBACK_HOSTS, load_settings
from .storage import ConflictError, NotFoundError


def integer(low: int, high: int) -> Callable[[str], int]:
    def parse(value: str) -> int:
        result = int(value)
        if not low <= result <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return result

    return parse


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(prog="netobs", description="Internet Observatory")
    cli.add_argument("--config", type=Path)
    cli.add_argument("--db", type=Path)
    cli.add_argument("--verbose", action="store_true")
    commands = cli.add_subparsers(dest="command", required=True)
    diagnose = commands.add_parser("diagnose", help="run a single protocol measurement")
    selection = diagnose.add_mutually_exclusive_group()
    selection.add_argument("--target", type=integer(1, 2**63 - 1))
    selection.add_argument("--url")
    diagnose.add_argument("--persist", action="store_true")
    diagnose.add_argument("--lab", action="store_true")

    monitor = commands.add_parser("monitor", help="sample enabled targets")
    monitor.add_argument("--lab", action="store_true")
    monitor.add_argument("--once", action="store_true")

    serve = commands.add_parser("serve", help="serve the dashboard and API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=integer(1, 65535), default=8000)
    serve.add_argument("--lab", action="store_true")
    serve.add_argument(
        "--no-monitor", action="store_true", help="serve data without running probes"
    )

    report = commands.add_parser("report", help="summarize measurements and disruption episodes")
    report.add_argument("--target", type=integer(1, 2**63 - 1))
    report.add_argument("--hours", type=integer(1, 720), default=24)

    export = commands.add_parser("export", help="export a page of historical measurements")
    export.add_argument("--format", choices=("json", "csv"), default="json")
    export.add_argument("--target", type=integer(1, 2**63 - 1))
    export.add_argument("--limit", type=integer(1, 10000), default=1000)
    export.add_argument("--before", type=integer(1, 2**63 - 1))
    export.add_argument("--output", type=Path)

    targets = commands.add_parser("targets", help="manage saved targets")
    action = targets.add_subparsers(dest="action", required=True)
    listing = action.add_parser("list")
    listing.add_argument("--archived", action="store_true")
    add = action.add_parser("add")
    add.add_argument("label")
    add.add_argument("url")
    add.add_argument("--interval", type=integer(5, 86400), default=30)
    add.add_argument("--paused", action="store_true")
    update = action.add_parser("update")
    update.add_argument("id", type=integer(1, 2**63 - 1))
    update.add_argument("--label")
    update.add_argument("--interval", type=integer(5, 86400))
    update.add_argument("--enabled", action=argparse.BooleanOptionalAction)
    archive = action.add_parser("archive")
    archive.add_argument("id", type=integer(1, 2**63 - 1))
    commands.add_parser("lab", help="run the controlled loopback HTTP and DNS services")
    return cli


async def measure_or_monitor(service: Observatory, args: argparse.Namespace) -> int:
    async with AsyncExitStack() as stack:
        if args.lab:
            await stack.enter_async_context(local_lab())
        if args.command == "monitor":
            await service.monitor(once=args.once)
            return 0
        if args.url and args.persist:
            raise ValueError("--persist requires a saved target")
        if args.url:
            target = TargetInput(
                label="Diagnostic", url=args.url, interval=service.settings.external_min_interval
            )
            target_id = None
        else:
            target = service.store.target(args.target or 1)
            target_id = target.id
            if target.archived:
                raise NotFoundError("active target not found")
        with service.store.probe_lease():
            result = await service.measure(
                service.probe_factory(service.settings),
                target,
                target_id,
                persist=args.persist,
            )
        print(result.model_dump_json(indent=2))
        return 1 if result.outcome == "disrupted" else 0


def targets_command(service: Observatory, args: argparse.Namespace) -> None:
    if args.action == "list":
        print(
            json.dumps(
                [item.model_dump() for item in service.store.targets(args.archived)], indent=2
            )
        )
    elif args.action == "add":
        target = service.add(
            TargetInput(
                label=args.label,
                url=args.url,
                interval=args.interval,
                enabled=not args.paused,
            )
        )
        print(target.model_dump_json(indent=2))
    elif args.action == "update":
        previous = service.store.target(args.id)
        target = service.update(
            args.id,
            TargetUpdate(
                label=args.label if args.label is not None else previous.label,
                interval=args.interval if args.interval is not None else previous.interval,
                enabled=args.enabled if args.enabled is not None else previous.enabled,
            ),
        )
        print(target.model_dump_json(indent=2))
    else:
        service.store.archive(args.id)


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    configure_logging(args.verbose)
    try:
        settings = load_settings(args.config, args.db)
        if args.command == "lab":
            asyncio.run(run_lab())
            return 0
        if args.command == "serve":
            if args.host not in LOOPBACK_HOSTS and not settings.api_token:
                raise ValueError("a non-loopback bind requires NETOBS_TOKEN")
            uvicorn.run(
                create_app(settings, monitor=not args.no_monitor, lab=args.lab),
                host=args.host,
                port=args.port,
                access_log=False,
                proxy_headers=bool(settings.trusted_proxy_ips),
                forwarded_allow_ips=",".join(settings.trusted_proxy_ips),
            )
            return 0
        service = Observatory(settings)
        service.initialize()
        if args.command in {"monitor", "diagnose"}:
            return asyncio.run(measure_or_monitor(service, args))
        if args.command == "targets":
            targets_command(service, args)
        elif args.command == "report":
            print(
                json.dumps(
                    service.store.summary(utc_now() - timedelta(hours=args.hours), args.target),
                    indent=2,
                )
            )
        elif args.command == "export":
            rows = service.store.measurements(
                target_id=args.target, limit=args.limit, before=args.before
            )
            content = export_measurements(rows, args.format)
            if args.output:
                output_file(args.output, content)
            else:
                sys.stdout.write(content)
        return 0
    except KeyboardInterrupt:
        return 130
    except ValidationError as error:
        fields = ", ".join(
            ".".join(map(str, issue["loc"])) or "settings" for issue in error.errors()
        )
        print(f"netobs: invalid fields ({fields})", file=sys.stderr)
        return 2
    except (ConflictError, NotFoundError, ValueError) as error:
        print(f"netobs: {error}", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, RuntimeError) as error:
        print(f"netobs: operation failed ({type(error).__name__})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

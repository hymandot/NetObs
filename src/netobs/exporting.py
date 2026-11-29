import csv
import io
import json
from collections.abc import Sequence
from typing import Literal

from .models import PROTOCOLS, Measurement

ExportFormat = Literal["json", "csv"]


def export_measurements(measurements: Sequence[Measurement], format: ExportFormat) -> str:
    rows = [measurement.model_dump(mode="json") for measurement in measurements]
    if format == "json":
        return json.dumps(rows, indent=2, ensure_ascii=False) + "\n"
    output = io.StringIO(newline="")
    fields = ["id", "target_id", "started_at", "outcome"]
    protocol_fields = ("status", "code", "latency_ms")
    writer = csv.writer(output)
    writer.writerow(
        [
            *fields,
            *(f"{protocol}_{field}" for protocol in PROTOCOLS for field in protocol_fields),
            "probes",
            "findings",
            "anomalies",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                *(row[field] for field in fields),
                *(
                    row["probes"][protocol][field]
                    for protocol in PROTOCOLS
                    for field in protocol_fields
                ),
                *(
                    json.dumps(row[field], ensure_ascii=False)
                    for field in ("probes", "findings", "anomalies")
                ),
            ]
        )
    return output.getvalue()

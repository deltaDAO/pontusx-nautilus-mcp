"""Find the maximum Celsius temperature across the stations in one sensor CSV."""
import csv
import json
from decimal import Decimal
from pathlib import Path


def summarize(path):
    maximum = None
    observations = 0
    matches = []
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream)
        required = {"sensor_id", "timestamp", "temperature_celsius"}
        if not required.issubset(rows.fieldnames or []):
            raise ValueError("CSV requires sensor_id, timestamp, and temperature_celsius")
        for row in rows:
            temperature = Decimal(row["temperature_celsius"])
            if not temperature.is_finite() or not row["sensor_id"] or not row["timestamp"]:
                raise ValueError(f"Invalid observation at line {rows.line_num}")
            observations += 1
            if maximum is None or temperature > maximum:
                maximum = temperature
                matches.clear()
            if temperature == maximum:
                matches.append({"sensor_id": row["sensor_id"], "timestamp": row["timestamp"]})
    if maximum is None:
        raise ValueError("The dataset has no observations")
    return {"maximum_celsius": str(maximum), "observations": observations, "matches": matches}


if __name__ == "__main__":
    files = [p for p in Path("/data/inputs").rglob("*") if p.is_file() and p.name != "algoCustomData.json"]
    if len(files) != 1:
        raise ValueError(f"Expected one sensor CSV, received {len(files)} input files")
    output = Path("/data/outputs/temperature-maximum.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(summarize(files[0]), indent=2) + "\n", encoding="utf-8")

import argparse
import json
from pathlib import Path

from engine import evaluate
from hubble import compare


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def read(path):
    limit = 2 * 1024 * 1024
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError("input exceeds size limit")
    return value.decode("utf-8")


def main():
    parser = argparse.ArgumentParser(description="Compare observed egress with explicit approved destinations using offline evidence.")
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--hubble", type=Path, help="synthetic local JSON lines")
    options = parser.parse_args()
    try:
        data = json.loads(read(options.fixture), object_pairs_hook=unique_object)
        if not isinstance(data, dict):
            raise ValueError("fixture must be a JSON object")
        extra = {}
        if options.hubble is None:
            findings = evaluate(data, options.fixture)
        else:
            findings, extra["coverage"] = compare(data, read(options.hubble), unique_object)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print(json.dumps({"status": "invalid_input", "findings": []}))
        return 2
    status = "findings" if findings else "ok"
    print(json.dumps({"status": status, "findings": findings, **extra}, sort_keys=True))
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())

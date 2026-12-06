"""
Contract Synchronization Test: Pydantic schemas vs TypeScript definitions.
Verifies that all fields exposed in backend/schemas/contracts.py are present
in frontend/src/types/contract.ts.
"""

import re
from pathlib import Path
import pytest
from backend.schemas.contracts import (
    ModbusPacket,
    Alert,
    DeviceProfile,
    StreamMessage,
)

TS_FILE = Path(__file__).resolve().parent.parent / "frontend" / "src" / "types" / "contract.ts"


def extract_ts_interface_fields(ts_content: str, interface_name: str) -> set[str]:
    """
    Extract property field names from an interface declaration in TypeScript file.
    Matches lines like: field_name: type; or field_name?: type;
    """
    pattern = rf"export\s+interface\s+{interface_name}(?:<[^>]+>)?\s*\{{([^}}]+)\}}"
    match = re.search(pattern, ts_content)
    if not match:
        raise ValueError(f"TypeScript interface '{interface_name}' not found in {TS_FILE}")

    body = match.group(1)
    fields = set()
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("//") or line.startswith("/*") or line.startswith("*"):
            continue
        field_match = re.match(r"^([a-zA-Z0-9_]+)\??\s*:", line)
        if field_match:
            fields.add(field_match.group(1))
    return fields


@pytest.mark.parametrize(
    "model_cls,ts_interface_name",
    [
        (ModbusPacket, "ModbusPacket"),
        (Alert, "Alert"),
        (DeviceProfile, "DeviceProfile"),
        (StreamMessage, "StreamMessage"),
    ],
)
def test_pydantic_fields_present_in_typescript_contracts(model_cls, ts_interface_name):
    """
    Assert that every field in Pydantic's model_json_schema() is present in TS interface.
    Fails immediately if any field is missing.
    """
    assert TS_FILE.exists(), f"TypeScript contract file does not exist at {TS_FILE}"
    ts_content = TS_FILE.read_text(encoding="utf-8")

    schema = model_cls.model_json_schema()
    py_fields = set(schema.get("properties", {}).keys())
    assert py_fields, f"No properties found in JSON schema for {model_cls.__name__}"

    ts_fields = extract_ts_interface_fields(ts_content, ts_interface_name)

    missing_in_ts = py_fields - ts_fields
    assert (
        not missing_in_ts
    ), f"Model '{model_cls.__name__}' has fields missing from TypeScript interface '{ts_interface_name}': {sorted(list(missing_in_ts))}"

"""Minimal JSON Schema validator for the subset observe/schema.json uses. Stdlib only.

Supported keywords: type, const, enum, required, properties, additionalProperties,
items, maxItems, maxLength, minimum, pattern, $ref (local "#/$defs/..." only).
Anything else in the schema is rejected so the schema can't silently outgrow the validator.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

SCHEMA_PATH = Path(__file__).with_name("schema.json")

SUPPORTED = {
    "$schema", "$id", "$defs", "$ref", "title", "description", "type", "const", "enum", "required",
    "properties", "additionalProperties", "items", "maxItems", "maxLength", "minimum", "pattern",
}
_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


class SchemaError(ValueError):
    """The instance does not match the schema. `errors` lists every problem found."""

    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors[:5]) + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""))
        self.errors = errors


@lru_cache(maxsize=1)
def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


@lru_cache(maxsize=64)
def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern)


def check_schema(schema: dict) -> list[str]:
    """Problems with the schema itself: unsupported keywords and unresolved $refs."""
    problems: list[str] = []
    defs = schema.get("$defs", {})

    def walk(node, path: str) -> None:
        if not isinstance(node, dict):
            return
        for key, val in node.items():
            if key not in SUPPORTED:
                problems.append(f"{path}: unsupported keyword {key!r}")
            if key == "$ref":
                name = val.removeprefix("#/$defs/")
                if not val.startswith("#/$defs/") or name not in defs:
                    problems.append(f"{path}: unresolved $ref {val!r}")
            elif key in ("properties", "$defs"):
                for name, sub in val.items():
                    walk(sub, f"{path}.{name}")
            elif key in ("items", "additionalProperties"):
                walk(val, f"{path}[{key}]")

    walk(schema, "$")
    return problems


def errors(instance, schema: dict | None = None) -> list[str]:
    root = schema if schema is not None else load_schema()
    out: list[str] = []
    _check(instance, root, root, "$", out)
    return out


def validate(instance, schema: dict | None = None) -> None:
    found = errors(instance, schema)
    if found:
        raise SchemaError(found)


def _check(value, node: dict, root: dict, path: str, out: list[str]) -> None:
    if "$ref" in node:
        node = root["$defs"][node["$ref"].removeprefix("#/$defs/")]

    if "const" in node and value != node["const"]:
        out.append(f"{path}: expected {node['const']!r}")
        return
    if "enum" in node and value not in node["enum"]:
        out.append(f"{path}: {value!r} not one of {node['enum']}")
        return
    if "type" in node:
        types = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(_TYPES[t](value) for t in types):
            out.append(f"{path}: expected {'/'.join(types)}, got {type(value).__name__}")
            return

    if isinstance(value, str):
        if "maxLength" in node and len(value) > node["maxLength"]:
            out.append(f"{path}: longer than {node['maxLength']}")
        if "pattern" in node and not _rx(node["pattern"]).search(value):
            out.append(f"{path}: does not match {node['pattern']}")
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in node and value < node["minimum"]:
            out.append(f"{path}: below minimum {node['minimum']}")
    elif isinstance(value, list):
        if "maxItems" in node and len(value) > node["maxItems"]:
            out.append(f"{path}: more than {node['maxItems']} items")
        if "items" in node:
            for i, item in enumerate(value):
                _check(item, node["items"], root, f"{path}[{i}]", out)
    elif isinstance(value, dict):
        for key in node.get("required", []):
            if key not in value:
                out.append(f"{path}: missing {key!r}")
        props = node.get("properties", {})
        extra = node.get("additionalProperties", True)
        for key, sub in value.items():
            if key in props:
                _check(sub, props[key], root, f"{path}.{key}", out)
            elif extra is False:
                out.append(f"{path}: unexpected property {key!r}")
            elif isinstance(extra, dict):
                _check(sub, extra, root, f"{path}.{key}", out)

"""
Validation of user-supplied JSON (catalogs, classification files, policies)
against the JSON Schemas in `data/`. Messages come from a fixed set of
templates and from the schemas' own `x-error` texts, never from jsonschema's
wording, so that every message a user can see is known in advance.
"""

from __future__ import annotations

import functools
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import jsonschema
from jsonschema.exceptions import ValidationError as SchemaError
from jsonschema.exceptions import best_match
from jsonschema.protocols import Validator

from .registry import DATA


class ValidationError(Exception):
    pass


def read_json(path: Path) -> object:
    """Reads a JSON file. Raises `ValidationError` naming the quoted path."""
    try:
        return json.loads(path.read_bytes().decode("utf-8"))
    except OSError as e:
        raise ValidationError(f"'{path}': {e.strerror}") from e
    except UnicodeDecodeError as e:
        raise ValidationError(f"'{path}': not valid UTF-8: {e}") from e
    except json.JSONDecodeError as e:
        raise ValidationError(
            f"'{path}': invalid JSON: {e.msg} (line {e.lineno}, column {e.colno})"
        ) from e


@functools.cache
def _schema(schema_name: str) -> dict[str, Any]:
    return json.loads((DATA / f"{schema_name}.schema.json").read_bytes())


@functools.cache
def _validator(schema_name: str) -> Validator:
    return jsonschema.Draft202012Validator(_schema(schema_name))


def validate(schema_name: str, data: object, source: str) -> None:
    """
    Validates `data` against `data/<schema_name>.schema.json`. Raises
    `ValidationError` with `<source>: <path>: <text>`, where path is the
    dotted location in the document (left out at the top level).
    """
    validator = _validator(schema_name)
    error = best_match(validator.iter_errors(data))
    if error is None:
        return
    # An error inside anyOf or oneOf is reported as that node, whose x-error
    # names every accepted form.
    while error.parent is not None:
        error = error.parent
    path = ".".join(str(part) for part in error.absolute_path)
    where = f"{source}: {path}: " if path else f"{source}: "
    raise ValidationError(where + _text(error, _schema(schema_name)))


def _text(error: SchemaError, schema: dict[str, Any]) -> str:
    instance = error.instance
    if error.validator == "required":
        missing = [k for k in error.validator_value if k not in instance]
        return f"missing '{missing[0]}'"
    if error.validator in ("additionalProperties", "unevaluatedProperties"):
        node = error.schema
        allowed = node.get("properties", {}) if isinstance(node, Mapping) else {}
        extra = [k for k in instance if k not in allowed]
        return f"unknown key '{extra[0]}'"
    if error.validator == "enum":
        return "must be one of: " + ", ".join(str(v) for v in error.validator_value)
    return _x_error(schema, error.absolute_schema_path)


def _x_error(schema: dict[str, Any], path: Iterable[Any]) -> str:
    """
    The x-error of the deepest schema node on `path` that has one. The path
    does not mention `$ref`s, so a node with a `$ref` stands for the node it
    refers to as well.
    """
    text = schema.get("x-error")
    node: Any = schema
    for part in path:
        while isinstance(node, dict) and part not in node and "$ref" in node:
            node = _resolve(schema, node["$ref"])
        node = node[part]
        for candidate in (node, _target(schema, node)):
            if isinstance(candidate, dict) and "x-error" in candidate:
                text = candidate["x-error"]
                break
    if text is None:
        raise AssertionError(f"no x-error on {list(path)}")
    return text


def _target(schema: dict[str, Any], node: object) -> dict[str, Any] | None:
    """The node a `$ref` node refers to, or None."""
    if isinstance(node, dict) and "$ref" in node:
        return _resolve(schema, node["$ref"])
    return None


def _resolve(schema: dict[str, Any], ref: str) -> dict[str, Any]:
    node: Any = schema
    for part in ref.removeprefix("#/").split("/"):
        node = node[part]
    return node

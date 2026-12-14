"""Parameter validation for declared tools (Wave 5, section 10).

Capability gating decides *whether* a tool may run; this decides *with
what*. A declared tool carries a JSON-Schema-shaped ``parameters`` object,
and arguments are validated against it before any handler, approval token
or MCP call happens — so a hostile argument cannot ride in on an otherwise
allowed tool.

Implemented subset (deliberately small, no dependencies):

* ``type`` (string/integer/number/boolean/object/array/null, or a list),
  ``enum``, ``const``
* ``object``: ``properties``, ``required``, ``additionalProperties``
  (bool or schema), ``minProperties``, ``maxProperties``
* ``array``: ``items`` (schema or list), ``minItems``, ``maxItems``,
  ``uniqueItems``
* ``string``: ``minLength``, ``maxLength``, ``pattern``
* numbers: ``minimum``, ``maximum``, ``exclusiveMinimum``,
  ``exclusiveMaximum``
* ``allOf``, ``anyOf``, ``oneOf``, ``not``

Annotation keywords (``$schema``, ``title``, ``description``, ``default``,
``examples``, ``format``, ``deprecated``, ``readOnly``, ``writeOnly``) are
ignored. Anything that would need a resolver — ``$ref``, ``$defs``,
``patternProperties``, ``dependencies``, ``if/then/else`` — is treated as
*unsupported* and the call is refused rather than run unvalidated. The
validator never returns values in an error: only a path and a short reason.
"""

import re

MAX_DEPTH = 10
ANNOTATIONS = frozenset({
    "$schema", "title", "description", "default", "examples", "example",
    "format", "deprecated", "readOnly", "writeOnly", "$comment", "$id",
    "$anchor",
})
UNSUPPORTED = frozenset({
    "$ref", "$defs", "definitions", "patternProperties", "dependencies",
    "dependentRequired", "dependentSchemas", "if", "then", "else",
    "propertyNames", "contains", "unevaluatedProperties", "unevaluatedItems",
    "prefixItems", "contentMediaType", "contentEncoding",
})


class SchemaUnsupported(ValueError):
    """The tool's schema uses a keyword this validator will not guess at."""

    def __init__(self, detail: str):
        super().__init__("unsupported-schema:%s" % detail)
        self.detail = detail


def unsupported_keywords(schema) -> list[str]:
    """Every unsupported keyword reachable in a schema (depth-bounded)."""
    found: list[str] = []

    def walk(node, depth=0):
        if depth > MAX_DEPTH:
            found.append("$depth")
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if key in UNSUPPORTED:
                    found.append(key)
                    continue
                if key in ("properties",) and isinstance(value, dict):
                    for sub in value.values():
                        walk(sub, depth + 1)
                elif key in ("items", "additionalProperties", "not",
                             "allOf", "anyOf", "oneOf") or key not in ANNOTATIONS:
                    walk(value, depth + 1)
        elif isinstance(node, list):
            for item in node:
                walk(item, depth + 1)

    walk(schema)
    return sorted(set(found))


def validate(schema, value, *, path: str = "args") -> list[str]:
    """Return a list of ``"<path>: <reason>"`` errors (empty = valid)."""
    if not isinstance(schema, dict):
        raise SchemaUnsupported("schema is not an object")
    bad = unsupported_keywords(schema)
    if bad:
        raise SchemaUnsupported(",".join(bad))
    errors: list[str] = []
    _validate(schema, value, path, errors, 0)
    return errors


def _type_name(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _matches_type(value, expected: str) -> bool:
    actual = _type_name(value)
    if expected == "number":
        return actual in ("number", "integer")
    if expected == "integer":
        return actual == "integer"
    return actual == expected


def _validate(schema: dict, value, path: str, errors: list[str], depth: int) -> None:
    if depth > MAX_DEPTH:
        raise SchemaUnsupported("$depth")
    if not isinstance(schema, dict):
        raise SchemaUnsupported("nested schema is not an object")
    bad = [key for key in schema if key in UNSUPPORTED]
    if bad:
        raise SchemaUnsupported(",".join(sorted(bad)))

    expected = schema.get("type")
    if expected is not None:
        names = expected if isinstance(expected, list) else [expected]
        if not any(_matches_type(value, str(name)) for name in names):
            errors.append("%s: expected %s" % (path, "/".join(map(str, names))))
            return

    if "const" in schema and value != schema["const"]:
        errors.append("%s: must equal const" % path)
    if isinstance(schema.get("enum"), list) and value not in schema["enum"]:
        errors.append("%s: not one of enum" % path)

    for index, sub in enumerate(schema.get("allOf") or []):
        _validate(sub, value, path, errors, depth + 1)

    if schema.get("anyOf"):
        branches = schema["anyOf"]
        if not any(not _probe(branch, value) for branch in branches):
            errors.append("%s: matches none of anyOf" % path)
    if schema.get("oneOf"):
        matches = sum(1 for branch in schema["oneOf"] if not _probe(branch, value))
        if matches != 1:
            errors.append("%s: matches %d of oneOf (need 1)" % (path, matches))
    if "not" in schema:
        if not _probe(schema["not"], value):
            errors.append("%s: matches a forbidden schema" % path)

    actual = _type_name(value)
    if actual == "object":
        _validate_object(schema, value, path, errors, depth)
    elif actual == "array":
        _validate_array(schema, value, path, errors, depth)
    elif actual == "string":
        _validate_string(schema, value, path, errors)
    elif actual in ("integer", "number"):
        _validate_number(schema, value, path, errors)


def _probe(schema, value) -> list[str]:
    errors: list[str] = []
    _validate(schema, value, "probe", errors, 1)
    return errors


def _validate_object(schema, value: dict, path: str, errors: list[str], depth: int) -> None:
    required = schema.get("required")
    if isinstance(required, list):
        for key in required:
            if key not in value:
                errors.append("%s.%s: required" % (path, key))
    properties = schema.get("properties")
    properties = properties if isinstance(properties, dict) else {}
    for key, item in value.items():
        if key in properties:
            _validate(properties[key], item, "%s.%s" % (path, key), errors, depth + 1)
            continue
        additional = schema.get("additionalProperties", True)
        if additional is False:
            errors.append("%s.%s: not allowed" % (path, key))
        elif isinstance(additional, dict):
            _validate(additional, item, "%s.%s" % (path, key), errors, depth + 1)
    minimum = schema.get("minProperties")
    if isinstance(minimum, int) and len(value) < minimum:
        errors.append("%s: fewer than %d properties" % (path, minimum))
    maximum = schema.get("maxProperties")
    if isinstance(maximum, int) and len(value) > maximum:
        errors.append("%s: more than %d properties" % (path, maximum))


def _validate_array(schema, value: list, path: str, errors: list[str], depth: int) -> None:
    items = schema.get("items")
    if isinstance(items, dict):
        for index, item in enumerate(value):
            _validate(items, item, "%s[%d]" % (path, index), errors, depth + 1)
    elif isinstance(items, list):
        for index, (sub, item) in enumerate(zip(items, value)):
            _validate(sub, item, "%s[%d]" % (path, index), errors, depth + 1)
    minimum = schema.get("minItems")
    if isinstance(minimum, int) and len(value) < minimum:
        errors.append("%s: fewer than %d items" % (path, minimum))
    maximum = schema.get("maxItems")
    if isinstance(maximum, int) and len(value) > maximum:
        errors.append("%s: more than %d items" % (path, maximum))
    if schema.get("uniqueItems") is True:
        seen = []
        for item in value:
            marker = repr(item)
            if marker in seen:
                errors.append("%s: duplicate item" % path)
                break
            seen.append(marker)


def _validate_string(schema, value: str, path: str, errors: list[str]) -> None:
    minimum = schema.get("minLength")
    if isinstance(minimum, int) and len(value) < minimum:
        errors.append("%s: shorter than %d" % (path, minimum))
    maximum = schema.get("maxLength")
    if isinstance(maximum, int) and len(value) > maximum:
        errors.append("%s: longer than %d" % (path, maximum))
    pattern = schema.get("pattern")
    if isinstance(pattern, str):
        try:
            if re.search(pattern, value) is None:
                errors.append("%s: does not match pattern" % path)
        except re.error:
            raise SchemaUnsupported("bad-pattern") from None


def _validate_number(schema, value, path: str, errors: list[str]) -> None:
    minimum = schema.get("minimum")
    if isinstance(minimum, (int, float)) and value < minimum:
        errors.append("%s: below minimum" % path)
    maximum = schema.get("maximum")
    if isinstance(maximum, (int, float)) and value > maximum:
        errors.append("%s: above maximum" % path)
    exclusive_min = schema.get("exclusiveMinimum")
    if isinstance(exclusive_min, (int, float)) and value <= exclusive_min:
        errors.append("%s: not above exclusiveMinimum" % path)
    exclusive_max = schema.get("exclusiveMaximum")
    if isinstance(exclusive_max, (int, float)) and value >= exclusive_max:
        errors.append("%s: not below exclusiveMaximum" % path)

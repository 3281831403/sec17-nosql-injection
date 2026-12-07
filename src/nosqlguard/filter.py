"""Mongo-style filter builder that refuses operator and projection injection."""

from __future__ import annotations

import hashlib
import re

ERROR = "query rejected"
STAGES = ("decode", "shape", "filter", "projection", "run")
MAX_KEYS = 8
MAX_IN = 5
MAX_PROJECTION = 8
MAX_TEXT = 64

META = ("projection", "sort", "limit")
OPS = ("$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in")
DIRECTIONS = (1, -1)
NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
BUNDLE_KEYS = ("query", "policy")
POLICY_KEYS = ("fields", "maxLimit", "defaultProjection", "operators")


def _fail():
    raise ValueError(ERROR)


def profile():
    """Report the filter vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "operators": list(OPS),
        "directions": list(DIRECTIONS),
        "in": MAX_IN,
        "projection": MAX_PROJECTION,
        "text": MAX_TEXT,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "filter": {},
        "projection": [],
        "sort": [],
        "audit": [],
    }


def decode(query, policy):
    """Validate the incoming document envelope."""
    if not isinstance(query, dict) or not isinstance(policy, dict):
        _fail()
    if set(policy) != set(POLICY_KEYS):
        _fail()
    fields = policy["fields"]
    if not isinstance(fields, dict) or not fields:
        _fail()
    if len(query) > MAX_KEYS:
        _fail()
    body = {}
    for key, value in query.items():
        if not isinstance(key, str) or not key:
            _fail()
        if key in META:
            continue
        if key.startswith("$"):
            continue
        if key not in fields and "." not in key:
            continue
        body[key] = value
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": [STAGES[0]],
        "body": body,
        "meta": {key: query[key] for key in META if key in query},
        "projection": [],
        "sort": [],
        "audit": [],
    }


def shape(state, policy):
    """Accept either a scalar or a single-operator document per field."""
    if state.get("stage") != "decode":
        return state
    operators = policy["operators"]
    if not isinstance(operators, list):
        _fail()
    normalised = {}
    for field, value in state["body"].items():
        if isinstance(value, dict):
            if not value:
                return dict(state, stage="shape", stages=list(STAGES[:2]), decision="rejected",
                            reason="empty_operator")
            op = next(iter(value))
            operand = value[op]
            if not op.startswith("$"):
                return dict(state, stage="shape", stages=list(STAGES[:2]), decision="rejected",
                            reason="unknown_operator")
            normalised[field] = {op: operand}
        else:
            normalised[field] = value
    return dict(state, stage="shape", stages=list(STAGES[:2]), decision="accepted",
                body=normalised)


def filter_values(state, policy):
    """Type-check every operand against the field type."""
    if state.get("stage") != "shape":
        return state
    fields = policy["fields"]

    def rejected(reason):
        return dict(state, stage="filter", stages=list(STAGES[:3]), decision="rejected",
                    reason=reason)

    for field, value in state["body"].items():
        kind = fields[field]
        if isinstance(value, dict):
            op = next(iter(value))
            operand = value[op]
        else:
            op = None
            operand = value
        if op == "$in":
            if not isinstance(operand, list):
                return rejected("type_mismatch")
            for item in operand:
                if kind == "int" and isinstance(item, bool):
                    return rejected("type_mismatch")
                if kind == "int" and not isinstance(item, int):
                    return rejected("type_mismatch")
                if kind == "str" and not isinstance(item, str):
                    return rejected("type_mismatch")
                if kind == "str" and (len(item) > MAX_TEXT or CONTROL.search(item) is not None):
                    return rejected("type_mismatch")
            continue
        if kind == "int":
            if isinstance(operand, str):
                return rejected("type_mismatch")
        else:
            if len(str(operand)) > MAX_TEXT or CONTROL.search(str(operand)) is not None:
                return rejected("type_mismatch")
    return dict(state, stage="filter", stages=list(STAGES[:3]), decision="accepted")


def projection(state, policy):
    """Resolve the projection, defaulting to the policy view."""
    if state.get("stage") != "filter":
        return state
    meta = state["meta"]
    allowed = policy["fields"]
    default = policy["defaultProjection"]
    if not isinstance(default, list):
        _fail()
    requested = meta.get("projection")
    if requested is None or requested == []:
        names = list(allowed)
    else:
        if not isinstance(requested, list) or not 1 <= len(requested) <= MAX_PROJECTION:
            _fail()
        names = []
        for item in requested:
            if not isinstance(item, str):
                _fail()
            names.append(item)
    for name in names:
        if name not in allowed:
            return dict(state, stage="projection", stages=list(STAGES[:4]), decision="rejected",
                        reason="unknown_projection")
    return dict(state, stage="projection", stages=list(STAGES[:4]), decision="accepted",
                projection=names)


def run(state, policy):
    """Validate sort and limit, then produce the executable query."""
    if state.get("stage") != "projection":
        return state
    meta = state["meta"]
    max_limit = policy["maxLimit"]
    sort = meta.get("sort")
    pairs = []
    if sort is not None:
        if not isinstance(sort, dict) or not 1 <= len(sort) <= 2:
            _fail()
        for field, direction in sort.items():
            if field not in policy["fields"]:
                return dict(state, stage="run", stages=list(STAGES[:4]), decision="rejected",
                            reason="unknown_sort")
            if not isinstance(direction, int) or isinstance(direction, bool):
                return dict(state, stage="run", stages=list(STAGES[:4]), decision="rejected",
                            reason="unknown_direction")
            pairs.append([field, direction])
    limit = meta.get("limit")
    if limit is None:
        limit = max_limit
    if not isinstance(limit, int) or isinstance(limit, bool) or not 0 < limit < max_limit:
        return dict(state, stage="run", stages=list(STAGES[:4]), decision="rejected",
                    reason="bad_limit")
    return dict(state, stage="run", stages=list(STAGES[:4]), decision="accepted",
                sort=pairs, limit=limit)


def emit(compiled):
    """Emit the executable filter document."""
    if compiled.get("stage") != "run":
        return compiled
    if compiled["decision"] != "accepted":
        return _rejected("run", compiled["reason"])
    digest = hashlib.sha256(
        repr([compiled["body"], compiled["projection"], compiled["limit"]]).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "state": "accepted",
        "stage": "emit",
        "stages": list(STAGES),
        "reason": "filter_built",
        "filter": dict(compiled["body"]),
        "projection": list(compiled["projection"]),
        "sort": [list(item) for item in compiled["sort"]],
        "limit": compiled["limit"],
        "audit": [{"fields": len(compiled["body"]), "digest": digest}],
    }


def run_query(bundle):
    """Drive decode, shape, filter, projection and run with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("decode", "malformed_bundle")
    policy = bundle["policy"]
    try:
        state = decode(bundle["query"], policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("decode", "malformed_query")
    for stage, handler in (
        ("shape", shape),
        ("filter", filter_values),
        ("projection", projection),
        ("run", run),
    ):
        try:
            state = handler(state, policy)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected(stage, "malformed_" + stage)
        if state["decision"] != "accepted":
            return _rejected(stage, state["reason"])
    return emit(state)
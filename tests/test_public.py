"""Public acceptance tests for the NoSQL filter exercise (surface level)."""

from __future__ import annotations

from nosqlguard import STAGES, decode, profile, run_query, shape

FIELDS = {
    "tenant": "str",
    "status": "str",
    "age": "int",
    "score": "int",
    "note": "str",
    "_internal": "str",
}
OPERATORS = ["$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in"]


def policy(**over):
    base = {
        "fields": FIELDS,
        "maxLimit": 100,
        "defaultProjection": ["tenant", "status"],
        "operators": OPERATORS,
    }
    base.update(over)
    return base


def query(**over):
    base = {
        "tenant": "acme",
        "status": {"$in": ["open", "new"]},
        "age": {"$gt": 18},
        "projection": ["tenant", "age"],
        "sort": {"age": -1},
        "limit": 20,
    }
    base.update(over)
    return base


def bundle(**over):
    return {"query": query(**over), "policy": policy()}


def test_profile_and_compiled_document():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["operators"] == OPERATORS
    assert front["directions"] == [1, -1]
    assert front["in"] == 5 and front["text"] == 64

    out = run_query(bundle())
    assert out["state"] == "accepted" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["filter"] == {
        "tenant": "acme",
        "status": {"$in": ["open", "new"]},
        "age": {"$gt": 18},
    }
    assert out["projection"] == ["tenant", "age"]
    assert out["sort"] == [["age", -1]]
    assert out["limit"] == 20

    narrow = run_query(bundle(projection=[]))
    assert narrow["state"] == "accepted"
    assert narrow["projection"] == ["tenant", "status"]


def test_dollar_key_is_refused():
    out = run_query(bundle(**{"$where": "this.age > 0"}))
    assert out["state"] == "rejected" and out["stage"] == "decode"
    assert out["filter"] == {} and out["audit"] == []


def test_unknown_operator_is_refused():
    out = run_query(bundle(age={"$regex": "^1"}))
    assert out["state"] == "rejected" and out["stage"] == "shape"
    assert out["reason"] == "unknown_operator"


def test_boolean_is_not_an_integer():
    out = run_query(bundle(age=True))
    assert out["state"] == "rejected" and out["stage"] == "filter"
    assert out["reason"] == "type_mismatch"


def test_underscore_projection_is_refused():
    out = run_query(bundle(projection=["tenant", "_internal"]))
    assert out["state"] == "rejected" and out["stage"] == "projection"
    assert out["reason"] == "underscore_projection"
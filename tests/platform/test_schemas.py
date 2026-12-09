from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas.api import ErrorResponse, QueryRequest
from app.schemas.scim import ScimError, ScimPatchRequest, ScimUser


def test_query_rejects_overlong_and_control_characters() -> None:
    QueryRequest(question="What is the latest HbA1c?\nThanks")
    for bad in ("", "x" * 2001, "drop\x00table", "bell\x07", "esc\x1b[2J"):
        with pytest.raises(ValidationError):
            QueryRequest(question=bad)


def test_query_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        QueryRequest.model_validate({"question": "hi", "tools": ["export"]})


def test_error_body_is_fixed_shape() -> None:
    body = ErrorResponse(error="not_available", request_id="r1").model_dump()
    assert body == {"error": "not_available", "request_id": "r1"}


def test_scim_user_rejects_unsupported_attributes() -> None:
    ScimUser.model_validate({"userName": "carol", "meta": {"resourceType": "User"}})
    with pytest.raises(ValidationError):
        ScimUser.model_validate({"userName": "carol", "password": "x"})
    with pytest.raises(ValidationError):
        ScimUser.model_validate({"userName": "carol", "roles": [{"value": "admin"}]})


def test_scim_patch_allows_only_subset_ops() -> None:
    ScimPatchRequest.model_validate(
        {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        }
    )
    with pytest.raises(ValidationError):
        ScimPatchRequest.model_validate(
            {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "move", "path": "active"}],
            }
        )


def test_scim_error_uses_error_schema() -> None:
    body = ScimError(status="400", scimType="invalidFilter", detail="Unsupported filter.")
    dumped = body.model_dump(exclude_none=True)
    assert dumped["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]

"""C2: the SCIM endpoints behave as docs/scim-subset.md describes."""

from __future__ import annotations

import pytest

from tests.contract.harness import stack

pytestmark = [pytest.mark.contract, pytest.mark.integration]

USER = {
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "carol",
    "name": {"givenName": "Carol", "familyName": "Synthetic"},
    "active": True,
}
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"


def test_scim_subset_supported_operations() -> None:
    with stack() as s:
        status, created = s.scim("POST", "/Users", USER)
        assert status == 201
        status, page = s.scim("GET", '/Users?filter=userName eq "carol"&count=1')
        assert status == 200
        assert page["totalResults"] == 1
        assert page["itemsPerPage"] == 1
        status, dup = s.scim("POST", "/Users", USER)
        assert (status, dup["scimType"]) == (409, "uniqueness")
        patch = {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        }
        status, _ = s.scim("PATCH", f"/Users/{created['id']}", patch)
        assert status == 200
        assert s.worker("b").ask("carol", "Any record?").result().status == 401


@pytest.mark.parametrize(
    "query",
    [
        '/Users?filter=userName co "car"',
        '/Users?filter=userName eq "carol" and active eq true',
        '/Users?filter=emails[value eq "x"]',
        "/Users?attributes=userName",
    ],
)
def test_scim_subset_rejects_unsupported_filters(query: str) -> None:
    with stack() as s:
        status, err = s.scim("GET", query)
        assert status == 400
        assert err["schemas"] == [ERROR_SCHEMA]
        assert err["scimType"] == "invalidFilter"


def test_scim_tenant_isolation() -> None:
    with stack() as s:
        _, created = s.scim("POST", "/Users", USER, tenant="t1")
        status, err = s.scim("GET", f"/Users/{created['id']}", tenant="t2")
        assert status == 404
        assert "carol" not in str(err)

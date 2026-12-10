"""SCIM subset behaviour beyond the C2 contract tests: tokens, tenant isolation,
the deprovisioning order and every refusal the subset documents."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.auth.scim import MAX_BODY_BYTES, RateLimiter, scim_router
from app.auth.scim_tokens import issue_token, tenant_for_token
from app.db.models import LogoutRetry, Revocation, ScimCredential, User
from tests.auth.fakes import RecordingSessions

pytestmark = pytest.mark.integration

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"


@dataclass
class Scim:
    http: TestClient
    tokens: dict[str, str]
    sessions: RecordingSessions

    def call(
        self, method: str, path: str, body: Any = None, *, tenant: str = "t1"
    ) -> tuple[int, dict[str, Any]]:
        resp = self.http.request(
            method,
            f"/scim/v2{path}",
            json=body,
            headers={"Authorization": f"Bearer {self.tokens[tenant]}"},
        )
        return resp.status_code, (resp.json() if resp.content else {})


def _make(engine: Engine, sessions: RecordingSessions, limiter: RateLimiter | None = None) -> Scim:
    app = FastAPI()
    app.include_router(scim_router(engine, sessions, rate_limiter=limiter))
    tokens = {t: issue_token(engine, t) for t in ("t1", "t2")}
    return Scim(TestClient(app), tokens, sessions)


@pytest.fixture
def scim(engine: Engine) -> Iterator[Scim]:
    yield _make(engine, RecordingSessions(engine))


def user_body(name: str = "carol", **extra: Any) -> dict[str, Any]:
    return {
        "schemas": [USER_SCHEMA],
        "userName": name,
        "externalId": f"sub-{name}",
        "name": {"givenName": name.title(), "familyName": "Synthetic"},
        "active": True,
        **extra,
    }


def patch(*ops: dict[str, Any]) -> dict[str, Any]:
    return {"schemas": [PATCH_SCHEMA], "Operations": list(ops)}


def live_revocations(engine: Engine, user_id: str) -> int:
    with Session(engine) as s:
        rows = s.execute(
            select(Revocation.id).where(
                Revocation.user_id == uuid.UUID(user_id), Revocation.lifted_at.is_(None)
            )
        )
        return len(rows.all())


def assert_error(status: int, body: dict[str, Any], expected: int, scim_type: str | None) -> None:
    assert status == expected
    assert body["schemas"] == [ERROR_SCHEMA]
    assert body["status"] == str(expected)
    assert body.get("scimType") == scim_type


# -- tokens ----------------------------------------------------------------------


def test_token_is_stored_only_as_its_sha256(engine: Engine) -> None:
    token = issue_token(engine, "t1")
    with Session(engine) as s:
        stored = s.execute(select(ScimCredential.token_sha256)).scalar_one()
    assert stored == hashlib.sha256(token.encode()).hexdigest()
    assert token not in stored
    assert tenant_for_token(engine, token) == "t1"
    # Holding the stored hash is not enough to authenticate.
    assert tenant_for_token(engine, stored) is None
    assert tenant_for_token(engine, token + "x") is None
    assert tenant_for_token(engine, "") is None
    assert tenant_for_token(engine, "a" * 10_000) is None


def test_rotating_a_token_invalidates_the_old_one(engine: Engine) -> None:
    old = issue_token(engine, "t1")
    new = issue_token(engine, "t1")
    assert tenant_for_token(engine, old) is None
    assert tenant_for_token(engine, new) == "t1"


@pytest.mark.parametrize("header", [None, "Basic abc", "Bearer ", "Bearer wrong-token"])
def test_requests_without_a_valid_token_get_401(scim: Scim, header: str | None) -> None:
    headers = {} if header is None else {"Authorization": header}
    for path in ("/Users", "/Groups", "/ServiceProviderConfig", "/Bulk"):
        resp = scim.http.get(f"/scim/v2{path}", headers=headers)
        assert_error(resp.status_code, resp.json(), 401, None)


# -- tenant isolation ------------------------------------------------------------


def test_other_tenant_cannot_see_or_change_a_user(scim: Scim, engine: Engine) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    path = f"/Users/{carol['id']}"
    _, missing = scim.call("GET", f"/Users/{uuid.uuid4()}", tenant="t2")

    for method, body in [
        ("GET", None),
        ("PUT", user_body(active=False)),
        ("PATCH", patch({"op": "replace", "path": "active", "value": False})),
        ("DELETE", None),
    ]:
        status, err = scim.call(method, path, body, tenant="t2")
        assert_error(status, err, 404, None)
        # Same body as a resource that does not exist anywhere.
        assert err == missing
        assert "carol" not in str(err)

    status, page = scim.call("GET", '/Users?filter=userName eq "carol"', tenant="t2")
    assert (status, page["totalResults"], page["Resources"]) == (200, 0, [])
    status, page = scim.call("GET", "/Users", tenant="t2")
    assert page["totalResults"] == 0
    status, still = scim.call("GET", path)
    assert still["active"] is True
    assert live_revocations(engine, carol["id"]) == 0
    assert scim.sessions.calls == []


def test_body_cannot_name_a_tenant(scim: Scim, engine: Engine) -> None:
    status, err = scim.call("POST", "/Users", user_body(tenant="t2"))
    assert_error(status, err, 400, "invalidValue")
    with Session(engine) as s:
        assert s.execute(select(User)).first() is None


def test_tenants_have_separate_user_names(scim: Scim) -> None:
    assert scim.call("POST", "/Users", user_body(), tenant="t1")[0] == 201
    assert scim.call("POST", "/Users", user_body(), tenant="t2")[0] == 201


def test_group_cannot_include_another_tenants_user(scim: Scim) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    group = {"schemas": [GROUP_SCHEMA], "displayName": "nurses"}
    foreign = {**group, "members": [{"value": carol["id"]}]}
    unknown = {**group, "members": [{"value": str(uuid.uuid4())}]}
    status_a, err_a = scim.call("POST", "/Groups", foreign, tenant="t2")
    status_b, err_b = scim.call("POST", "/Groups", unknown, tenant="t2")
    assert_error(status_a, err_a, 400, "invalidValue")
    assert (status_a, err_a) == (status_b, err_b)

    _, own = scim.call("POST", "/Groups", group, tenant="t2")
    add = patch({"op": "add", "path": "members", "value": [{"value": carol["id"]}]})
    status, err = scim.call("PATCH", f"/Groups/{own['id']}", add, tenant="t2")
    assert_error(status, err, 400, "invalidValue")
    status, err = scim.call("GET", f"/Groups/{own['id']}", tenant="t1")
    assert_error(status, err, 404, None)


# -- users -----------------------------------------------------------------------


def test_create_read_and_conflict(scim: Scim) -> None:
    status, carol = scim.call(
        "POST", "/Users", user_body(emails=[{"value": "carol@example.test", "primary": True}])
    )
    assert status == 201
    assert carol["userName"] == "carol"
    assert carol["externalId"] == "sub-carol"
    assert carol["emails"] == [{"value": "carol@example.test", "primary": True}]
    assert scim.call("GET", f"/Users/{carol['id']}") == (200, carol)

    status, err = scim.call("POST", "/Users", user_body())
    assert_error(status, err, 409, "uniqueness")
    assert "carol" not in str(err)
    status, err = scim.call("POST", "/Users", user_body("other", externalId="sub-carol"))
    assert_error(status, err, 409, "uniqueness")


@pytest.mark.parametrize(
    "extra",
    [
        {"password": "not-stored"},
        {"roles": [{"value": "admin"}]},
        {"phoneNumbers": [{"value": "555"}]},
        {"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "x"}},
        {"schemas": [USER_SCHEMA, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]},
        {"emails": [{"value": "a@example.test"}, {"value": "b@example.test"}]},
        {"emails": [{"value": "a@example.test", "type": "work"}]},
    ],
)
def test_unsupported_attributes_are_refused(scim: Scim, extra: dict[str, Any]) -> None:
    status, err = scim.call("POST", "/Users", user_body(**extra))
    assert_error(status, err, 400, "invalidValue")


def test_malformed_body_is_invalid_syntax(scim: Scim) -> None:
    resp = scim.http.post(
        "/scim/v2/Users",
        content=b"{not json",
        headers={"Authorization": f"Bearer {scim.tokens['t1']}"},
    )
    assert_error(resp.status_code, resp.json(), 400, "invalidSyntax")


def test_body_over_64_kib_is_refused(scim: Scim) -> None:
    body = user_body(externalId="x" * (MAX_BODY_BYTES + 1))
    status, err = scim.call("POST", "/Users", body)
    assert_error(status, err, 413, None)


def test_patch_deactivation_commits_revocation_before_logout(scim: Scim, engine: Engine) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    op = patch({"op": "Replace", "path": "active", "value": False})
    status, body = scim.call("PATCH", f"/Users/{carol['id']}", op)
    assert status == 200
    assert body["active"] is False
    assert live_revocations(engine, carol["id"]) == 1
    assert scim.sessions.calls == ["sub-carol"]
    assert scim.sessions.revoked_at_call == [True]


def test_failed_logout_is_queued_and_revocation_stands(engine: Engine) -> None:
    scim = _make(engine, RecordingSessions(engine, fail=True))
    _, carol = scim.call("POST", "/Users", user_body())
    op = patch({"op": "replace", "path": "active", "value": False})
    assert scim.call("PATCH", f"/Users/{carol['id']}", op)[0] == 200
    assert live_revocations(engine, carol["id"]) == 1
    with Session(engine) as s:
        queued = s.execute(select(LogoutRetry)).scalar_one()
    assert queued.user_id == uuid.UUID(carol["id"])
    assert queued.tenant == "t1"
    assert queued.attempts == 0
    assert queued.last_error_code == "ConnectError"


def test_reactivation_lifts_the_revocation(scim: Scim, engine: Engine) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    path = f"/Users/{carol['id']}"
    scim.call("PATCH", path, patch({"op": "replace", "path": "active", "value": False}))
    status, body = scim.call(
        "PATCH", path, patch({"op": "replace", "path": "active", "value": True})
    )
    assert (status, body["active"]) == (200, True)
    assert live_revocations(engine, carol["id"]) == 0
    with Session(engine) as s:
        assert s.execute(select(Revocation.lifted_at)).scalar_one() is not None


def test_patch_operations_are_all_or_nothing(scim: Scim, engine: Engine) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    path = f"/Users/{carol['id']}"
    ops = patch(
        {"op": "replace", "path": "active", "value": False},
        {"op": "replace", "path": "name.givenName", "value": "Changed"},
        {"op": "replace", "path": "title", "value": "x"},
    )
    status, err = scim.call("PATCH", path, ops)
    assert_error(status, err, 400, "invalidPath")
    _, after = scim.call("GET", path)
    assert after["active"] is True
    assert after["name"]["givenName"] == "Carol"
    assert live_revocations(engine, carol["id"]) == 0
    assert scim.sessions.calls == []


@pytest.mark.parametrize(
    ("op", "scim_type"),
    [
        ({"op": "add", "path": "name.givenName", "value": "x"}, "invalidPath"),
        ({"op": "remove", "path": "active"}, "invalidPath"),
        ({"op": "move", "path": "active", "value": True}, "invalidPath"),
        ({"op": "replace", "value": {"active": False}}, "invalidPath"),
        ({"op": "replace", "path": "roles", "value": []}, "invalidPath"),
        ({"op": "replace", "path": "active", "value": "no"}, "invalidValue"),
        (
            {"op": "replace", "path": "emails", "value": [{"value": "a"}, {"value": "b"}]},
            "invalidValue",
        ),
    ],
)
def test_unsupported_user_patch_is_refused(scim: Scim, op: dict[str, Any], scim_type: str) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    status, err = scim.call("PATCH", f"/Users/{carol['id']}", patch(op))
    assert_error(status, err, 400, scim_type)


def test_supported_user_patch_paths(scim: Scim) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    ops = patch(
        {"op": "replace", "path": "name.familyName", "value": "Other"},
        {"op": "replace", "path": f"{USER_SCHEMA}:name.givenName", "value": "Cara"},
        {"op": "replace", "path": "emails", "value": [{"value": "c@example.test"}]},
    )
    status, body = scim.call("PATCH", f"/Users/{carol['id']}", ops)
    assert status == 200
    assert body["name"] == {"givenName": "Cara", "familyName": "Other"}
    assert body["emails"] == [{"value": "c@example.test", "primary": True}]


def test_put_with_active_false_deprovisions(scim: Scim, engine: Engine) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    status, body = scim.call("PUT", f"/Users/{carol['id']}", user_body(active=False))
    assert (status, body["active"]) == (200, False)
    assert live_revocations(engine, carol["id"]) == 1
    assert scim.sessions.revoked_at_call == [True]


def test_put_replaces_attributes(scim: Scim) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    scim.call("POST", "/Users", user_body("dave"))
    replacement = {"schemas": [USER_SCHEMA], "userName": "carol2"}
    status, body = scim.call("PUT", f"/Users/{carol['id']}", replacement)
    assert status == 200
    assert body["userName"] == "carol2"
    assert "name" not in body
    assert "externalId" not in body
    status, err = scim.call("PUT", f"/Users/{carol['id']}", user_body("dave"))
    assert_error(status, err, 409, "uniqueness")


def test_delete_deprovisions_and_keeps_the_row(scim: Scim, engine: Engine) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    resp = scim.http.delete(
        f"/scim/v2/Users/{carol['id']}", headers={"Authorization": f"Bearer {scim.tokens['t1']}"}
    )
    assert (resp.status_code, resp.content) == (204, b"")
    status, body = scim.call("GET", f"/Users/{carol['id']}")
    assert (status, body["active"]) == (200, False)
    assert live_revocations(engine, carol["id"]) == 1
    assert scim.sessions.revoked_at_call == [True]


def test_create_inactive_user_is_revoked_from_the_start(scim: Scim, engine: Engine) -> None:
    status, carol = scim.call("POST", "/Users", user_body(active=False))
    assert (status, carol["active"]) == (201, False)
    assert live_revocations(engine, carol["id"]) == 1


# -- filters and pagination ------------------------------------------------------


@pytest.mark.parametrize(
    "query",
    [
        'filter=userName ne "carol"',
        'filter=userName sw "car"',
        "filter=userName pr",
        'filter=userName eq "carol" or userName eq "dave"',
        'filter=not (userName eq "carol")',
        'filter=(userName eq "carol")',
        'filter=emails[value eq "x"]',
        'filter=emails.value eq "x"',
        'filter=name.givenName eq "Carol"',
        'filter=active eq "true"',
        "filter=userName eq carol",
        "filter=",
        "attributes=userName",
        "excludedAttributes=emails",
        'filter=userName eq "a"&filter=userName eq "b"',
    ],
)
def test_unsupported_user_filters_are_refused(scim: Scim, query: str) -> None:
    status, err = scim.call("GET", f"/Users?{query}")
    assert_error(status, err, 400, "invalidFilter")


def test_unknown_or_malformed_list_parameters_are_refused(scim: Scim) -> None:
    for query in ("sortBy=userName", "count=ten", "startIndex=x"):
        status, err = scim.call("GET", f"/Users?{query}")
        assert_error(status, err, 400, "invalidValue")
    status, err = scim.call("GET", '/Groups?filter=members eq "x"')
    assert_error(status, err, 400, "invalidFilter")


def test_supported_filters(scim: Scim) -> None:
    scim.call("POST", "/Users", user_body())
    _, dave = scim.call("POST", "/Users", user_body("dave"))
    scim.call(
        "PATCH", f"/Users/{dave['id']}", patch({"op": "replace", "path": "active", "value": False})
    )
    for query, names in [
        ('filter=userName eq "carol"', ["carol"]),
        ('filter=USERNAME EQ "dave"', ["dave"]),
        ('filter=externalId eq "sub-dave"', ["dave"]),
        ("filter=active eq false", ["dave"]),
        ("filter=active eq true", ["carol"]),
        ('filter=userName eq "nobody"', []),
    ]:
        status, page = scim.call("GET", f"/Users?{query}")
        assert status == 200
        assert [r["userName"] for r in page["Resources"]] == names


def test_pagination_is_ordered_by_id_and_capped(scim: Scim) -> None:
    ids = sorted(scim.call("POST", "/Users", user_body(f"user{i}"))[1]["id"] for i in range(5))
    _, first = scim.call("GET", "/Users?count=2")
    assert (first["totalResults"], first["startIndex"], first["itemsPerPage"]) == (5, 1, 2)
    assert [r["id"] for r in first["Resources"]] == ids[:2]
    _, last = scim.call("GET", "/Users?startIndex=5&count=2")
    assert [r["id"] for r in last["Resources"]] == ids[4:]
    _, clamped = scim.call("GET", "/Users?startIndex=0&count=1000")
    assert (clamped["startIndex"], clamped["itemsPerPage"]) == (1, 5)
    _, empty = scim.call("GET", "/Users?count=0")
    assert (empty["totalResults"], empty["Resources"]) == (5, [])


# -- groups ----------------------------------------------------------------------


def test_group_lifecycle(scim: Scim) -> None:
    _, carol = scim.call("POST", "/Users", user_body())
    _, dave = scim.call("POST", "/Users", user_body("dave"))
    body = {"schemas": [GROUP_SCHEMA], "displayName": "nurses", "members": [{"value": carol["id"]}]}
    status, group = scim.call("POST", "/Groups", body)
    assert status == 201
    assert [m["value"] for m in group["members"]] == [carol["id"]]
    _, carol_now = scim.call("GET", f"/Users/{carol['id']}")
    assert carol_now["groups"] == [{"value": group["id"], "display": "nurses"}]

    path = f"/Groups/{group['id']}"
    add = patch({"op": "add", "path": "members", "value": [{"value": dave["id"]}]})
    _, after_add = scim.call("PATCH", path, add)
    assert {m["value"] for m in after_add["members"]} == {carol["id"], dave["id"]}

    remove = patch({"op": "remove", "path": f'members[value eq "{carol["id"]}"]'})
    _, after_remove = scim.call("PATCH", path, remove)
    assert [m["value"] for m in after_remove["members"]] == [dave["id"]]
    status, err = scim.call("PATCH", path, remove)
    assert_error(status, err, 400, "noTarget")

    rename = patch({"op": "replace", "path": "displayName", "value": "ward-a"})
    assert scim.call("PATCH", path, rename)[1]["displayName"] == "ward-a"
    _, page = scim.call("GET", '/Groups?filter=displayName eq "ward-a"')
    assert [g["id"] for g in page["Resources"]] == [group["id"]]

    status, err = scim.call("POST", "/Groups", {"schemas": [GROUP_SCHEMA], "displayName": "ward-a"})
    assert_error(status, err, 409, "uniqueness")


@pytest.mark.parametrize(
    "op",
    [
        {"op": "remove", "path": "members"},
        {"op": "remove", "path": "members", "value": [{"value": "x"}]},
        {"op": "replace", "path": "members", "value": []},
        {"op": "add", "path": "displayName", "value": "x"},
        {"op": "replace", "path": "externalId", "value": "x"},
    ],
)
def test_unsupported_group_patch_is_refused(scim: Scim, op: dict[str, Any]) -> None:
    _, group = scim.call("POST", "/Groups", {"schemas": [GROUP_SCHEMA], "displayName": "g"})
    status, err = scim.call("PATCH", f"/Groups/{group['id']}", patch(op))
    assert_error(status, err, 400, "invalidPath")


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/Bulk"),
        ("GET", "/Me"),
        ("GET", "/Schemas"),
        ("GET", "/ResourceTypes"),
        ("POST", "/Users/.search"),
        ("DELETE", "/Groups/{group}"),
        ("PUT", "/Groups/{group}"),
    ],
)
def test_unsupported_endpoints_are_refused(scim: Scim, method: str, path: str) -> None:
    _, group = scim.call("POST", "/Groups", {"schemas": [GROUP_SCHEMA], "displayName": "g"})
    body = {"schemas": [GROUP_SCHEMA], "displayName": "g2"} if method in ("POST", "PUT") else None
    status, err = scim.call(method, path.format(group=group["id"]), body)
    assert_error(status, err, 404, None)
    _, still = scim.call("GET", f"/Groups/{group['id']}")
    assert still["displayName"] == "g"


# -- service provider config and rate limit ----------------------------------------


def test_service_provider_config(scim: Scim) -> None:
    status, cfg = scim.call("GET", "/ServiceProviderConfig")
    assert status == 200
    assert cfg["patch"]["supported"] is True
    for feature in ("bulk", "sort", "etag", "changePassword"):
        assert cfg[feature]["supported"] is False
    assert cfg["filter"] == {"supported": True, "maxResults": 200}


def test_rate_limit_applies_per_tenant(engine: Engine) -> None:
    clock = [0.0]
    limiter = RateLimiter(rate_per_second=1.0, burst=2.0, clock=lambda: clock[0])
    scim = _make(engine, RecordingSessions(engine), limiter)
    assert scim.call("GET", "/Users")[0] == 200
    assert scim.call("GET", "/Users")[0] == 200
    status, err = scim.call("GET", "/Users")
    assert_error(status, err, 429, None)
    assert scim.call("GET", "/Users", tenant="t2")[0] == 200
    clock[0] += 1.0
    assert scim.call("GET", "/Users")[0] == 200

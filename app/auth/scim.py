"""SCIM 2.0 subset from docs/scim-subset.md (contract C2).

The tenant of every request comes from the provisioning bearer token and never
from the body, so a client for one tenant cannot read or write another tenant's
rows. A resource in another tenant gets the same 404 as one that does not exist.

Anything outside the subset is refused with a SCIM error instead of being
dropped, because a client that believes an attribute or filter was applied when
it was not ends up with the wrong access picture.

No postponed annotations: FastAPI reads the route signatures at definition time
and several dependencies are locals of scim_router.
"""

import json
import re
import threading
import time
import uuid
from collections.abc import Callable, Coroutine, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import ValidationError
from sqlalchemy import ColumnElement, Engine, func, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.auth.deprovision import logout_or_queue
from app.auth.keycloak_admin import SessionTerminator
from app.auth.revocation import lift_in_session, revoke_in_session
from app.auth.scim_tokens import tenant_for_token
from app.db.models import Group, GroupMember, User
from app.schemas.scim import (
    ERROR_SCHEMA,
    GROUP_SCHEMA,
    LIST_SCHEMA,
    PATCH_SCHEMA,
    USER_SCHEMA,
    ScimEmail,
    ScimGroup,
    ScimPatchRequest,
    ScimRef,
    ScimUser,
)

MEDIA_TYPE = "application/scim+json"
MAX_BODY_BYTES = 64 * 1024
DEFAULT_COUNT = 50
MAX_COUNT = 200
DEPROVISION_REASON = "scim_deactivated"
SERVICE_PROVIDER_CONFIG_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
_USER_URN_PREFIX = USER_SCHEMA.lower() + ":"
_GROUP_URN_PREFIX = GROUP_SCHEMA.lower() + ":"

_FILTER = re.compile(r'^\s*([A-Za-z][A-Za-z0-9]*)\s+([A-Za-z]+)\s+("(?:[^"\\]|\\.)*"|\S+)\s*$')
_MEMBER_PATH = re.compile(r'^members\[\s*value\s+eq\s+"([^"\\]*)"\s*\]$', re.IGNORECASE)


class ScimError(Exception):
    """Ends the request with a SCIM error body. detail is a fixed string and never
    carries request values, so an error cannot echo another tenant's data."""

    def __init__(self, status: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type

    def response(self) -> JSONResponse:
        body: dict[str, Any] = {
            "schemas": [ERROR_SCHEMA],
            "status": str(self.status),
            "detail": self.detail,
        }
        if self.scim_type is not None:
            body["scimType"] = self.scim_type
        headers = {"WWW-Authenticate": "Bearer"} if self.status == 401 else None
        return JSONResponse(body, status_code=self.status, media_type=MEDIA_TYPE, headers=headers)


def _unauthorized() -> ScimError:
    return ScimError(401, "Authentication required.")


def _not_found() -> ScimError:
    return ScimError(404, "Resource not found.")


def _invalid_value() -> ScimError:
    return ScimError(400, "Unsupported or invalid attribute value.", "invalidValue")


def _invalid_filter() -> ScimError:
    return ScimError(400, "Unsupported filter.", "invalidFilter")


def _invalid_path() -> ScimError:
    return ScimError(400, "Unsupported patch operation or path.", "invalidPath")


def _invalid_syntax() -> ScimError:
    return ScimError(400, "Malformed request.", "invalidSyntax")


def _no_target() -> ScimError:
    return ScimError(400, "Patch target not found.", "noTarget")


def _uniqueness() -> ScimError:
    return ScimError(409, "A resource with that name already exists.", "uniqueness")


class _ScimRoute(APIRoute):
    """Turns ScimError, raised in a dependency or an endpoint, into a SCIM error
    body. It sits on the router so the app-wide handlers in app/main.py, which
    use the gateway's own error format, never see SCIM errors."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def guarded(request: Request) -> Response:
            try:
                return await handler(request)
            except ScimError as err:
                return err.response()
            except RequestValidationError:
                return _invalid_syntax().response()
            except OperationalError:
                # Fail closed when the database cannot answer, including during
                # token lookup: no unauthenticated path falls through.
                return ScimError(503, "Service unavailable.").response()

        return guarded


@dataclass
class RateLimiter:
    """Token bucket per tenant, held in process memory. It is a guard against a
    runaway provisioning client, not a security boundary: each gateway process
    has its own buckets."""

    rate_per_second: float = 20.0
    burst: float = 100.0
    clock: Callable[[], float] = time.monotonic
    _buckets: dict[str, tuple[float, float]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def allow(self, tenant: str) -> bool:
        now = self.clock()
        with self._lock:
            tokens, last = self._buckets.get(tenant, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate_per_second)
            if tokens < 1.0:
                self._buckets[tenant] = (tokens, now)
                return False
            self._buckets[tenant] = (tokens - 1.0, now)
            return True


def _json(status: int, content: Any) -> JSONResponse:
    return JSONResponse(content, status_code=status, media_type=MEDIA_TYPE)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _parse_id(raw: str) -> uuid.UUID:
    try:
        return uuid.UUID(raw)
    except ValueError:
        raise _not_found() from None


_USER_FILTERS: dict[str, tuple[Any, type]] = {
    "username": (User.user_name, str),
    "externalid": (User.external_id, str),
    "active": (User.active, bool),
}
_GROUP_FILTERS: dict[str, tuple[Any, type]] = {
    "displayname": (Group.display_name, str),
    "externalid": (Group.external_id, str),
}


def parse_filter(raw: str, allowed: dict[str, tuple[Any, type]]) -> ColumnElement[bool]:
    """One `attribute eq value` clause. Everything else, including and/or/not,
    other operators and value paths, is refused rather than partly applied."""
    match = _FILTER.match(raw)
    if match is None:
        raise _invalid_filter()
    attribute, operator, literal = match.groups()
    if operator.lower() != "eq" or attribute.lower() not in allowed:
        raise _invalid_filter()
    column, kind = allowed[attribute.lower()]
    if kind is bool:
        if literal not in ("true", "false"):
            raise _invalid_filter()
        return column == (literal == "true")  # type: ignore[no-any-return]
    if not literal.startswith('"'):
        raise _invalid_filter()
    try:
        value = json.loads(literal)
    except ValueError:
        raise _invalid_filter() from None
    if not isinstance(value, str):
        raise _invalid_filter()
    return column == value  # type: ignore[no-any-return]


@dataclass(frozen=True)
class _Page:
    where: ColumnElement[bool] | None
    start_index: int
    count: int


def _int_param(raw: str) -> int:
    try:
        return int(raw)
    except ValueError:
        raise _invalid_value() from None


def parse_list_query(request: Request, allowed: dict[str, tuple[Any, type]]) -> _Page:
    params = request.query_params
    for key in params:
        if key in ("attributes", "excludedAttributes"):
            raise _invalid_filter()
        if key not in ("filter", "startIndex", "count"):
            raise _invalid_value()
        if len(params.getlist(key)) > 1:
            raise _invalid_filter() if key == "filter" else _invalid_value()
    where = None
    if "filter" in params:
        where = parse_filter(params["filter"], allowed)
    # RFC 7644 3.4.2.4: a startIndex below 1 is read as 1 and a negative count
    # as 0, rather than failing the request.
    start = max(1, _int_param(params["startIndex"])) if "startIndex" in params else 1
    count = DEFAULT_COUNT
    if "count" in params:
        count = min(MAX_COUNT, max(0, _int_param(params["count"])))
    return _Page(where, start, count)


def _list_response(total: int, start: int, resources: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": len(resources),
        "Resources": resources,
    }


@contextmanager
def _unique_violation_is_409() -> Iterator[None]:
    """Two concurrent creates can both pass the explicit name check; the database
    constraint decides, and its violation becomes 409 uniqueness."""
    try:
        yield
    except IntegrityError as exc:
        if getattr(exc.orig, "sqlstate", None) == "23505":
            raise _uniqueness() from None
        raise


# -- request bodies --------------------------------------------------------------


def _check_schemas(schemas: list[str], expected: str) -> None:
    if not schemas or any(s != expected for s in schemas):
        raise _invalid_value()


def parse_user(body: Any) -> ScimUser:
    if not isinstance(body, dict):
        raise _invalid_syntax()
    try:
        user = ScimUser.model_validate(body)
    except ValidationError:
        # Covers password, roles, the enterprise extension and a "tenant" key:
        # the model forbids unknown fields.
        raise _invalid_value() from None
    _check_schemas(user.schemas, USER_SCHEMA)
    _check_emails(user.emails)
    return user


def _check_emails(emails: list[ScimEmail]) -> None:
    # One email column. Keeping the primary and dropping the rest would tell the
    # client its other addresses were stored when they were not.
    if len(emails) > 1:
        raise _invalid_value()


def parse_group(body: Any) -> ScimGroup:
    if not isinstance(body, dict):
        raise _invalid_syntax()
    try:
        group = ScimGroup.model_validate(body)
    except ValidationError:
        raise _invalid_value() from None
    _check_schemas(group.schemas, GROUP_SCHEMA)
    return group


@dataclass(frozen=True)
class _Op:
    op: str
    path: str
    value: Any


def parse_patch(body: Any, urn_prefix: str) -> list[_Op]:
    """Ops are case-insensitive per RFC 7644; a path may carry the core schema
    URN. A path-less op (value is a whole resource) is outside the subset."""
    if not isinstance(body, dict) or not isinstance(body.get("Operations"), list):
        raise _invalid_syntax()
    normalized = []
    for raw in body["Operations"]:
        if not isinstance(raw, dict):
            raise _invalid_syntax()
        op = raw.get("op")
        if not isinstance(op, str) or op.lower() not in ("add", "remove", "replace"):
            raise _invalid_path()
        if not isinstance(raw.get("path"), str):
            raise _invalid_path()
        normalized.append({**raw, "op": op.lower()})
    try:
        request = ScimPatchRequest.model_validate({**body, "Operations": normalized})
    except ValidationError:
        raise _invalid_syntax() from None
    if request.schemas != [PATCH_SCHEMA]:
        raise _invalid_syntax()
    ops = []
    for item in request.operations:
        path = item.path.strip()
        if path.lower().startswith(urn_prefix):
            path = path[len(urn_prefix) :]
        ops.append(_Op(item.op, path, item.value))
    return ops


def _optional_name(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 256:
        raise _invalid_value()
    return value


# -- rendering -------------------------------------------------------------------


def _groups_by_user(
    session: Session, tenant: str, user_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[dict[str, str]]]:
    rows = session.execute(
        select(GroupMember.user_id, Group.id, Group.display_name)
        .join(Group, Group.id == GroupMember.group_id)
        .where(GroupMember.user_id.in_(list(user_ids)), Group.tenant == tenant)
        .order_by(Group.id)
    )
    out: dict[uuid.UUID, list[dict[str, str]]] = {}
    for user_id, group_id, name in rows:
        out.setdefault(user_id, []).append({"value": str(group_id), "display": name})
    return out


def _members_by_group(
    session: Session, tenant: str, group_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[dict[str, str]]]:
    rows = session.execute(
        select(GroupMember.group_id, User.id, User.user_name)
        .join(User, User.id == GroupMember.user_id)
        .where(GroupMember.group_id.in_(list(group_ids)), User.tenant == tenant)
        .order_by(User.id)
    )
    out: dict[uuid.UUID, list[dict[str, str]]] = {}
    for group_id, user_id, name in rows:
        out.setdefault(group_id, []).append({"value": str(user_id), "display": name})
    return out


def user_resource(user: User, groups: list[dict[str, str]]) -> dict[str, Any]:
    resource: dict[str, Any] = {
        "schemas": [USER_SCHEMA],
        "id": str(user.id),
        "userName": user.user_name,
        "active": user.active,
        "groups": groups,
        "meta": {
            "resourceType": "User",
            "created": _iso(user.created_at),
            "lastModified": _iso(user.updated_at),
        },
    }
    if user.external_id is not None:
        resource["externalId"] = user.external_id
    name = {
        k: v
        for k, v in (("givenName", user.given_name), ("familyName", user.family_name))
        if v is not None
    }
    if name:
        resource["name"] = name
    if user.email is not None:
        resource["emails"] = [{"value": user.email, "primary": True}]
    return resource


def group_resource(group: Group, members: list[dict[str, str]]) -> dict[str, Any]:
    resource: dict[str, Any] = {
        "schemas": [GROUP_SCHEMA],
        "id": str(group.id),
        "displayName": group.display_name,
        "members": members,
        "meta": {"resourceType": "Group", "created": _iso(group.created_at)},
    }
    if group.external_id is not None:
        resource["externalId"] = group.external_id
    return resource


def _render_user(session: Session, tenant: str, user: User) -> dict[str, Any]:
    return user_resource(user, _groups_by_user(session, tenant, [user.id]).get(user.id, []))


def _render_group(session: Session, tenant: str, group: Group) -> dict[str, Any]:
    return group_resource(group, _members_by_group(session, tenant, [group.id]).get(group.id, []))


# -- lookups ---------------------------------------------------------------------


def _load_user(session: Session, tenant: str, raw_id: str, *, lock: bool = False) -> User:
    stmt = select(User).where(User.id == _parse_id(raw_id), User.tenant == tenant)
    if lock:
        stmt = stmt.with_for_update()
    user = session.execute(stmt).scalar_one_or_none()
    if user is None:
        raise _not_found()
    return user


def _load_group(session: Session, tenant: str, raw_id: str, *, lock: bool = False) -> Group:
    stmt = select(Group).where(Group.id == _parse_id(raw_id), Group.tenant == tenant)
    if lock:
        stmt = stmt.with_for_update()
    group = session.execute(stmt).scalar_one_or_none()
    if group is None:
        raise _not_found()
    return group


def _user_name_taken(session: Session, tenant: str, name: str) -> bool:
    stmt = select(User.id).where(User.tenant == tenant, User.user_name == name)
    return session.execute(stmt).first() is not None


def _display_name_taken(session: Session, tenant: str, name: str) -> bool:
    stmt = select(Group.id).where(Group.tenant == tenant, Group.display_name == name)
    return session.execute(stmt).first() is not None


def _tenant_user_ids(session: Session, tenant: str, refs: list[ScimRef]) -> list[uuid.UUID]:
    """Resolve member references to users of this tenant. An unknown id and an id
    from another tenant get the same error."""
    wanted: list[uuid.UUID] = []
    for ref in refs:
        try:
            wanted.append(uuid.UUID(ref.value))
        except ValueError:
            raise _invalid_value() from None
    if not wanted:
        return []
    found = set(
        session.execute(select(User.id).where(User.id.in_(wanted), User.tenant == tenant))
        .scalars()
        .all()
    )
    if any(w not in found for w in wanted):
        raise _invalid_value()
    return list(dict.fromkeys(wanted))


def _member_refs(value: Any) -> list[ScimRef]:
    if not isinstance(value, list) or not value:
        raise _invalid_value()
    try:
        return [ScimRef.model_validate(v) for v in value]
    except ValidationError:
        raise _invalid_value() from None


# -- router ----------------------------------------------------------------------


def _service_provider_config() -> dict[str, Any]:
    unsupported = {"supported": False}
    return {
        "schemas": [SERVICE_PROVIDER_CONFIG_SCHEMA],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": MAX_COUNT},
        "changePassword": unsupported,
        "sort": unsupported,
        "etag": unsupported,
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "Provisioning bearer token",
                "description": "One bearer token per tenant.",
            }
        ],
        "meta": {"resourceType": "ServiceProviderConfig"},
    }


def scim_router(
    engine: Engine,
    sessions: SessionTerminator,
    *,
    rate_limiter: RateLimiter | None = None,
) -> APIRouter:
    """SCIM endpoints under /scim/v2. Deactivation commits the revocation before
    the response and runs the Keycloak logout after it, as C1 requires."""
    limiter = rate_limiter if rate_limiter is not None else RateLimiter()
    router = APIRouter(prefix="/scim/v2", route_class=_ScimRoute)

    def require_tenant(request: Request) -> str:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise _unauthorized()
        tenant = tenant_for_token(engine, token.strip())
        if tenant is None:
            raise _unauthorized()
        if not limiter.allow(tenant):
            raise ScimError(429, "Too many requests.")
        return tenant

    Tenant = Annotated[str, Depends(require_tenant)]

    async def read_body(request: Request, _tenant: Tenant) -> Any:
        # Depends on the tenant so an unauthenticated caller cannot make the
        # gateway buffer a body.
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            raise ScimError(413, "Request body too large.")
        data = bytearray()
        async for chunk in request.stream():
            data.extend(chunk)
            if len(data) > MAX_BODY_BYTES:
                raise ScimError(413, "Request body too large.")
        try:
            return json.loads(bytes(data))
        except ValueError:
            raise _invalid_syntax() from None

    Body = Annotated[Any, Depends(read_body)]

    def schedule_logout(
        background: BackgroundTasks, tenant: str, user_id: uuid.UUID, subjects: set[str | None]
    ) -> None:
        for subject in sorted(s for s in subjects if s is not None):
            background.add_task(logout_or_queue, engine, tenant, user_id, subject, sessions)

    @router.get("/ServiceProviderConfig")
    def service_provider_config(_tenant: Tenant) -> Response:
        return _json(200, _service_provider_config())

    # -- users -------------------------------------------------------------------

    @router.get("/Users")
    def list_users(tenant: Tenant, request: Request) -> Response:
        page = parse_list_query(request, _USER_FILTERS)
        conditions: list[ColumnElement[bool]] = [User.tenant == tenant]
        if page.where is not None:
            conditions.append(page.where)
        with Session(engine) as session:
            total = session.execute(select(func.count()).select_from(User).where(*conditions))
            users = (
                session.execute(
                    select(User)
                    .where(*conditions)
                    .order_by(User.id)
                    .offset(page.start_index - 1)
                    .limit(page.count)
                )
                .scalars()
                .all()
            )
            groups = _groups_by_user(session, tenant, [u.id for u in users])
            resources = [user_resource(u, groups.get(u.id, [])) for u in users]
            return _json(200, _list_response(total.scalar_one(), page.start_index, resources))

    @router.post("/Users")
    def create_user(tenant: Tenant, body: Body, background: BackgroundTasks) -> Response:
        parsed = parse_user(body)
        with Session(engine) as session, _unique_violation_is_409(), session.begin():
            if _user_name_taken(session, tenant, parsed.user_name):
                raise _uniqueness()
            user = User(
                tenant=tenant,
                user_name=parsed.user_name,
                external_id=parsed.external_id,
                given_name=parsed.name.given_name if parsed.name else None,
                family_name=parsed.name.family_name if parsed.name else None,
                email=parsed.emails[0].value if parsed.emails else None,
                active=True,
            )
            session.add(user)
            session.flush()
            if not parsed.active:
                revoke_in_session(session, user, DEPROVISION_REASON)
            resource = _render_user(session, tenant, user)
            user_id, subject = user.id, user.external_id
        if not parsed.active:
            schedule_logout(background, tenant, user_id, {subject})
        return _json(201, resource)

    @router.get("/Users/{user_id}")
    def get_user(tenant: Tenant, user_id: str) -> Response:
        with Session(engine) as session:
            return _json(200, _render_user(session, tenant, _load_user(session, tenant, user_id)))

    @router.put("/Users/{user_id}")
    def replace_user(
        tenant: Tenant, user_id: str, body: Body, background: BackgroundTasks
    ) -> Response:
        parsed = parse_user(body)
        with Session(engine) as session, _unique_violation_is_409(), session.begin():
            user = _load_user(session, tenant, user_id, lock=True)
            subjects = {user.external_id}
            if parsed.user_name != user.user_name and _user_name_taken(
                session, tenant, parsed.user_name
            ):
                raise _uniqueness()
            user.user_name = parsed.user_name
            user.external_id = parsed.external_id
            user.given_name = parsed.name.given_name if parsed.name else None
            user.family_name = parsed.name.family_name if parsed.name else None
            user.email = parsed.emails[0].value if parsed.emails else None
            user.updated_at = datetime.now(UTC)
            if parsed.active and not user.active:
                lift_in_session(session, user)
            elif not parsed.active:
                revoke_in_session(session, user, DEPROVISION_REASON)
            session.flush()
            resource = _render_user(session, tenant, user)
            uid = user.id
            subjects.add(user.external_id)
        if not parsed.active:
            # A PUT can change externalId and deactivate at once; both subjects
            # may hold Keycloak sessions for this account.
            schedule_logout(background, tenant, uid, subjects)
        return _json(200, resource)

    @router.patch("/Users/{user_id}")
    def patch_user(
        tenant: Tenant, user_id: str, body: Body, background: BackgroundTasks
    ) -> Response:
        ops = parse_patch(body, _USER_URN_PREFIX)
        deactivated = False
        with Session(engine) as session, _unique_violation_is_409(), session.begin():
            user = _load_user(session, tenant, user_id, lock=True)
            for op in ops:
                path = op.path.lower()
                if op.op != "replace":
                    raise _invalid_path()
                if path == "active":
                    if not isinstance(op.value, bool):
                        raise _invalid_value()
                    if op.value and not user.active:
                        lift_in_session(session, user)
                    elif not op.value:
                        revoke_in_session(session, user, DEPROVISION_REASON)
                        deactivated = True
                elif path == "name.givenname":
                    user.given_name = _optional_name(op.value)
                elif path == "name.familyname":
                    user.family_name = _optional_name(op.value)
                elif path == "emails":
                    if not isinstance(op.value, list):
                        raise _invalid_value()
                    try:
                        emails = [ScimEmail.model_validate(e) for e in op.value]
                    except ValidationError:
                        raise _invalid_value() from None
                    _check_emails(emails)
                    user.email = emails[0].value if emails else None
                else:
                    raise _invalid_path()
            user.updated_at = datetime.now(UTC)
            session.flush()
            resource = _render_user(session, tenant, user)
            deactivated = deactivated and not user.active
            uid, subject = user.id, user.external_id
        if deactivated:
            schedule_logout(background, tenant, uid, {subject})
        return _json(200, resource)

    @router.delete("/Users/{user_id}")
    def delete_user(tenant: Tenant, user_id: str, background: BackgroundTasks) -> Response:
        # The row stays: audit entries and revocations refer to it. DELETE means
        # the same as active=false.
        with Session(engine) as session, session.begin():
            user = _load_user(session, tenant, user_id, lock=True)
            revoke_in_session(session, user, DEPROVISION_REASON)
            uid, subject = user.id, user.external_id
        schedule_logout(background, tenant, uid, {subject})
        return Response(status_code=204)

    # -- groups ------------------------------------------------------------------

    @router.get("/Groups")
    def list_groups(tenant: Tenant, request: Request) -> Response:
        page = parse_list_query(request, _GROUP_FILTERS)
        conditions: list[ColumnElement[bool]] = [Group.tenant == tenant]
        if page.where is not None:
            conditions.append(page.where)
        with Session(engine) as session:
            total = session.execute(select(func.count()).select_from(Group).where(*conditions))
            groups = (
                session.execute(
                    select(Group)
                    .where(*conditions)
                    .order_by(Group.id)
                    .offset(page.start_index - 1)
                    .limit(page.count)
                )
                .scalars()
                .all()
            )
            members = _members_by_group(session, tenant, [g.id for g in groups])
            resources = [group_resource(g, members.get(g.id, [])) for g in groups]
            return _json(200, _list_response(total.scalar_one(), page.start_index, resources))

    @router.post("/Groups")
    def create_group(tenant: Tenant, body: Body) -> Response:
        parsed = parse_group(body)
        with Session(engine) as session, _unique_violation_is_409(), session.begin():
            if _display_name_taken(session, tenant, parsed.display_name):
                raise _uniqueness()
            member_ids = _tenant_user_ids(session, tenant, parsed.members)
            group = Group(
                tenant=tenant, display_name=parsed.display_name, external_id=parsed.external_id
            )
            session.add(group)
            session.flush()
            session.add_all(GroupMember(group_id=group.id, user_id=m) for m in member_ids)
            session.flush()
            resource = _render_group(session, tenant, group)
        return _json(201, resource)

    @router.get("/Groups/{group_id}")
    def get_group(tenant: Tenant, group_id: str) -> Response:
        with Session(engine) as session:
            group = _load_group(session, tenant, group_id)
            return _json(200, _render_group(session, tenant, group))

    @router.patch("/Groups/{group_id}")
    def patch_group(tenant: Tenant, group_id: str, body: Body) -> Response:
        ops = parse_patch(body, _GROUP_URN_PREFIX)
        with Session(engine) as session, _unique_violation_is_409(), session.begin():
            group = _load_group(session, tenant, group_id, lock=True)
            for op in ops:
                _apply_group_op(session, tenant, group, op)
            session.flush()
            resource = _render_group(session, tenant, group)
        return _json(200, resource)

    @router.api_route(
        "/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False
    )
    def unsupported(_tenant: Tenant, rest: str) -> Response:
        # /Bulk, /Me, /Schemas, /ResourceTypes, .search and DELETE or PUT on a
        # group land here. Authentication runs first so an anonymous caller
        # cannot map the endpoint list.
        raise _not_found()

    return router


def _apply_group_op(session: Session, tenant: str, group: Group, op: _Op) -> None:
    path = op.path.lower()
    if op.op == "add" and path == "members":
        current = set(
            session.execute(select(GroupMember.user_id).where(GroupMember.group_id == group.id))
            .scalars()
            .all()
        )
        for user_id in _tenant_user_ids(session, tenant, _member_refs(op.value)):
            if user_id not in current:
                session.add(GroupMember(group_id=group.id, user_id=user_id))
        return
    if op.op == "replace" and path == "displayname":
        if not isinstance(op.value, str) or not 1 <= len(op.value) <= 256:
            raise _invalid_value()
        if op.value != group.display_name and _display_name_taken(session, tenant, op.value):
            raise _uniqueness()
        group.display_name = op.value
        return
    member = _MEMBER_PATH.match(op.path)
    if op.op == "remove" and member is not None:
        try:
            user_id = uuid.UUID(member.group(1))
        except ValueError:
            raise _no_target() from None
        row = session.get(GroupMember, (group.id, user_id))
        if row is None:
            raise _no_target()
        session.delete(row)
        return
    raise _invalid_path()

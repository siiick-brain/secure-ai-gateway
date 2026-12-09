"""SCIM bodies for the subset in docs/scim-subset.md.

Models forbid unknown fields so an attribute outside the subset is rejected with
invalidValue instead of being dropped while the client believes it applied.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"


class _Scim(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ScimName(_Scim):
    given_name: str | None = Field(default=None, alias="givenName", max_length=256)
    family_name: str | None = Field(default=None, alias="familyName", max_length=256)


class ScimEmail(_Scim):
    value: str = Field(max_length=320)
    primary: bool = False


class ScimRef(_Scim):
    value: str
    display: str | None = None


class ScimUser(_Scim):
    schemas: list[str] = [USER_SCHEMA]
    id: str | None = None
    external_id: str | None = Field(default=None, alias="externalId", max_length=256)
    user_name: str = Field(alias="userName", min_length=1, max_length=256)
    name: ScimName | None = None
    active: bool = True
    emails: list[ScimEmail] = []
    groups: list[ScimRef] = []  # read only, ignored on input
    meta: dict[str, Any] | None = None  # read only, ignored on input


class ScimGroup(_Scim):
    schemas: list[str] = [GROUP_SCHEMA]
    id: str | None = None
    external_id: str | None = Field(default=None, alias="externalId", max_length=256)
    display_name: str = Field(alias="displayName", min_length=1, max_length=256)
    members: list[ScimRef] = []
    meta: dict[str, Any] | None = None


class ScimPatchOperation(_Scim):
    op: Literal["add", "remove", "replace"]
    path: str = Field(max_length=256)
    value: Any = None


class ScimPatchRequest(_Scim):
    schemas: list[Literal["urn:ietf:params:scim:api:messages:2.0:PatchOp"]]
    operations: list[ScimPatchOperation] = Field(alias="Operations", min_length=1, max_length=50)


class ScimListResponse(_Scim):
    schemas: list[str] = [LIST_SCHEMA]
    total_results: int = Field(alias="totalResults")
    start_index: int = Field(alias="startIndex")
    items_per_page: int = Field(alias="itemsPerPage")
    resources: list[dict[str, Any]] = Field(alias="Resources")


class ScimError(_Scim):
    schemas: list[str] = [ERROR_SCHEMA]
    status: str
    scim_type: (
        Literal[
            "invalidFilter",
            "invalidPath",
            "invalidValue",
            "invalidSyntax",
            "noTarget",
            "uniqueness",
        ]
        | None
    ) = Field(default=None, alias="scimType")
    detail: str

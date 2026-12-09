# SCIM 2.0 subset

The gateway implements a subset of SCIM 2.0 (RFC 7643 and RFC 7644) for user and group provisioning. It is not a complete SCIM service provider. Anything not listed here is unsupported and returns an error rather than being ignored.

Base path: `/scim/v2`. Media type: `application/scim+json`.

## Authentication and tenancy

Each tenant has one provisioning bearer token. The gateway stores only its SHA-256 hash and compares in constant time. The tenant of every created or changed resource is the tenant the token belongs to. Request bodies cannot name a tenant, so a provisioning client for one tenant cannot write into another.

## Endpoints

| Method | Path | Notes |
|---|---|---|
| GET | `/ServiceProviderConfig` | Advertises patch=true, bulk/sort/etag/changePassword=false, filter maxResults 200 |
| GET | `/Users` | Filter and pagination below |
| POST | `/Users` | 409 `uniqueness` if `userName` exists in the tenant |
| GET | `/Users/{id}` | |
| PUT | `/Users/{id}` | Full replace of supported attributes |
| PATCH | `/Users/{id}` | Operations below |
| DELETE | `/Users/{id}` | Deprovisions (same as `active=false`) and returns 204. The row is kept for audit |
| GET | `/Groups` | Filter and pagination below |
| POST | `/Groups` | |
| GET | `/Groups/{id}` | |
| PATCH | `/Groups/{id}` | Operations below |

Not supported: `/Bulk`, `/Me`, `/Schemas`, `/ResourceTypes`, `.search` via POST, `DELETE /Groups/{id}`, `PUT /Groups/{id}`.

## Attributes

User: `id` (server assigned, read only), `externalId`, `userName` (required, unique per tenant), `name.givenName`, `name.familyName`, `active`, `emails` (value and primary only), `groups` (read only, derived from group membership).

Group: `id`, `externalId`, `displayName` (required, unique per tenant), `members` (value is a user `id`).

Not supported: `password`, `roles`, `entitlements`, `x509Certificates`, `phoneNumbers`, `addresses`, `photos`, the enterprise user extension and any custom schema. Roles come from Keycloak realm roles. A request that sets an unsupported attribute gets 400 `invalidValue`.

## Filters

One clause of the form `attribute eq "value"`.

| Resource | Filterable attributes |
|---|---|
| User | `userName`, `externalId`, `active` |
| Group | `displayName`, `externalId` |

Unsupported: every operator other than `eq` (`ne`, `co`, `sw`, `ew`, `pr`, `gt`, `ge`, `lt`, `le`), `and`, `or`, `not`, grouping, value paths and attribute projection (`attributes`, `excludedAttributes`). Any of these returns 400 `invalidFilter`.

## PATCH operations

| Resource | op | path | Effect |
|---|---|---|---|
| User | replace | `active` | `false` triggers deprovisioning (below); `true` removes the user's revocation entry |
| User | replace | `name.givenName`, `name.familyName`, `emails` | |
| Group | add | `members` | |
| Group | remove | `members[value eq "<id>"]` | Takes effect at the member's next decision point |
| Group | replace | `displayName` | |

Any other op or path returns 400 `invalidPath` or `noTarget`. Operations in one request apply in one transaction; one failure rolls them all back.

## Pagination

`startIndex` is 1-based, default 1. `count` defaults to 50 and is capped at 200. Responses carry `totalResults`, `startIndex` and `itemsPerPage`, ordered by `id`. There are no cursors.

## Errors

Errors use the SCIM error schema with an HTTP status, an optional `scimType` and a `detail` that never echoes request values:

```json
{"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "400", "scimType": "invalidFilter", "detail": "Unsupported filter."}
```

| Status | scimType | Cause |
|---|---|---|
| 400 | `invalidFilter`, `invalidPath`, `invalidValue`, `invalidSyntax`, `noTarget` | Request outside this subset or malformed |
| 401 | | Missing or unknown bearer token |
| 404 | | Resource not in the caller's tenant (also returned when it exists in another tenant) |
| 409 | `uniqueness` | Duplicate `userName` or `displayName` |
| 413 | | Body over 64 KiB |
| 429 | | Rate limit |

## Deprovisioning order

Setting `active=false` (by PATCH, PUT or DELETE) follows contract C1:

1. In one local transaction: mark the user inactive and insert a `revocations` row. Access ends when this commits.
2. Call Keycloak to end the user's sessions.
3. If that call fails, enqueue the user in `logout_retry_queue`. A background worker retries with exponential backoff. The local revocation stays in force regardless.

The SCIM response returns after step 1 commits. It does not wait for Keycloak.

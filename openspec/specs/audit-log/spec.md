# audit-log

## Purpose

Keep one append-only record of who did what, on whose behalf, and why the decision went the way it did, across the catalog, the gateway and MCP.

## Requirements

### Requirement: Every call is recorded
The system SHALL record every call to the catalog API, the gateway's access-control endpoints and the MCP server with: time, actor, the user the actor acts for, action, object, decision, policy ids, and request id.

#### Scenario: Agent call
- WHEN an agent calls an MCP tool on behalf of a user
- THEN one audit record names both the agent and the user

### Requirement: Append-only and tamper-evident
Audit records SHALL be append-only. Each record SHALL carry a hash of the previous record, so that any change to stored records is detectable.

#### Scenario: Attempt to change a record
- WHEN anyone tries to update or delete an audit record through the service
- THEN the request is refused and the attempt itself is recorded

#### Scenario: Records changed in storage
- WHEN records are changed directly in storage
- THEN chain verification reports the first broken record

### Requirement: Queryable by security
Only the security role SHALL read the audit log. It SHALL be queryable by actor, user, object, action, decision and time range.

#### Scenario: All calls of one agent in a day
- WHEN security asks for all calls by one agent on one day
- THEN one query returns them in time order

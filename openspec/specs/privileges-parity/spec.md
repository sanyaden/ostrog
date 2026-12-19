# privileges-parity

## Purpose

Close the gap between the basic grants of Unity Catalog OSS and the full privilege model needed to govern a catalog, without forking upstream where it can be avoided.

## Requirements

### Requirement: Full privilege set
The system SHALL support these privileges in addition to the upstream set: BROWSE, MODIFY, CREATE SCHEMA, CREATE TABLE, CREATE VOLUME, CREATE FUNCTION, CREATE MODEL, MANAGE. Privileges granted on a catalog or schema SHALL apply to the objects inside it.

#### Scenario: Browse without select
- WHEN a user holds BROWSE on a table but not SELECT
- THEN they see the table's metadata and cannot read its data

#### Scenario: Inherited privilege
- WHEN a group holds SELECT on a schema
- THEN its members can read every table in that schema, subject to policies

#### Scenario: Manage
- WHEN a user holds MANAGE on an object
- THEN they can grant and revoke privileges on it without owning it

### Requirement: Ownership transfer
The system SHALL let the owner, or a holder of MANAGE on the parent, transfer ownership of an object to another user, group or service principal.

#### Scenario: Ownership transferred
- WHEN an owner transfers an object
- THEN the new owner is recorded and the event is written to the audit log

### Requirement: Upstream first
Before implementing a privilege, the team SHALL check whether the current upstream release supports it, and SHALL use the upstream implementation when it does.

#### Scenario: Upstream adds a privilege
- WHEN an upstream release adds a privilege that Ostrog implements
- THEN Ostrog switches to the upstream implementation in a change with a migration note

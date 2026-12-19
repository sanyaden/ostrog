# identity-sync

## Purpose

Bring users, groups and service principals from the organisation's identity provider into Ostrog, so that grants and policies can name groups and every non-human caller has a responsible human owner.

## Requirements

### Requirement: Sync users and groups from the identity provider
The system SHALL sync users and group memberships from the configured identity provider (SCIM 2.0 or a directory API) and SHALL allow grants to groups.

#### Scenario: User added to a group
- WHEN a user is added to a group in the identity provider
- THEN after the next sync the user holds every privilege granted to that group

#### Scenario: User removed from a group
- WHEN a user is removed from a group in the identity provider
- THEN after the next sync the user no longer holds privileges that came only from that group

#### Scenario: User disabled
- WHEN a user is disabled or deleted in the identity provider
- THEN after the next sync their active tokens are revoked and no new token is issued to them

### Requirement: Service principals have a human owner
The system SHALL manage service principals for agents and connectors, and every service principal SHALL have exactly one human owner who is an active user.

#### Scenario: Service principal without owner
- WHEN a grant is requested for a service principal that has no owner
- THEN the grant is rejected

#### Scenario: Owner leaves
- WHEN the owner of a service principal is disabled
- THEN the service principal is suspended and an audit event is written

### Requirement: Sync is observable
The system SHALL record each sync run with its start time, end time, counts of created, updated and removed principals, and errors.

#### Scenario: Sync fails
- WHEN the identity provider cannot be reached
- THEN no principal is removed, the run is recorded as failed, and an alert is raised

# abac-policies

## Purpose

Decide access from attributes of the caller and of the object, with policies kept as code, so that one rule covers every object with the same tags.

## Requirements

### Requirement: Attribute-based decisions
The system SHALL decide access from the attributes of the principal (user, group, service principal, the user an agent acts for) and of the object (data class, tags, owner). A decision SHALL be one of: allow, deny, allow with row filter, allow with column masks. Deny SHALL override allow.

#### Scenario: Class restricted to a group
- WHEN a policy restricts the personal class to one group
- THEN a user outside that group is denied, and the denial is audited with the policy id

#### Scenario: Agent acting for a user
- WHEN an agent acts on behalf of a user
- THEN access is allowed only if both the agent and the user are allowed

### Requirement: Policies as code
Policies SHALL live in a version-controlled repository as declarative files. Each policy file SHALL include test cases with expected decisions.

#### Scenario: Policy change fails its tests
- WHEN a policy change does not pass its schema check or its test cases
- THEN it is not applied and the previous policy set stays in force

#### Scenario: Policy change passes
- WHEN a policy change passes and is approved
- THEN it is applied atomically, and the policy set version is written to the audit log

### Requirement: Explainable decisions
Every decision SHALL carry the ids of the policies that produced it.

#### Scenario: Security asks why
- WHEN security looks up a denial in the audit log
- THEN the record names the policy and the attributes that matched

### Requirement: Every policy is tested
A policy file SHALL carry tests, and every policy in it SHALL be exercised by at least one of them. Values taken from the principal SHALL be inserted into filters and masks as quoted SQL literals only.

#### Scenario: Policy without a test
- WHEN a policy file adds a policy that no test exercises
- THEN the file is rejected and the current policies stay in force

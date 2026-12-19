# row-column-enforcement

## Purpose

Enforce row filters and column masks in the one place where they can be enforced for Unity Catalog OSS: a governed query gateway. Make sure no engine can read the same data around it.

## Requirements

### Requirement: Gateway enforcement
The system SHALL apply row filters and column masks in the governed query gateway. The gateway SHALL ask the policy service for each query, and the policy service SHALL answer in the gateway's access-control protocol (for Trino: the OPA access-control plugin's allow, row-filter and batch column-mask endpoints).

#### Scenario: Read through the gateway
- WHEN a user reads a table with a row filter and a column mask through the gateway
- THEN they see only the rows the filter allows and masked values in the masked columns

#### Scenario: Several filters
- WHEN more than one row filter applies
- THEN all of them are applied together

### Requirement: No file credentials for protected tables
The system SHALL NOT vend storage credentials for any table, volume or model that has a row filter or column mask for any principal, or whose data class is at or above the configured gateway-only class.

#### Scenario: Engine asks for credentials
- WHEN an engine requests temporary credentials for a masked table
- THEN the request is refused with an error that names the gateway

#### Scenario: Policy added later
- WHEN a mask is added to a table that was readable directly
- THEN credential vending for it stops at once and existing short-lived credentials are left to expire

### Requirement: Storage isolation
Deployments SHALL restrict network access to the storage that holds protected data to the catalog server and the gateway.

#### Scenario: Direct storage access
- WHEN a host other than the catalog server or the gateway connects to protected storage
- THEN the connection is refused by the network or storage policy

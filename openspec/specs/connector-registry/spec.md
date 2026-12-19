# connector-registry

## Purpose

Make every source of data visible and accountable: who owns it, what class of data it brings, how long it is kept, and on what basis it is processed.

## Requirements

### Requirement: Connector spec
Every connector SHALL be registered with a spec that names: owner, service principal, source system, target catalog and schema, data class, retention period, and legal basis for processing.

#### Scenario: Write without a spec
- WHEN a connector writes data without a registered spec
- THEN the write is rejected

#### Scenario: Class above the target's limit
- WHEN a connector's data class is higher than its target schema allows
- THEN registration is rejected

### Requirement: Registered objects
A connector SHALL register in the catalog every table and volume it writes, with the connector's data class and owner.

#### Scenario: New table from a connector
- WHEN a connector creates a table
- THEN the table carries the connector's data class and owner

### Requirement: Retention
The system SHALL delete data older than the connector's retention period.

#### Scenario: Retention expires
- WHEN data passes its retention period
- THEN it is deleted and the deletion is written to the audit log

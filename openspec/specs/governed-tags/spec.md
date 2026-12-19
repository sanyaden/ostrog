# governed-tags

## Purpose

Give every object a data class and a controlled set of tags, so that policies can be written once against tags instead of object by object.

## Requirements

### Requirement: Governed tag dictionary
The system SHALL keep a dictionary of governed tags. Each tag SHALL have a key, a closed list of allowed values, a description and an owner. Only allowed values SHALL be accepted.

#### Scenario: Unknown tag value
- WHEN someone sets a governed tag to a value outside its allowed list
- THEN the change is rejected

### Requirement: Mandatory data class
Every registered object SHALL carry exactly one data class. The default ordered classes are: public, internal, confidential, personal, restricted. Deployments MAY rename them but SHALL keep a total order.

#### Scenario: Object without data class
- WHEN an object is registered without a data class
- THEN registration is rejected

#### Scenario: Class inherited by default
- WHEN a table is created in a schema whose default class is confidential and no class is given
- THEN the table receives the class confidential

### Requirement: Lowering a class needs approval
Lowering an object's data class SHALL require approval from a member of the security role. Raising it SHALL take effect at once.

#### Scenario: Class lowered without approval
- WHEN a data owner lowers a class from personal to internal
- THEN the change waits in review and the old class stays in force until approved

#### Scenario: Class raised
- WHEN anyone with MODIFY raises a class
- THEN the new class applies immediately and is audited

### Requirement: Discovery from the catalog
Tables found in the configured Unity Catalog catalogs SHALL be registered automatically with their schema's default class. A table in a schema with no default class SHALL stay unregistered, and therefore closed, until somebody classifies it. Discovery SHALL never lower a class.

#### Scenario: New table in a classified schema
- WHEN a table appears in a schema whose default class is personal
- THEN it is registered as personal without anyone listing it

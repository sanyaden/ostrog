# mcp-server

## Purpose

Let AI agents use the catalog through the Model Context Protocol while seeing only what the user they act for may see, with every call checked and recorded.

## Requirements

### Requirement: Tools
The MCP server SHALL offer at least these tools: search_assets, get_asset, query (through the governed gateway), get_lineage. Write tools SHALL be off by default.

#### Scenario: Tool list
- WHEN an agent lists tools
- THEN it sees only the tools enabled for its service principal

### Requirement: Per-call authorization on behalf of a user
Every tool call SHALL be checked against policies as the agent acting on behalf of its user. Results SHALL contain only objects both may see.

#### Scenario: Search
- WHEN an agent searches
- THEN results contain only objects the user may browse, and masked columns are not described beyond their names

#### Scenario: Write not allowed
- WHEN an agent calls a write tool it is not allowed to use
- THEN the call is denied and recorded

### Requirement: Tracing
Every call SHALL be written to the audit log with the tool name, arguments with secrets removed, decision and duration.

#### Scenario: Trace an agent session
- WHEN security looks up one agent session
- THEN all its tool calls are listed in order

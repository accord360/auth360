## REMOVED Requirements

### Requirement: Create a Todo
**Reason**: Template scaffolding. The endpoint accepted anonymous writes of
arbitrary text and described no Auth360 behavior.
**Migration**: None. No known consumer exists; the `todos` table is dropped
in a forward-only migration.

### Requirement: List Todos
**Reason**: Template scaffolding, removed with the rest of the capability.
**Migration**: None.

### Requirement: Toggle Todo completion
**Reason**: Template scaffolding, removed with the rest of the capability.
**Migration**: None.

### Requirement: Delete a Todo
**Reason**: Template scaffolding, removed with the rest of the capability.
**Migration**: None.

### Requirement: Render the initial Todo list
**Reason**: The console carries no Todo surface; this requirement described a
server-rendered view that no longer exists.
**Migration**: None.

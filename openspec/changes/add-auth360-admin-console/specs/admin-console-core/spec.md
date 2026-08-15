# Admin Console Core

## Purpose

Defines the realm-aware administration shell and shared operational interaction contract used to inspect and manage Auth360 safely across all console capabilities.

## ADDED Requirements

### Requirement: Separate the public product entry from the privileged console

The UI SHALL provide a public Auth360 landing page at `/` and a distinct administration dashboard at `/console`. The public route SHALL explain the product and provide a clear console entry action without loading operator context, Realm collections, capabilities, or other management data. Console and Realm administration routes SHALL retain the protected application shell and canonical deep links.

#### Scenario: Visit the public landing page

- **WHEN** any visitor opens `/`
- **THEN** the UI renders the public Auth360 value proposition and an accessible `Open console` action without rendering the Realm switcher, operator controls, or management requests

#### Scenario: Enter the administration console

- **WHEN** a visitor activates `Open console`
- **THEN** the UI navigates to `/console`, where access-state-aware console behavior and the protected application shell apply

#### Scenario: Open an existing Realm deep link

- **WHEN** an authorized operator opens an existing canonical `/realms/...` route
- **THEN** the route remains valid under the protected console shell without a compatibility redirect or loss of Realm context

### Requirement: Preserve explicit realm context

The console SHALL encode the selected realm in realm-owned routes, SHALL keep the selected realm and environment visibly identifiable, and SHALL prevent a stale page from silently mutating a different realm.

#### Scenario: Navigate within a realm

- **WHEN** an operator opens a realm-owned entity or follows a related-entity link
- **THEN** the resulting route retains the realm identifier and the shell continues to display that realm

#### Scenario: Switch realms with unsaved or destructive context

- **WHEN** an operator attempts to switch realms while a form is dirty or a security-sensitive confirmation is open
- **THEN** the console requires the operator to discard or complete that interaction before changing realm context

#### Scenario: Backend object does not match the route realm

- **WHEN** a response or mutation target belongs to a realm other than the route context
- **THEN** the console refuses the operation, clears unsafe stale state, and presents a non-disclosing error

### Requirement: Provide semantic, capability-aware navigation

The console SHALL provide typed, deep-linkable platform and realm navigation that keeps Users, Agents, Services, Workloads, OAuth Clients, resources, authorization objects, delegations, and operational records semantically distinct.

#### Scenario: Open a supported capability

- **WHEN** an authorized operator follows a navigation item for an available backend capability
- **THEN** the console opens the canonical typed route and preserves browser history and deep linking

#### Scenario: Capability is unavailable

- **WHEN** the current deployment does not advertise the backend capability required by a route
- **THEN** the console marks the feature unavailable and does not display fabricated data or invoke a speculative endpoint

#### Scenario: Operator lacks navigation permission

- **WHEN** an operator lacks read permission for a capability
- **THEN** the console omits or marks the destination unavailable without treating that presentation behavior as authorization enforcement

### Requirement: Standardize operational collection behavior

Potentially large collections SHALL use server-side bounded pagination and filtering, stable identifiers, copyable IDs, deterministic ordering, and URL-persisted query state where it improves shareability.

#### Scenario: Filter a collection

- **WHEN** an operator changes supported search, filter, sort, time-range, or page controls
- **THEN** the console requests a bounded server result and updates shareable URL state without loading the unbounded collection

#### Scenario: Collection changes during pagination

- **WHEN** records are added or removed while an operator traverses a collection
- **THEN** the console uses the backend pagination contract and does not duplicate or silently omit rows within a returned page

### Requirement: Render complete operational states

Every major route SHALL provide stable loading, contextual empty, actionable error, and permission-denied states, and SHALL retain safe request or correlation identifiers returned by the backend.

#### Scenario: First page is loading

- **WHEN** a route awaits required server data
- **THEN** the console renders a stable skeleton or placeholder that preserves the intended layout

#### Scenario: Authorized collection is empty

- **WHEN** an authorized operator opens a collection with no records
- **THEN** the console explains the entity and offers a permitted creation action when creation is supported

#### Scenario: Management request fails

- **WHEN** the management API returns a structured error
- **THEN** the console renders a safe actionable message and request identifier without exposing secrets or stack traces

### Requirement: Layer human-readable and raw detail

Security and identity detail pages SHALL present human-readable overview information before technical configuration and raw structured data, while keeping stable identifiers and cross-entity links accessible.

#### Scenario: Inspect an entity deeply

- **WHEN** an operator opens a supported entity detail route
- **THEN** the console provides applicable Overview, Configuration, Access or Security, Activity, and Raw views without collapsing distinct domain objects

#### Scenario: Follow an authority relationship

- **WHEN** a displayed principal, client, resource, scope, session, delegation, approval, instance, audit event, or decision has a readable related object
- **THEN** the console provides a realm-preserving link to that object's canonical route

### Requirement: Safeguard consequential actions

Security-sensitive and destructive operations SHALL state their downstream consequence, require explicit confirmation, and use typed confirmation for high-impact or broad-scope changes.

#### Scenario: Revoke a bounded credential

- **WHEN** an operator initiates revocation of one credential or session
- **THEN** the confirmation identifies the exact target and expected effect before submission

#### Scenario: Initiate a broad destructive operation

- **WHEN** an operator initiates realm deletion, broad session revocation, delegation-lineage revocation, key rotation, or another high-impact operation
- **THEN** the console requires target-specific typed confirmation and does not optimistically report success

### Requirement: Support accessible infrastructure workflows

The console SHALL be keyboard operable, provide visible focus, semantic controls and labels, non-color-only status descriptions, dialog focus management, reduced-motion behavior, and textual or tabular fallbacks for visual graphs.

#### Scenario: Operate without a pointer

- **WHEN** an operator navigates and performs an available action using a keyboard
- **THEN** focus order, focus visibility, menus, dialogs, tables, and controls remain usable

#### Scenario: Inspect a graph with assistive technology

- **WHEN** a delegation, relationship, execution-lineage, or authorization-trace visualization is rendered
- **THEN** the same nodes, edges, statuses, constraints, and navigation are available in a screen-reader-readable structured fallback

### Requirement: Search only authorized entities

Global search SHALL accept supported names and typed identifiers, group results by domain type, return only entities the operator may discover, and preserve realm scope unless platform search is explicitly authorized.

#### Scenario: Search by typed identifier

- **WHEN** an operator searches for a supported realm, principal, client, resource, instance, or delegation identifier
- **THEN** the console presents permission-filtered grouped results with canonical links

#### Scenario: Search across realms without platform permission

- **WHEN** an operator without platform-wide search permission searches from a realm
- **THEN** results remain constrained to that realm and do not disclose foreign-realm matches

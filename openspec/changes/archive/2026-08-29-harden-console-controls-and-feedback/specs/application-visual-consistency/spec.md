## MODIFIED Requirements

### Requirement: Reuse shared components, icons, and utility styling consistently
The application SHALL express layout, spacing, and typography through the project's shared utility styling system and SHALL render interactive controls and icons through the project's shared component and icon libraries rather than equivalent screen-specific, hand-rolled implementations, so every surface stays visually and behaviorally consistent and a library-level fix or update reaches every screen that uses it.

#### Scenario: A screen needs a common control
- **WHEN** a screen requires a control the shared component library already provides (for example a button, select, checkbox, radio group, input, or dialog)
- **THEN** the screen renders that shared component rather than a screen-specific reimplementation with equivalent behavior

#### Scenario: A screen needs an icon
- **WHEN** a screen requires an icon that the shared icon library already provides
- **THEN** the screen renders that shared icon rather than a hand-drawn equivalent

#### Scenario: A screen needs layout or spacing styling
- **WHEN** a screen requires layout, spacing, or typography styling expressible as shared utility classes
- **THEN** the screen applies those utility classes rather than introducing an equivalent screen-specific CSS rule

#### Scenario: No shared equivalent exists
- **WHEN** a screen requires a control, icon, or style rule the shared libraries do not yet provide
- **THEN** the application adds it to the appropriate shared library rather than duplicating an equivalent implementation on the screen alone

#### Scenario: A shared equivalent becomes available for an existing raw control
- **WHEN** the shared component library gains a themed equivalent for a control that a screen already renders as a raw, unstyled HTML element (for example a native `<select>`, checkbox, or radio input)
- **THEN** that screen is migrated to the shared component rather than left indefinitely on the raw element, unless the control's visual design is genuinely bespoke (for example a card-shaped selector) rather than a drop-in replacement for the raw element's own shape

## ADDED Requirements

### Requirement: Surface asynchronous action results through shared feedback components
The application SHALL report the outcome of a user-initiated asynchronous action — success or failure — through a shared feedback component (a toast, inline status banner, or badge) rather than leaving the action's result undiscoverable from the rendered page. A control that stays visually unchanged after being activated, with no accessible confirmation or error, is a defect regardless of whether the underlying request succeeded or failed.

#### Scenario: An asynchronous action fails
- **WHEN** a user-initiated console action fails, including a server error the console did not anticipate
- **THEN** the console surfaces the failure through the shared toast or inline error component, in language a user can act on, rather than leaving the triggering control in an unchanged state with no visible indication anything happened

#### Scenario: An asynchronous action succeeds with a result worth confirming
- **WHEN** a user-initiated console action succeeds and its outcome is not otherwise reflected by an immediate, obvious change to the page
- **THEN** the console confirms the outcome through the shared toast component

#### Scenario: A status or error is rendered as plain text where a shared component already exists for it
- **WHEN** a screen renders a status value or error message as unstyled text in a place where the shared `Badge` or `Toast`/inline-error component already expresses that exact kind of information elsewhere in the console
- **THEN** the screen uses the shared component instead of introducing a second, visually inconsistent way to present the same kind of information

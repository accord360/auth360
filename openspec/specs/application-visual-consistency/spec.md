# application-visual-consistency Specification

## Purpose
Defines a shared visual and copy system that keeps every Auth360 application surface clear, aligned, and responsive.

## Requirements

### Requirement: Use consistent application English copy
The application SHALL use centrally maintained English copy and title case for user-facing navigation, headings, labels, primary actions, and empty states, including “Resource Sets,” “Resource Set,” and “Create Resource Set.”

#### Scenario: User moves between application surfaces
- **WHEN** a user views landing, authentication, management, Tenant, or Realm surfaces
- **THEN** equivalent controls use the same title-cased terminology and descriptions distinguish management permissions from OAuth scopes

### Requirement: Align repeated application compositions consistently
The application SHALL render repeated cards, panels, form actions, and action rows with shared layout rules that align headings, descriptions, and actions at supported desktop and narrow widths.

#### Scenario: User views cards with unequal copy length
- **WHEN** a card or panel collection contains headings or descriptions of different lengths
- **THEN** related content remains visually aligned without clipping, overlap, or horizontal overflow

#### Scenario: User views a narrow screen
- **WHEN** the application is rendered at a supported narrow width
- **THEN** repeated compositions stack or reflow while retaining readable spacing and accessible controls

### Requirement: Apply a shared visual theme consistently
The application SHALL apply its colors, typography, spacing, borders, focus states, and component states through one semantic visual theme so a theme update is reflected consistently across every application surface. The theme SHALL support an explicit light and dark mode that a user can choose independent of their operating system preference; the chosen mode SHALL persist across sessions on the same device, and the application SHALL fall back to the operating system's preference when the user has not made an explicit choice.

#### Scenario: Application theme changes
- **WHEN** the application theme's semantic visual values are changed
- **THEN** shared cards, panels, controls, navigation, and form states reflect the new values consistently without per-screen style overrides

#### Scenario: User picks a theme mode
- **WHEN** a user selects light or dark mode from the application's theme control
- **THEN** every application surface immediately reflects the chosen mode and the choice persists the next time the user opens the application on the same device

#### Scenario: User has not chosen a theme mode
- **WHEN** a user has never selected a theme mode on a device
- **THEN** the application renders using the operating system's light or dark preference

### Requirement: Apply a consistent spacing scale
The application SHALL apply padding, margins, and gaps between cards, panels, form-grid fields, and action rows from one consistent spacing scale, so vertical rhythm and internal padding do not visibly vary between equivalent compositions on different console surfaces.

#### Scenario: User views panels across different console surfaces
- **WHEN** a user views cards, panels, form grids, or action rows on different console pages that use the same composition
- **THEN** the padding, inter-element gaps, and vertical rhythm are visually consistent between them

#### Scenario: User views a page mixing Tailwind and legacy styling
- **WHEN** a console page renders elements styled by the shared Tailwind spacing scale alongside elements still using prior styling
- **THEN** the two do not visibly clash in padding or spacing within the same composition

### Requirement: Reuse shared components, icons, and utility styling consistently
The application SHALL express layout, spacing, and typography through the project's shared utility styling system and SHALL render interactive controls and icons through the project's shared component and icon libraries rather than equivalent screen-specific, hand-rolled implementations, so every surface stays visually and behaviorally consistent and a library-level fix or update reaches every screen that uses it.

#### Scenario: A screen needs a common control
- **WHEN** a screen requires a control the shared component library already provides (for example a button, select, input, or dialog)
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

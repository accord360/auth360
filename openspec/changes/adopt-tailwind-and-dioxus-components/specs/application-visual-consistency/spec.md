## MODIFIED Requirements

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

## ADDED Requirements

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

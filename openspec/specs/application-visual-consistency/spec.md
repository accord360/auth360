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
The application SHALL apply its colors, typography, spacing, borders, focus states, and component states through one semantic visual theme so a theme update is reflected consistently across every application surface. The theme SHALL expose two independent axes: a **mode** (light or dark) and a **palette** (a named accent and neutral identity). Both axes SHALL be selectable by a user independent of their operating system preference, SHALL persist across sessions on the same device, and SHALL compose, so that every supported palette is defined for both modes. The application SHALL fall back to the operating system's preference when the user has not chosen a mode, and to the default palette when the user has not chosen a palette.

#### Scenario: Application theme changes
- **WHEN** the application theme's semantic visual values are changed
- **THEN** shared cards, panels, controls, navigation, and form states reflect the new values consistently without per-screen style overrides

#### Scenario: User picks a theme mode
- **WHEN** a user selects light or dark mode from the application's theme control
- **THEN** every application surface immediately reflects the chosen mode and the choice persists the next time the user opens the application on the same device

#### Scenario: User has not chosen a theme mode
- **WHEN** a user has never selected a theme mode on a device
- **THEN** the application renders using the operating system's light or dark preference

#### Scenario: User picks a palette
- **WHEN** a user selects a palette from the application's theme control
- **THEN** every application surface immediately reflects that palette in the currently active mode, and the choice persists the next time the user opens the application on the same device

#### Scenario: User changes mode after choosing a palette
- **WHEN** a user switches between light and dark mode while a non-default palette is selected
- **THEN** the selected palette is retained and rendered in the newly selected mode, and neither choice resets the other

#### Scenario: User has not chosen a palette
- **WHEN** a user has never selected a palette on a device
- **THEN** the application renders using the default palette, in the mode the user's own choice or operating-system preference selects

#### Scenario: Stored palette is unrecognized
- **WHEN** the persisted palette value is absent, unreadable, or does not name a supported palette
- **THEN** the application renders the default palette rather than an unstyled or partially styled surface

#### Scenario: Theme is applied before first paint
- **WHEN** a user who has chosen a mode, a palette, or both opens any application surface
- **THEN** the chosen appearance is applied before the first paint, without a visible flash of the default appearance

### Requirement: Theme the shared component library from the same semantic tokens
The application SHALL derive the shared component library's colors — including control surfaces, control text, borders, and focus rings — from the same semantic theme tokens that style the rest of the application, so that a mode or palette selection reaches shared controls and application chrome identically. Where the component library ships an independent color definition, the application SHALL override it in terms of the semantic tokens rather than leaving the two color systems to diverge, and SHALL do so without modifying the vendored file so it remains replaceable.

#### Scenario: User selects a palette
- **WHEN** a user selects a palette
- **THEN** shared buttons, inputs, selects, dialogs, tabs, toasts, and pagination controls reflect that palette, rather than retaining the colors of the default or of an independent library palette

#### Scenario: A control receives keyboard focus
- **WHEN** a shared control receives visible keyboard focus in any mode and palette
- **THEN** its focus indicator is drawn from the theme's focus token, matching the focus indicator used elsewhere in the application

#### Scenario: The vendored component theme is upgraded
- **WHEN** the vendored component theme file is replaced by a newer version of the library
- **THEN** the application's own overrides continue to apply without needing the vendored file to be re-edited

### Requirement: Meet contrast requirements in every mode and palette
The application SHALL meet WCAG 2.1 AA contrast for body text, muted or secondary text, and accent-on-surface content in every supported combination of mode and palette. A palette SHALL NOT be offered to users until it satisfies this in both modes.

#### Scenario: A supported combination is rendered
- **WHEN** any supported palette is rendered in either light or dark mode
- **THEN** body text, muted text, and accent-colored text or indicators against their own backgrounds each meet at least the WCAG 2.1 AA contrast minimum for their size and role

#### Scenario: A palette fails contrast in one mode
- **WHEN** a candidate palette meets the contrast minimum in one mode but not the other
- **THEN** it is corrected before release rather than offered in only one mode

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

### Requirement: Use the available dashboard viewport
The dashboard shell and primary content SHALL use the available viewport width with responsive gutters, rather than a centered fixed maximum-width application container. Tables, overview sections and detail compositions SHALL expand with available space. Form fields SHALL retain readable widths inside that layout. Navigation and header controls SHALL remain accessible at narrow widths and high zoom.

#### Scenario: Administrator opens a wide desktop viewport
- **WHEN** the console is rendered at 1440 or 1920 CSS pixels wide
- **THEN** the sidebar and main content use the available width with consistent gutters and the main content is not capped by the previous outer maximum widths

#### Scenario: Administrator opens a narrow viewport
- **WHEN** the console is rendered at 375 CSS pixels wide or equivalent zoom
- **THEN** navigation is collapsible, breadcrumbs remain usable and table overflow is contained without page-wide horizontal scrolling

#### Scenario: Administrator adjusts the sidebar
- **WHEN** an administrator toggles or resizes the desktop sidebar
- **THEN** the shadcn inset Sidebar collapses or expands and its width remains between 256 and 400 CSS pixels, with pointer and keyboard controls and a saved device preference

#### Scenario: Administrator scrolls navigation
- **WHEN** sidebar navigation exceeds the available height
- **THEN** a shadcn ScrollArea contains navigation scrolling while appearance and account controls remain in the sidebar footer

#### Scenario: Administrator prefers reduced motion
- **WHEN** the device requests reduced motion
- **THEN** dashboard scrolling does not force smooth animation

#### Scenario: Administrator refreshes with saved preferences
- **WHEN** an administrator refreshes the console with saved sidebar width and theme preferences
- **THEN** width, palette presentation and selected context labels render correctly before hydration without flashing default values

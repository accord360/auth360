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
The application SHALL apply its colors, typography, spacing, borders, focus states, and component states through one semantic visual theme so a theme update is reflected consistently across every application surface.

#### Scenario: Application theme changes
- **WHEN** the application theme's semantic visual values are changed
- **THEN** shared cards, panels, controls, navigation, and form states reflect the new values consistently without per-screen style overrides

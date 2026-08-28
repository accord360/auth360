## ADDED Requirements

### Requirement: Apply a consistent spacing scale
The application SHALL apply padding, margins, and gaps between cards, panels, form-grid fields, and action rows from one consistent spacing scale, so vertical rhythm and internal padding do not visibly vary between equivalent compositions on different console surfaces.

#### Scenario: User views panels across different console surfaces
- **WHEN** a user views cards, panels, form grids, or action rows on different console pages that use the same composition
- **THEN** the padding, inter-element gaps, and vertical rhythm are visually consistent between them

#### Scenario: User views a page mixing Tailwind and legacy styling
- **WHEN** a console page renders elements styled by the shared Tailwind spacing scale alongside elements still using prior styling
- **THEN** the two do not visibly clash in padding or spacing within the same composition

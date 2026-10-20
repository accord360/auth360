## ADDED Requirements

### Requirement: Use the available dashboard viewport
The dashboard shell and primary content SHALL use the available viewport width with responsive gutters, rather than a centered fixed maximum-width application container. Tables, overview sections and detail compositions SHALL expand with available space. Form fields SHALL retain readable widths inside that layout. Navigation and header controls SHALL remain accessible at narrow widths and high zoom.

#### Scenario: Administrator opens a wide desktop viewport
- **WHEN** the console is rendered at 1440 or 1920 CSS pixels wide
- **THEN** the sidebar and main content use the available width with consistent gutters and the main content is not capped by the previous outer maximum widths

#### Scenario: Administrator opens a narrow viewport
- **WHEN** the console is rendered at 375 CSS pixels wide or equivalent zoom
- **THEN** navigation is collapsible, breadcrumbs remain usable and table overflow is contained without page-wide horizontal scrolling

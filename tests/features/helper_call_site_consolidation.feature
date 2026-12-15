Feature: Centralized Helper Call-Site Delegation
  As a maintainer enforcing the DRY principle
  I want refactored security call sites to use canonical validators helpers
  So that normalization and UTC timestamp formatting keep a single source of truth

  Scenario: Provider lookup normalizes case and surrounding whitespace
    Given a threat-intel orchestrator with an "otx" provider
    When the provider is looked up by name "  OtX  "
    Then the "otx" provider is returned
    And the lookup delegated to normalize_text

  Scenario: Primary provider selection normalizes the environment value
    Given BW_THREAT_INTEL_PRIMARY is set to "  HARPOON  "
    When a default threat-intel orchestrator is constructed
    Then the primary provider is "harpoon"
    And primary provider selection delegated to normalize_text

  Scenario: Tray verdict timestamps are UTC ISO 8601 values
    Given an isolated tray home for helper delegation
    When a "BLOCK" verdict is published for tool "execute_shell"
    Then the tray status timestamp is a UTC ISO 8601 value
    And the event log timestamp is a UTC ISO 8601 value
    And tray timestamps were produced by format_iso_datetime

Feature: macOS Menu Bar Tray & Notifications
  As a Blackwall Core user on macOS
  I want a menu bar tray with sanitized threat notifications
  So that I can see protection state without exposing payloads or credentials

  Scenario: Blocked verdict updates the tray state and sanitized event log
    Given an isolated tray home
    When a "BLOCK" verdict is published for tool "execute_shell"
    Then the tray status is "blocked"
    And the event log contains no credential markers

  Scenario: One-click registration preserves existing tool configuration
    Given an isolated tray home
    When the user registers the "cursor" tool configuration
    Then the existing configuration keys are preserved
    And the "blackwall" MCP endpoint is registered

  Scenario: Native menu bar application declares the required UI contract
    Given the native macOS application source
    When the UI contract is inspected
    Then it declares a menu bar extra and native notifications

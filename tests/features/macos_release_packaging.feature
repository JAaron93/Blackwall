Feature: macOS Release Packaging Pipeline (TASK-F04)
  As a Blackwall maintainer publishing macOS releases
  I want a deterministic macOS .app and .dmg packaging pipeline
  So that Intel and Apple Silicon users get verified standalone installers without Windows or Node.js dependencies

  Scenario: Pre-release RC tag maps to valid bundle metadata and pre-release flag
    Given release tag "v3.0.0-rc.1"
    When release metadata is normalized
    Then the PEP 440 version is "3.0.0rc1"
    And the macOS bundle short version is "3.0.0"
    And the release is marked as a prerelease

  Scenario: Clean macOS bundle passes NFR-01 closure and Jev smoke verification
    Given a staged macOS Blackwall app bundle for "arm64"
    When the dependency closure and packaged Jev smoke test run
    Then the bundle DMG artifact name is "Blackwall-AppleSilicon.dmg"
    And the closure check passes without non-Python runtimes
    And the packaged Jev smoke check succeeds without BW_SEMANTIC_BACKEND

  Scenario: Non-Python runtime inside bundle fails closure verification
    Given a staged macOS Blackwall app bundle for "x86_64"
    When a forbidden "node" binary is added to the bundle
    Then the closure check fails closed with a packaging error

  Scenario: GitHub Actions release workflow covers Intel and Apple Silicon and excludes Windows
    Given the GitHub Actions release workflow file
    When the workflow configuration is inspected
    Then it defines matrix targets for "macos-15-intel" and "macos-15"
    And it excludes Windows runners and installers

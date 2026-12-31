@getter-cli @smoke
Feature: Getter CLI repository listing
  Scenario: User lists repositories and sees the built-in curated repository
    Given an initialized getter data directory
    When I run getter repo list for that directory
    Then the command succeeds
    And the output is valid JSON
    And the output lists only the built-in "curated" repository

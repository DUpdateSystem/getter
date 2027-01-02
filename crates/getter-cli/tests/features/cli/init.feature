@getter-cli @smoke
Feature: Getter CLI initialization
  Scenario: User initializes a new getter data directory
    Given an empty getter data directory
    When I run getter init for that directory
    Then the command succeeds
    And the output is valid JSON
    And the getter data directory is usable

  Scenario: A random node ID is only a suggestion until I confirm it
    Given an initialized getter data directory
    When I ask getter for a random node ID
    Then my current node ID has not changed
    When I confirm the suggested node ID
    Then getter reports that ID on the next invocation

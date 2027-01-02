Feature: Inspect and actively check a tracked app
  Getter users can inspect cached app state and explicitly refresh an installed app.

  Background:
    Given an initialized getter data directory
    And a package-directory repository "official" with package "android/app/fdroid"
    And repository "official" is registered with priority 0
    And package "android/app/fdroid" is actively tracked

  Scenario: Show cached app state
    Given an installed inventory with Android app "org.fdroid.fdroid" labeled "F-Droid"
    When I run getter app show for "android/app/fdroid" with that inventory
    Then the app result names "F-Droid" and reports installed version "1.0.0"

  Scenario: Preview the version summary without sharing local settings
    Given an installed inventory with Android app "org.fdroid.fdroid" labeled "F-Droid"
    When I preview the peer summary for that inventory
    Then the command succeeds
    And the summary includes only the tracked app identity, versions and update status

  Scenario: Check an installed app for updates
    Given an installed inventory with Android app "org.fdroid.fdroid" labeled "F-Droid"
    When I run getter app check for "android/app/fdroid" with that inventory
    Then the app check reports an available update and issues an action

  Scenario: Check requires installed inventory
    When I run getter app check for "android/app/fdroid" without inventory
    Then the command fails with stable error "inventory.invalid"

  Scenario: Download requires an artifact Manifest checksum
    When I run getter app download for "android/app/fdroid"
    Then the command fails with stable error "artifact.manifest_missing"

  Scenario: Download stages an artifact and reuses it on the next invocation
    Given the package has a deterministic locally served artifact with a Manifest checksum
    When I run getter app download twice for "android/app/fdroid"
    Then the first download is downloaded and the second is reused from the same path

  Scenario: Install executes exact declared argv
    Given the package installer uses a fake executable
    When I run getter app install for "android/app/fdroid"
    Then the install succeeds with exact literal and artifact argv

  Scenario: Install reports a missing package-declared command
    Given the package installer names a missing executable
    When I run getter app install for "android/app/fdroid"
    Then the command fails with stable error "installer.command_not_found"

  Scenario: Download rejects transport controls
    When I run getter app download for "android/app/fdroid" with a URL control
    Then the command fails with stable error "cli.usage"

# Rule set changelog

Semantic versioning per rule set (`ruleset.version`) and per rule (`version`):
major = schema or meaning change, minor = new rule, patch = fix. History records the rule id and
version behind every removal.

## candor.windows.core 1.0.0 (2026-12-19)

First release, rule schema 1.

- File rules: `win.user-temp` (Safe, quarantine, 7 days), `win.crash-dumps` (Review, quarantine),
  `browser.chrome.cache`, `browser.edge.cache`, `browser.firefox.cache` (Safe, quarantine, browser
  closed), `downloads.old` (Review, Recycle Bin, 90 days), and the build-folder rules
  `dev.build-folders.dotnet`, `dev.build-folders.node`, `dev.build-folders.target`,
  `dev.build-folders.gradle` (Review, quarantine, project markers; never under `%APPDATA%`).
- Report-only: `win.recycle-bin`, `win.installer-cache`, `win.page-file`, and the developer caches
  `dev.nuget-cache`, `dev.npm-cache`, `dev.pip-cache`, `dev.dart-pub-cache`, `dev.docker`,
  `dev.android-sdk`, `dev.maven-repository`, `dev.gradle-caches`, `dev.cargo-cache`.
- Advanced, through Windows tools with administrator rights: `win.component-store` (DISM),
  `win.delivery-optimization`, `win.hibernation` (powercfg), `win.shadow-storage` (vssadmin), and
  one Disk Cleanup handler rule each: `win.cleanmgr.update-cleanup`,
  `win.cleanmgr.delivery-optimization-files`, `win.cleanmgr.thumbnail-cache`,
  `win.cleanmgr.windows-error-reporting`, `win.cleanmgr.system-error-dumps`,
  `win.cleanmgr.previous-installations`, `win.cleanmgr.d3d-shader-cache`.

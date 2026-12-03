# Changelog

## [Unreleased]

### Added

- WPA3-Personal (SAE) wifi encryption support
- Load wifi bootstrap config from `/boot/cleep-network.json` (fallback to `cleepwifi.conf`)
- Add black/isort pre-commit hooks (same setup as cleepapp-system)
- Add `.codacy.yml` to ignore Sphinx/docs, changelog markdownlint, and AngularJS prettier noise

### Fixed

- Wifi connection dialog X button cancels instead of connecting
- Broken `</md>` tags and wrong encryption label in hidden-wifi dialog
- Unsecured wifi connect no longer sends undefined password
- Wireless networks map reset to `{}` (was `[]`) on config reload
- Invert lock icon / tooltip for unsecured networks (`Unsecured`)
- Fix shebang in `network.py` and drop leftover debug log marker
- Use `cl-btn` `style` for wireless action buttons (design system)
- Raise `CommandError` when wifi/wired reconfigure fails (no more false success toasts)
- Reconfigure wifi interfaces after runtime country update
- Atomic wifi scan cache swap + deepcopy `networkstatus` in module config
- Wired save: 30s RPC timeout, loading toast, and config reload
- Bind `networkLoading` to scan/hidden buttons and list actions (anti double-click)
- Wifi `connecting...` label only on the SSID being connected
- Null-safe network status / signal tooltip; deregister config watchers on destroy
- Typos: occurred / temporarily / resources

### Changed

- Rename README to cleepapp-network
- Raise backend unit-test coverage to 100% (WPA3 helpers, `_configure`/`_on_start` country paths, password-update failures)

## [2.1.0] - 2024-09-30

### Fixed

- Fix documentation

### Changed

- Use TaskFactory
- Use Cleep config components

## [2.0.4] - 2023-03-12

* Improve code quality (lint + black)

## [2.0.3] - 2021-06-06

* Fix tests after core changes

## [2.0.2] - 2021-05-04

* Frontend: fix layout

## [2.0.1] - 2021-04-10

* Improve memory usage in network scan
* Improve code quality (lint)

## [2.0.0] - 2020-12-13

* Migrate to Python3
* Update after core changes
* Clean and optimize code
* Add unit tests

## [1.1.0] - 2019-09-30

* Update after core changes

## [1.0.2] - 2018-10-20

* Move frontend source code from core to Network module

## [1.0.1] - 2018-10-14

* Fix small issues

## [1.0.0] - 2018-10-08

* First official release

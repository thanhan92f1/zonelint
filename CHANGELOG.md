# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- `zonelint` command: lint one or more zone files (or stdin with
  `-origin`), origin guessed from common file names, text or JSON output,
  `-strict` and `-quiet`, exit codes for CI.
- Release binaries for Linux, macOS, Windows (amd64, arm64) and FreeBSD
  (amd64) with SHA256SUMS.

- `Parse` (master file format via miekg/dns, `$INCLUDE` refused) and `Lint`
  with stable finding codes for SOA/NS presence, CNAME conflicts, MX/NS/SRV
  targets that are CNAMEs or IP addresses, missing trailing dots, dangling
  in-zone targets, missing glue, occluded data, null MX, RRset TTL
  mismatches, duplicates, SPF/DMARC duplicates and syntax, CAA tags and
  flags, SOA timers, mailbox and serial.

[Unreleased]: https://github.com/thanhan92f1/zonelint/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/zonelint/releases/tag/v0.1.0

# Changelog

Notable changes to PhishCheck. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0, a minor version can include breaking changes.

Changes to scores or verdicts are always listed.

## [Unreleased]

### Fixed

- The Docker Compose workers now receive `PHISHCHECK_TRUSTED_AUTHSERV` from the shell. Before, setting it had no effect there. Scores and verdicts in Docker change only if you set it: for example, `auth-fail.eml` goes from 0 to 45 with `mx.example.com` trusted. (#55)

## 0.2.0 and earlier

See the [release notes on GitHub](https://github.com/AidanL23/phishcheck/releases).

[Unreleased]: https://github.com/AidanL23/phishcheck/compare/v0.2.0...HEAD

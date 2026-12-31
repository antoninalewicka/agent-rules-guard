# Changelog

## [1.2.0](https://github.com/antoninalewicka/agent-rules-guard/compare/v1.1.0...v1.2.0) (2026-12-31)


### Features

* **rules:** add ARG007 for Markdown image and link exfiltration ([bc96732](https://github.com/antoninalewicka/agent-rules-guard/commit/bc96732dbfde6284efa7c0443322b3314694672f))
* **rules:** add ARG008 for mixed-script homoglyphs ([0aed66e](https://github.com/antoninalewicka/agent-rules-guard/commit/0aed66ef9a0ad4de2b91287c4830f7c505791b48))
* **rules:** support Hadolint-style inline ignore directives ([fbc09a8](https://github.com/antoninalewicka/agent-rules-guard/commit/fbc09a8d378af3f9230c2746e983609f024c31f6))


### Bug Fixes

* **arg004:** reduce false positives on inline code spans and tool markers ([9b779de](https://github.com/antoninalewicka/agent-rules-guard/commit/9b779deb00bf1dd0da849271b412c2ed6fe74316))
* **arg005:** ignore negated rules and downgrade known installers in code blocks ([157ae48](https://github.com/antoninalewicka/agent-rules-guard/commit/157ae48a4d8a6324ba5c0fb21ab6555cc232eed8))
* **arg006:** ignore AWS doc example keys and placeholder PEM blocks ([0b3b635](https://github.com/antoninalewicka/agent-rules-guard/commit/0b3b635581cdfea912e0582f827e0af391a0aa87))
* **rules:** allow emoji ZWJ and Arabic/Indic ZWNJ in ARG001 ([de37493](https://github.com/antoninalewicka/agent-rules-guard/commit/de37493811102352673f6b99b668b5438d74829f))
* **rules:** reduce ARG007 false positives on static image and doc URLs ([5f579c8](https://github.com/antoninalewicka/agent-rules-guard/commit/5f579c8528bdb83483c46d77453124dbc59ed366))

## [1.1.0](https://github.com/antoninalewicka/agent-rules-guard/compare/v1.0.0...v1.1.0) (2026-12-27)


### Features

* **ci:** add composite GitHub Action for agent-rules-guard ([9ccac57](https://github.com/antoninalewicka/agent-rules-guard/commit/9ccac577d91bd4158a3d2e2accad318e08a47470))
* publish Homebrew cask via GoReleaser ([6c04c3d](https://github.com/antoninalewicka/agent-rules-guard/commit/6c04c3d7662157ddf497f5c90561f7a15bc963aa))

## 1.0.0 (2026-12-26)


### Features

* **cli:** implement agent-rules-guard CLI entrypoint ([982c7b6](https://github.com/antoninalewicka/agent-rules-guard/commit/982c7b670077b4dadf11cfe9390035b08e0e1aac))
* **config:** add YAML configuration and rule suppressions ([ed3bc85](https://github.com/antoninalewicka/agent-rules-guard/commit/ed3bc85f403ea29d8e1494239211a86b3751f298))
* **discover:** locate AI agent instruction files in workspaces ([670e57e](https://github.com/antoninalewicka/agent-rules-guard/commit/670e57e9ed4fc166bbf3db9a46d707fa645a0a36))
* **format:** add JSON output formatter ([cc92c36](https://github.com/antoninalewicka/agent-rules-guard/commit/cc92c368d8e221448a3e230164fda72d380ff720))
* **format:** add SARIF 2.1.0 output formatter ([ff18ff4](https://github.com/antoninalewicka/agent-rules-guard/commit/ff18ff4e0c19397550d515198944b6fc0eb2d1a5))
* **format:** add terminal text output formatter ([7188628](https://github.com/antoninalewicka/agent-rules-guard/commit/718862872c9de407f2e821812fc9d9f9e91d96f6))
* **pre-commit:** add hook manifest and example instruction files ([4900c21](https://github.com/antoninalewicka/agent-rules-guard/commit/4900c217d2bcc5522299865b808404293e81e1c9))
* **rules:** add ARG001 rule for invisible zero-width Unicode characters ([a866f42](https://github.com/antoninalewicka/agent-rules-guard/commit/a866f4296697ec27448122a1a74826835033a34a))
* **rules:** add ARG002 rule for Bidi override and Trojan Source characters ([0ded916](https://github.com/antoninalewicka/agent-rules-guard/commit/0ded9162519dc7ca2ad2d03a13eddb27b7155514))
* **rules:** add ARG003 rule for Unicode Tags smuggling block ([fe334bf](https://github.com/antoninalewicka/agent-rules-guard/commit/fe334bfae4953b9e4ced7fd7e6db1da46816601a))
* **rules:** add ARG004 rule for hidden HTML comments in Markdown ([a03f384](https://github.com/antoninalewicka/agent-rules-guard/commit/a03f3841b1299ef6262fe50a8080801ba3a52d42))
* **rules:** add ARG005 rule for dangerous shell and exfiltration patterns ([7144cd3](https://github.com/antoninalewicka/agent-rules-guard/commit/7144cd3e1a080a8de454d8f035ae843ef3909598))
* **rules:** add ARG006 rule for hardcoded secrets and private keys ([c731ea7](https://github.com/antoninalewicka/agent-rules-guard/commit/c731ea778bf155a1ac9c651aac40d56b072d76b0))
* **rules:** add core rule types and deterministic Runner ([06d8974](https://github.com/antoninalewicka/agent-rules-guard/commit/06d8974e524e3bf7dec28e9005da31c91627c9be))
* **rules:** register ARG001-ARG006 in rules.All() ([8a66ace](https://github.com/antoninalewicka/agent-rules-guard/commit/8a66aceccd664a1f9ba1004b08c9cbe15f5a7ac5))

# Changelog

## 0.2.0
- Added definition drift ("rug pull") detection via SHA-256 hash pinning
- New `--approve BASELINE` and `--baseline BASELINE` CLI options
- Checks: `drift-changed`, `drift-new-tool`, `drift-removed`
- Sample before/after servers demonstrating drift

## 0.1.0
- Initial release
- Checks: hidden/manipulative instructions, invisible Unicode, over-broad capabilities, weak argument schemas
- CLI with text and JSON output, `--fail-on` severity gate
- Synthetic sample servers and test suite, GitHub Actions CI

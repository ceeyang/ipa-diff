# ipa-diff

Deep comparison tool for iOS IPA files — assess how likely Apple's App Review will flag two IPAs as similar or duplicate apps (4.3 Spam rejection).

Built for Flutter apps with Swift/OC support. Zero external dependencies — macOS built-ins only.

## Quick Start

```bash
# Pre-submission self-check (~40 items, <10s)
./ipa-check.sh app-a.ipa app-b.ipa --mode quick

# Full forensic analysis (~70 items, 30-60s)
./ipa-check.sh app-a.ipa app-b.ipa --mode full

# Custom output path
./ipa-check.sh app-a.ipa app-b.ipa -o my-report.html
```

Default output: `report.html` + `report.json`, auto-opens in browser.

## How It Works

### 3-Layer Asset Comparison

| Layer | Check | What It Catches |
|-------|-------|-----------------|
| L1 | AssetManifest.bin MD5 | Resource index unchanged |
| L2 | AssetManifest path overlap | Same files, just renamed |
| L3 | flutter_assets content hash | Byte-identical files |

### 5 Scoring Dimensions

| Dimension | Weight | Key Signals |
|-----------|:------:|------------|
| Metadata | 20% | Bundle ID, display name, privacy manifest |
| UI/Visual | 30% | Assets.car, AssetManifest, icons, fonts |
| Code/Binary | 25% | Dart AOT hash, __TEXT segment, framework overlap |
| Resources | 15% | File hash overlap, .strings content, directory tree |
| Function | 10% | Permission strings, URL schemes |

### Score Interpretation

| Score | Risk | Meaning |
|:-----:|------|---------|
| 0-20 | CRITICAL | Nearly identical — Apple will flag |
| 21-50 | HIGH | Insufficient differentiation |
| 51-74 | MEDIUM | Passable but improvable |
| 75-100 | GOOD | Well differentiated |

**Higher = more differentiated = lower review risk.**

## Architecture

```
ipa-check.sh          # Entry point (wrapper)
ipa-extract.sh        # Bash: IPA extraction, data collection → JSON
ipa-report.py         # Python: scoring engine, HTML + JSON report
```

## Requirements

- macOS only (uses `plutil`, `codesign`, `assetutil`, `nm`, `otool`, `security`)
- Python 3.9+ (stdlib only)
- No external dependencies

## Report Features

- 6-dimension radar chart (SVG)
- Collapsible per-dimension detail tables
- Per-check "How to Fix" suggestions with actionable steps
- Top 20 file size deltas
- Chinese/English language toggle
- Auto-opens in browser

## License

MIT

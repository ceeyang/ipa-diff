# IPA Similarity Checker v3 — Design Spec

## Overview

A two-file tool (Bash + Python) that deeply compares two IPA files and generates
an HTML report + JSON summary assessing how likely Apple's review process is to
flag them as similar or identical apps.

**Output:** Self-contained HTML file (no external CSS/JS) + JSON summary to stdout.

**Target:** Flutter IPA (primary), with Swift/OC IPA support (secondary).

## File Structure

```
ipa-extract.sh        # Bash: unzip IPAs, collect all raw data, emit JSON
ipa-report.py         # Python: read JSON, score, render HTML + JSON summary
ipa-check.sh          # Convenience wrapper (calls both)
```

## Usage

```bash
# Quick self-check (~42 items)
./ipa-check.sh app-a.ipa app-b.ipa --mode quick -o report.html

# Full forensic (all checks, ~74 items)
./ipa-check.sh app-a.ipa app-b.ipa --mode full -o report.html

# Skip signature (when both are adhoc/unsigned)
./ipa-check.sh app-a.ipa app-b.ipa --mode quick --skip-signature -o report.html

# JSON output only (CI)
./ipa-check.sh app-a.ipa app-b.ipa --mode quick --format json
```

## Modes

| Mode | Trigger | Purpose | Check Count | Est. Time |
|------|---------|---------|-------------|-----------|
| quick | `--mode quick` | Pre-submission self-check | ~42 items | < 10s |
| full | `--mode full` (default) | Forensic deep dive | ~74 items | 30-60s |

quick skips high-cost checks: nm symbol analysis, assetutil extraction, per-file
image dimension comparison, lproj string diff, full framework version enumeration.

## Scoring Engine

### Per-check scoring

Each check returns: PASS (100), WARN (50), or RISK (0).

Continuous metrics (overlap rates) use partial scoring:
- > 90% overlap → RISK (0)
- 70-90% → WARN (50)
- < 70% → PASS (100)

### Dimension rollup

Within each dimension, checks default to equal weight (`1.0 / check_count`).
Priority checks (marked CRITICAL) receive 2x the default weight.

```
dim_score = sum(check_i.weight * check_i.result) for all checks in dimension
normalized to 0-100
```

### Final score

```
final_score = sum(dim_d.weight * dim_d.score) for all 6 dimensions
```

**Higher = more different = lower risk of Apple detection.**

### Score bands

- **0-20**: Critical — nearly identical IPAs, extremely high risk
- **21-50**: High risk — insufficient differentiation
- **51-74**: Moderate — passable but improvable
- **75-100**: Good — sufficiently differentiated

### Weight tables

| Dimension | Weight (normal) | Weight (adhoc, --skip-signature) |
|-----------|:-:|:-:|
| 1. Metadata | 15% | 17% |
| 2. UI / Visual | 25% | 28% |
| 3. Code / Binary | 30% | 33% |
| 4. Resources | 15% | 17% |
| 5. Function / Logic | 5% | 5% |
| 6. Signature / Config | 10% | — |

---

## Dimension 1: Metadata (15% weight)

Sources: `Info.plist`, `PrivacyInfo.xcprivacy`, `embedded.mobileprovision`

| # | Check | Source | RISK if | Mode |
|---|-------|--------|---------|------|
| 1.1 | CFBundleIdentifier | Info.plist | identical | quick |
| 1.2 | CFBundleDisplayName | Info.plist | identical or shares core keywords | quick |
| 1.3 | CFBundleName | Info.plist | identical (WARN) | quick |
| 1.4 | CFBundleShortVersionString | Info.plist | identical — app version should differ (WARN) | quick |
| 1.5 | App name similarity | DisplayName semantic analysis | contains "Pro"/"Lite"/"HD"/"2" cloning hints | quick |
| 1.6 | MinimumOSVersion | Info.plist | recorded, not scored | quick |
| 1.7 | Custom Info.plist key diff | full plist diff | 0 custom keys differ | quick |
| 1.8 | PrivacyInfo.xcprivacy hash | PrivacyInfo.xcprivacy | identical | quick |
| 1.9 | Privacy API (NSPrivacyAccessedAPITypes) | xcprivacy content | identical declarations | quick |
| 1.10 | Developer Team ID | mobileprovision / codesign | same dev account (WARN) | quick |
| 1.11 | Provisioning Profile UUID | mobileprovision | identical profile reused (WARN) | full |

---

## Dimension 2: UI / Visual (25% weight)

Sources: `Assets.car`, `LaunchScreen.storyboardc`, `Main.storyboardc`,
`flutter_assets/AssetManifest.json`, nib files, fonts, color assets

| # | Check | Source | RISK if | Mode |
|---|-------|--------|---------|------|
| 2.1 | AppIcon per-size hash | Assets.car extracted icons | any same-size icon matches | quick |
| 2.2 | AppIcon full set hash | all icon PNGs collectively | all sizes identical (CRITICAL) | quick |
| 2.3 | Assets.car overall hash | Assets.car MD5 | identical; < 50KB diff (WARN) | quick |
| 2.4 | Assets.car internal resource list | `assetutil --info` | > 90% name overlap; > 70% (WARN) | full |
| 2.5 | LaunchScreen nib hash | LaunchScreen.storyboardc/*.nib | all nibs identical | quick |
| 2.6 | LaunchScreen internal strings | `strings` on nib | 0 string differences (WARN) | full |
| 2.7 | Main.storyboard nib hash | Main.storyboardc/*.nib | all nibs identical | quick |
| 2.8 | AssetManifest.json hash | flutter_assets/AssetManifest.json | identical | quick |
| 2.9 | AssetManifest path overlap | parsed JSON key set | > 90% overlap; > 70% (WARN) | full |
| 2.10 | Font file hashes | *.ttf / *.otf | all fonts identical (WARN) | quick |
| 2.11 | Font file list diff | font filename set | 0 differences — fonts not even renamed | quick |
| 2.12 | Color assets | `assetutil` color extraction from .car | > 90% color set overlap (WARN) | full |
| 2.13 | SVG/Lottie/image hashes | flutter_assets/assets/ images | > 80% identical named images | full |
| 2.14 | Image resource count diff | flutter_assets/assets/ image count | < 5 images different (WARN) | quick |

---

## Dimension 3: Code / Binary (30% weight)

Sources: All Mach-O binaries, `nm -g`, `otool`, framework list, snapshots

| # | Check | Source | RISK if | Mode |
|---|-------|--------|---------|------|
| 3.1 | Dart AOT hash (App.framework/App) | Mach-O MD5 | identical (CRITICAL) | quick |
| 3.2 | Dart AOT __TEXT section size diff | `size -m` / `otool -l` | < 1KB diff; < 10KB (WARN) | quick |
| 3.3 | Dart AOT __DATA section size diff | same | < 1KB diff (WARN) | full |
| 3.4 | Flutter Engine hash | Flutter.framework/Flutter MD5 | recorded, not scored (same Flutter version = same binary) | quick |
| 3.5 | All framework binary hash overlap | all Payload/**/*.framework/* Mach-O | 100% identical; > 90% (WARN) | quick |
| 3.6 | Framework list diff | .framework directory names | 0 differences (WARN) | quick |
| 3.7 | Framework version diff | each framework's Info.plist CFBundleVersion | recorded | full |
| 3.8 | isolate_snapshot_data size | App.framework/isolate_snapshot_data | identical (WARN) | quick |
| 3.9 | vm_snapshot_data size | App.framework/vm_snapshot_data | identical (WARN) | quick |
| 3.10 | kernel_blob.bin presence/size | App.framework/kernel_blob.bin | recorded (usually absent in AOT) | full |
| 3.11 | Exported symbol overlap | `nm -gU App.framework/App` | > 95% overlap | full |
| 3.12 | Swift/OC main binary hash | main Mach-O MD5 (non-Flutter) | identical (CRITICAL) | quick |
| 3.13 | ObjC class list overlap | `nm -g` ObjC symbol extraction | > 90% overlap | full |
| 3.14 | Linked frameworks diff | `otool -L` output | > 95% overlap (WARN) | full |
| 3.15 | Build flags diff (PIE/ARC/etc.) | `otool -hv` header | recorded | full |

---

## Dimension 4: Resources (15% weight)

Sources: All non-binary, non-plist files

| # | Check | Source | RISK if | Mode |
|---|-------|--------|---------|------|
| 4.1 | File hash overall overlap rate | all non-Mach-O file MD5s | > 90% identical; > 70% (WARN) | quick |
| 4.2 | File count diff | total file count | < 5 files diff; < 20 (WARN) | quick |
| 4.3 | Directory tree structural diff | `find` output (names only, no hashes) | identical structure | quick |
| 4.4 | flutter_assets file hash overlap | flutter_assets/** MD5 | > 90%; > 70% (WARN) | quick |
| 4.5 | flutter_assets exclusive files | files only in A or only in B | listed in report | full |
| 4.6 | lproj localization dir diff | *.lproj/ language set | identical set (WARN) | quick |
| 4.7 | lproj internal strings hash | Localizable.strings etc. | > 90% match (WARN) | full |
| 4.8 | PkgInfo hash | PkgInfo MD5 | identical (WARN, usually APPL????) | full |
| 4.9 | File extension distribution diff | .png/.json/.svg/.ttf counts | identical distribution shape (WARN) | quick |
| 4.10 | Image format diff | PNG vs WebP check | same formats (no resource obfuscation) (WARN) | full |
| 4.11 | Image dimension diff | per-image pixel dimensions | identical dimensions (no noise/crop) (WARN) | full |
| 4.12 | JSON config file hash overlap | *.json (excl. AssetManifest) | > 90% (WARN) | full |
| 4.13 | Top 20 file size deltas | sorted by abs(size_a — size_b) | for human review, not scored | quick |

---

## Dimension 5: Function / Logic (5% weight)

Sources: `Info.plist` capability/permission keys

| # | Check | Source | RISK if | Mode |
|---|-------|--------|---------|------|
| 5.1 | NS*UsageDescription permissions diff | Info.plist | identical set and wording | quick |
| 5.2 | Permission count diff | same | 0 difference (WARN) | quick |
| 5.3 | CFBundleURLTypes diff | Info.plist | identical deeplink schemes (WARN) | quick |
| 5.4 | URL scheme count diff | URL scheme registration count | 0 difference (WARN) | full |
| 5.5 | UIBackgroundModes diff | Info.plist | identical background mode set (WARN) | quick |
| 5.6 | UIRequiredDeviceCapabilities diff | Info.plist | identical device capability set (WARN) | full |
| 5.7 | ITSAppUsesNonExemptEncryption diff | Info.plist | recorded | full |
| 5.8 | LSApplicationQueriesSchemes diff | Info.plist | identical (WARN) | full |
| 5.9 | NSAppTransportSecurity domains diff | Info.plist | recorded | full |
| 5.10 | UIDeviceFamily diff | Info.plist | identical (WARN) | quick |

---

## Dimension 6: Signature / Build Config (10% weight)

Sources: `codesign`, `embedded.mobileprovision`

| # | Check | Source | RISK if | Mode |
|---|-------|--------|---------|------|
| 6.1 | Team Identifier | codesign -dv | same Team (WARN) | quick |
| 6.2 | Signing Identity | codesign -dv | identical (WARN) | quick |
| 6.3 | Provisioning Profile name | mobileprovision | same profile name (WARN) | quick |
| 6.4 | Provisioning Profile expiration | mobileprovision | recorded | full |
| 6.5 | Entitlements overlap rate | codesign --entitlements XML | > 90% (WARN) | quick |
| 6.6 | Entitlements exclusive keys | keys only in A or only in B | 0 differences | full |
| 6.7 | CodeDirectory hash | codesign -dv CDHash | recorded, not scored (always differs) | full |
| 6.8 | Signature type | adhoc/development/distribution | same type (WARN, skip if adhoc) | quick |
| 6.9 | BuildMachineOSBuild | Info.plist | recorded | full |
| 6.10 | DTCompiler / DTSDKName | Info.plist | recorded | full |
| 6.11 | Sealed resource count diff | codesign -dv | recorded, aids material change assessment | full |

---

## JSON Schema (extract output)

```json
{
  "ipa_a": {"path": "...", "size": 34389601, "sha256": "...", "bundle_name": "..."},
  "ipa_b": {"path": "...", "size": 32306694, "sha256": "...", "bundle_name": "..."},
  "meta": {
    "mode": "full",
    "skip_signature": false,
    "is_flutter": true,
    "timestamp": "2026-05-13T10:00:00"
  },
  "dimensions": {
    "metadata": { "score": 45, "checks": { "1.1_CFBundleIdentifier": {"result": "RISK", "detail": "com.exchange.pai.test — identical"} } },
    "visual": { "score": 72, "checks": {} },
    "binary": { "score": 60, "checks": {} },
    "resources": { "score": 55, "checks": {} },
    "function": { "score": 80, "checks": {} },
    "signature": { "score": 90, "checks": {} }
  },
  "final_score": 63,
  "risk_level": "MEDIUM",
  "top_deltas": [
    {"path": "App.framework/App", "size_a": 17157136, "size_b": 16364720, "delta": -792416}
  ],
  "recommendations": [
    "CFBundleIdentifier is identical — this is the #1 Apple detection signal. Consider changing it.",
    "Dart AOT binary differs by 773KB — code changes are present but could be larger."
  ]
}
```

## HTML Report Structure

```
┌─────────────────────────────────────────────┐
│  IPA Similarity Report           2026-05-13 │
├─────────────────────────────────────────────┤
│  ╭──────────╮                              │
│  │  Score   │   RISK LEVEL: MEDIUM         │
│  │   68     │   Sufficiently different but  │
│  │  /100    │   room for improvement        │
│  ╰──────────╯                              │
│                                             │
│  ┌─────────────────────────────────────┐    │
│  │    6-dimension Radar Chart (SVG)     │    │
│  └─────────────────────────────────────┘    │
│                                             │
│  ═══════ Dimension Details ═══════          │
│  ▼ 1. Metadata (15%)  Score: 45/100         │
│  ┌──────────┬────────┬────────┬──────────┐  │
│  │ Check    │ Result │ Status │ Detail   │  │
│  ├──────────┼────────┼────────┼──────────┤  │
│  │ BundleID │ same   │  RISK  │ com.ex.. │  │
│  └──────────┴────────┴────────┴──────────┘  │
│  ...                                         │
│                                             │
│  ═══════ Top 20 File Deltas ═══════         │
│  ═══════ IPA Info ═══════                   │
└─────────────────────────────────────────────┘
```

### Visual elements

- **Score ring**: CSS `conic-gradient` circle, red→yellow→green at 20/50/75 thresholds
- **Radar chart**: 6-axis SVG polygon (`<polygon>` + `<line>` axes), pure inline SVG
- **Dimension tables**: collapsible `<details>` sections, color-coded risk badges
- **Top 20 deltas**: sorted by absolute size delta
- **Responsive**: max-width 900px, works on mobile and desktop

## Edge Cases

- **Non-Flutter app**: Skip checks 3.1-3.4, 3.8-3.10, 2.8-2.9, 4.4-4.5; redistribute weights
- **Missing LaunchScreen**: Skip 2.5-2.7, redistribute weights
- **Missing Assets.car**: Skip 2.1-2.4, 2.12, redistribute weights
- **Both unsigned (adhoc)**: Auto-recommend `--skip-signature`, dim6 weight → 0
- **IPA with multiple .app bundles**: Compare first, warn user
- **Stripped binary (no symbols)**: Skip 3.11, 3.13, redistribute
- **Swift-only IPA (no Flutter)**: Detect engine presence; if absent, treat as native

## Dependencies

Zero external dependencies beyond macOS built-ins:
- `unzip`, `plutil`, `codesign`, `assetutil`, `nm`, `otool`, `size`, `strings`, `md5`
- Python 3.9+ (stdlib only: `json`, `html`, `sys`, `os`, `subprocess`, `argparse`)

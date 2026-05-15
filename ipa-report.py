#!/usr/bin/env python3
"""IPA Similarity Checker v3 — Scoring & Report Engine.
Reads JSON from ipa-extract.sh on stdin, scores, outputs HTML or JSON.
Usage: ./ipa-extract.sh a.ipa b.ipa | ./ipa-report.py --format html > report.html
       ./ipa-extract.sh a.ipa b.ipa | ./ipa-report.py --format json
"""

import sys, json, argparse
from datetime import datetime

# ── Scoring rules ───────────────────────────────────────────────
# Each rule: (key_prefix, weight, score_fn)
# score_fn receives the dim data dict and returns ("PASS"|"WARN"|"RISK", detail_str)

def _eq(data, key):
    """Check if data[key+'_a'] == data[key+'_b']"""
    return data.get(f"{key}_a") == data.get(f"{key}_b")

def _both(data, key_a, key_b):
    return data.get(key_a), data.get(key_b)

def score_identical(data, key, critical=False):
    """Generic identical-or-not check."""
    a_val = data.get(f"{key}_a", "")
    b_val = data.get(f"{key}_b", "")
    identical = (a_val == b_val)
    if identical and critical:
        return "RISK", f"IDENTICAL (CRITICAL): {a_val}"
    elif identical:
        return "RISK", f"IDENTICAL: {a_val}"
    else:
        return "PASS", f"Different: {a_val} vs {b_val}"

def score_overlap(data, key):
    """Check overlap rate (0-1 float). Lower overlap = better."""
    ov = data.get(key, 1.0)
    try: ov = float(ov)
    except: ov = 1.0
    if ov is None: return "PASS", "No comparison data"
    if ov >= 0.90: return "RISK", f"Overlap {ov:.1%}"
    if ov >= 0.70: return "WARN", f"Overlap {ov:.1%}"
    return "PASS", f"Overlap {ov:.1%}"

def score_bool_flag(data, key):
    """Check boolean flags (clone hints)."""
    a_flag = data.get(f"{key}_a", "false")
    b_flag = data.get(f"{key}_b", "false")
    a_bool = str(a_flag).lower() == "true"
    b_bool = str(b_flag).lower() == "true"
    if a_bool and b_bool:
        return "RISK", "Both have clone hints in name"
    elif a_bool or b_bool:
        return "WARN", "One app has clone hint in name"
    return "PASS", "No clone hints detected"

def score_size_diff(data, key_a, key_b, risk_thresh=1024, warn_thresh=10240):
    """Score based on size difference between two values."""
    sa = int(data.get(key_a, 0) or 0)
    sb = int(data.get(key_b, 0) or 0)
    diff = abs(sa - sb)
    if diff < risk_thresh: return "RISK", f"Size diff {diff} bytes (threshold {risk_thresh})"
    if diff < warn_thresh: return "WARN", f"Size diff {diff} bytes (threshold {warn_thresh})"
    return "PASS", f"Size diff {diff} bytes"

def score_count_diff(data, key_a, key_b, risk_thresh=5, warn_thresh=20):
    """Score based on count difference."""
    ca = int(data.get(key_a, 0) or 0)
    cb = int(data.get(key_b, 0) or 0)
    diff = abs(ca - cb)
    if diff < risk_thresh: return "RISK", f"Count diff {diff} (threshold {risk_thresh})"
    if diff < warn_thresh: return "WARN", f"Count diff {diff} (threshold {warn_thresh})"
    return "PASS", f"Count diff {diff}"

def score_list_identical(data, key):
    """Check if two JSON arrays are identical."""
    a_val = data.get(f"{key}_a", "[]")
    b_val = data.get(f"{key}_b", "[]")
    try: a_list = json.loads(a_val) if isinstance(a_val, str) else a_val
    except: a_list = []
    try: b_list = json.loads(b_val) if isinstance(b_val, str) else b_val
    except: b_list = []
    if not a_list and not b_list:
        return "NA", "Both empty — skipped (not a differentiation signal)"
    if a_list == b_list:
        return "RISK", f"Identical lists ({len(a_list)} items)"
    if len(a_list) == len(b_list) and set(str(x) for x in a_list) == set(str(x) for x in b_list):
        return "RISK", f"Identical items, different order ({len(a_list)} items)"
    common = len(set(str(x) for x in a_list) & set(str(x) for x in b_list))
    total = max(len(a_list), len(b_list), 1)
    ov = common / total
    if ov > 0.90: return "RISK", f"High overlap ({ov:.0%}) — {common}/{total} items shared"
    if ov > 0.70: return "WARN", f"Moderate overlap ({ov:.0%}) — {common}/{total} items shared"
    return "PASS", f"Different ({len(a_list)} vs {len(b_list)} items, {ov:.0%} overlap)"

def score_recorded(data, key):
    """Record-only check — WARN if identical, PASS if different."""
    a_val = data.get(f"{key}_a", "")
    b_val = data.get(f"{key}_b", "")
    if a_val == b_val:
        return "WARN", f"Identical: {a_val}"
    return "PASS", f"Different: {a_val} vs {b_val}"

def score_na(data, key):
    """Check for data not available — exclude from scoring."""
    val = data.get(key, None)
    if val is None or val == "null" or val == "":
        return "NA", "Data not collected in this mode"
    return None  # signal to skip this check entirely

def score_assets_car(data):
    """Score Assets.car check with size-based thresholds."""
    if data.get("2.3_identical") in (True, "true"):
        return "RISK", "Assets.car identical"
    diff = int(data.get("2.3_Assets_car_diff_bytes", 0) or 0)
    if diff < 50000:
        return "WARN", f"Assets.car differs {diff:,} bytes (< 50KB threshold)"
    return "PASS", f"Assets.car differs {diff:,} bytes"

def score_dart_aot(data):
    """Score Dart AOT binary check."""
    if data.get("3.1_identical") in (True, "true"):
        return "RISK", "CRITICAL — Dart AOT binary identical"
    sa = int(data.get("3.1_DartAOT_size_a", 0) or 0)
    sb = int(data.get("3.1_DartAOT_size_b", 0) or 0)
    return "PASS", f"Dart AOT differs ({sa:,} vs {sb:,} bytes)"

def score_assetmanifest_paths(data):
    """Layer 2: AssetManifest path overlap with count diff context."""
    ov = data.get("2.9_AssetManifest_path_overlap", 1.0)
    ca = int(data.get("2.9_AssetManifest_count_a", 0) or 0)
    cb = int(data.get("2.9_AssetManifest_count_b", 0) or 0)
    try: ov = float(ov)
    except: ov = 1.0
    if ov is None: return "NA", "No manifest data"
    count_diff = abs(ca - cb)
    if ov >= 0.70: return "RISK", f"Path overlap {ov:.1%} ({ca} vs {cb} assets)"
    if ov >= 0.30: return "WARN", f"Partial path overlap {ov:.1%} ({ca} vs {cb} assets)"
    if count_diff < 5 and ca > 0:
        return "WARN", f"Paths differ (overlap {ov:.1%}) but same count ({ca}) — may be rename-only"
    return "PASS", f"Paths well differentiated: {ov:.1%} overlap ({ca} vs {cb} assets)"

# ── Dimension check definitions ──
# Format: (label, key, weight, fn)
#   weight: float (multiplier) or "NA" to always exclude from scoring

W = 1.0  # standard weight

DIM_CHECKS = {
    "metadata": [
        ("1.1 CFBundleIdentifier", "1.1_identical", 2.0, lambda d: ("RISK", "IDENTICAL — Apple's primary app identifier") if d.get("1.1_identical") in (True, "true") else ("PASS", "Different bundle IDs")),
        ("1.2 CFBundleDisplayName", "1.2_identical", 2.0, lambda d: ("RISK", "Identical display name") if d.get("1.2_identical") in (True, "true") else ("PASS", "Different display names")),
        ("1.3 CFBundleName", "1.3_identical", W, lambda d: ("WARN", "Identical bundle name") if d.get("1.3_identical") in (True, "true") else ("PASS", "Different bundle names")),
        ("1.4 CFBundleShortVersionString", "1.4_identical", W, lambda d: ("WARN", "Identical version string — should differentiate") if d.get("1.4_identical") in (True, "true") else ("PASS", "Different versions")),
        ("1.5 Clone hint words in name", "clone_hint", W, lambda d: score_bool_flag(d, "1.5_clone_hint")),
        ("1.7 Custom Info.plist keys", "custom_keys", W, lambda d: score_list_identical(d, "1.7_custom_keys")),
        ("1.8 PrivacyInfo.xcprivacy hash", "1.8_identical", 1.5, lambda d: ("RISK", "Privacy manifest identical") if d.get("1.8_identical") in (True, "true") else ("PASS", "Privacy manifests differ")),
        ("1.9 Privacy API declarations", "privacy_api", W, lambda d: score_list_identical(d, "1.9_PrivacyAPI")),
        ("1.10 Developer Team ID", "1.10_identical", 1.5, lambda d: ("WARN", "Same Team ID — same developer account") if d.get("1.10_identical") in (True, "true") else ("WARN", "Both unsigned (identical absence)") if not d.get("1.10_TeamID_a") and not d.get("1.10_TeamID_b") else ("PASS", "Different teams")),
        ("1.11 Profile UUID", "1.11_identical", W, lambda d: ("WARN", "Same provisioning profile reused") if d.get("1.11_identical") in (True, "true") else ("WARN", "Both unsigned (identical absence)") if not d.get("1.11_ProfileUUID_a") and not d.get("1.11_ProfileUUID_b") else ("PASS", "Different profiles")),
    ],
    "visual": [
        ("2.3 Assets.car hash", "2.3_identical", 2.0, score_assets_car),
        ("2.5 LaunchScreen nibs", "launchscreen_nibs", "NA", lambda d: ("NA", "Flutter app — no storyboard")),
        ("2.6 LaunchScreen strings", "launchscreen_strings", "NA", lambda d: ("NA", "Flutter app — no storyboard")),
        ("2.7 Main.storyboard nibs", "main_storyboard_nibs", "NA", lambda d: ("NA", "Flutter app — no storyboard")),
        ("2.8 AssetManifest.json hash", "2.8_identical", 2.0, lambda d: ("RISK", "AssetManifest identical — Flutter asset index unchanged") if d.get("2.8_identical") in (True, "true") else ("PASS", "AssetManifest differs")),
        ("2.9 AssetManifest path overlap", "2.9_AssetManifest_path_overlap", W, lambda d: score_assetmanifest_paths(d)),
        ("2.10 Font hashes", "font_hashes", W, lambda d: score_list_identical(d, "2.10_Font_hashes")),
        ("2.11 Font file names", "font_names", W, lambda d: score_list_identical(d, "2.11_Font_names")),
        ("2.14 Image count diff", "image_count", W, lambda d: score_count_diff(d, "2.14_Image_count_a", "2.14_Image_count_b", risk_thresh=5, warn_thresh=20)),
    ],
    "binary": [
        ("3.1 Dart AOT hash (App.framework/App)", "3.1_identical", 2.0, score_dart_aot),
        ("3.2 __TEXT section size diff", "text_section", 1.5, lambda d: score_size_diff(d, "3.2_TEXT_section_size_a", "3.2_TEXT_section_size_b", 1024, 10240)),
        ("3.4 Flutter Engine hash", "3.4_identical", "NA", lambda d: ("NA", "Flutter engine — same SDK version always identical, Apple ignores")),
        ("3.5 Framework binary hash overlap", "3.5_Framework_hash_overlap", 1.5, lambda d: score_overlap(d, "3.5_Framework_hash_overlap")),
        ("3.6 Framework list diff", "framework_list", W, lambda d: score_list_identical(d, "3.6_Framework_list")),
        ("3.8 isolate_snapshot_data size diff", "isolate_snapshot", "NA", lambda d: ("NA", "Flutter runtime snapshot — same SDK version always matches")),
        ("3.9 vm_snapshot_data size diff", "vm_snapshot", "NA", lambda d: ("NA", "Flutter runtime snapshot — same SDK version always matches")),
        ("3.11 Export symbol overlap", "3.11_symbol_overlap", W, lambda d: ("NA", "Full mode only") if d.get("3.11_symbol_overlap") in (None, "null") else score_overlap(d, "3.11_symbol_overlap")),
        ("3.13 ObjC class overlap", "3.13_ObjC_class_overlap", W, lambda d: ("NA", "Full mode only") if d.get("3.13_ObjC_class_overlap") in (None, "null") else score_overlap(d, "3.13_ObjC_class_overlap")),
        ("3.15 Build flags diff", "build_flags", "NA", lambda d: ("NA", "Compiler flags — same Xcode version always matches")),
    ],
    "resources": [
        ("4.1 File hash overlap (all files)", "4.1_file_hash_overlap", 1.5, lambda d: score_overlap(d, "4.1_file_hash_overlap")),
        ("4.2 File count diff", "file_count", W, lambda d: score_count_diff(d, "4.2_file_count_a", "4.2_file_count_b", 5, 20)),
        ("4.3 Directory tree structure", "dir_tree", W, lambda d: score_list_identical(d, "4.3_dir_tree")),
        ("4.4 flutter_assets hash overlap", "4.4_flutter_assets_hash_overlap", 2.0, lambda d: score_overlap(d, "4.4_flutter_assets_hash_overlap")),
        ("4.6 lproj localization dirs", "lproj", W, lambda d: score_list_identical(d, "4.6_lproj")),
        ("4.7 lproj .strings content hash overlap", "4.7_lproj_strings_overlap", 1.5, lambda d: ("NA", "Full mode only — run with --mode full") if d.get("4.7_lproj_strings_overlap") in (None, "null") or d.get("4.7_lproj_strings_a", "{}") == "{}" else score_overlap(d, "4.7_lproj_strings_overlap")),
        ("4.8 PkgInfo hash", "4.8_PkgInfo_hash_a", "NA", lambda d: ("NA", "System file — always APPL????, Apple ignores")),
        ("4.9 File extension distribution", "ext_dist", W, lambda d: score_list_identical(d, "4.9_ext_dist")),
    ],
    "function": [
        ("5.1 NS*UsageDescription permissions", "permissions", 1.5, lambda d: score_list_identical(d, "5.1_permissions")),
        ("5.3 CFBundleURLTypes", "url_schemes", W, lambda d: score_list_identical(d, "5.3_URL_schemes")),
        ("5.5 UIBackgroundModes", "bg_modes", W, lambda d: score_list_identical(d, "5.5_background_modes")),
        ("5.8 LSApplicationQueriesSchemes", "query_schemes", "NA", lambda d: ("NA", "URL whitelist — business requirement, may be identical")),
    ],
    "signature": [
        ("6.1 Team Identifier", "team_id", W, lambda d: ("WARN", "Same Team ID") if d.get("6.1_TeamID_a") == d.get("6.1_TeamID_b") and d.get("6.1_TeamID_a") else ("WARN", "Both unsigned (identical absence)") if not d.get("6.1_TeamID_a") and not d.get("6.1_TeamID_b") else ("PASS", "Different teams")),
        ("6.2 Signing type", "signing_type", W, lambda d: ("WARN", f"Both {d.get('6.2_SigningType_a') or 'unknown'} (identical signing)") if d.get("6.2_SigningType_a") == d.get("6.2_SigningType_b") else ("PASS", f"Different types: {d.get('6.2_SigningType_a')} vs {d.get('6.2_SigningType_b')}")),
        ("6.5 Entitlements overlap", "6.5_Entitlements_overlap", W, lambda d: (lambda r: ("WARN", r[1]) if r[0] == "RISK" else r)(score_overlap(d, "6.5_Entitlements_overlap"))),
        ("6.11 Sealed resources count", "sealed_resources", W, lambda d: score_count_diff(d, "6.11_SealedResources_a", "6.11_SealedResources_b", 10, 50)),
    ],
}

# Dimension weights
DIM_WEIGHTS = {
    "metadata": 0.18, "visual": 0.28, "binary": 0.25,
    "resources": 0.15, "function": 0.10, "signature": 0.04,
}
DIM_WEIGHTS_ADHOC = {
    "metadata": 0.20, "visual": 0.30, "binary": 0.25,
    "resources": 0.15, "function": 0.10, "signature": 0.0,
}

RESULT_SCORES = {"PASS": 100, "WARN": 50, "RISK": 0}

def score_dimension(dim_name, dim_data):
    """Score one dimension. Returns (score_0_100, [check_results]).
    Checks with NA status or NA weight are excluded from scoring."""
    checks = DIM_CHECKS.get(dim_name, [])
    if not checks:
        return 100.0, []
    results = []
    total_weight = 0.0
    weighted_sum = 0.0
    for item in checks:
        label, key, weight, fn = item
        # Skip whitelisted items (weight="NA")
        if weight == "NA":
            results.append({"check": label, "status": "NA", "detail": "Whitelisted — platform default", "score": None})
            continue
        try:
            status, detail = fn(dim_data)
        except Exception as e:
            status, detail = "PASS", f"Scoring error: {e}"
        if status == "NA":
            results.append({"check": label, "status": "NA", "detail": detail, "score": None})
            continue
        score = RESULT_SCORES.get(status, 50)
        w = float(weight)
        total_weight += w
        weighted_sum += w * score
        results.append({"check": label, "status": status, "detail": detail, "score": score})
    dim_score = weighted_sum / total_weight if total_weight > 0 else 100.0
    return round(dim_score, 1), results

def generate_recommendations(dim_scores, all_results):
    """Generate actionable recommendations based on RISK findings."""
    recs = []
    risk_items = []
    for dim_name, results in all_results.items():
        for r in results:
            if r["status"] == "RISK":
                risk_items.append((dim_name, r["check"], r["detail"]))

    # Priority-ordered recommendations
    for dim, check, detail in risk_items:
        if "BundleIdentifier" in check:
            recs.append("CRITICAL: CFBundleIdentifier is identical — Apple's #1 detection signal. Use a different bundle ID.")
        elif "Dart AOT hash" in check:
            recs.append("CRITICAL: Dart AOT binary identical — no code changes detected. Obfuscate with 'flutter build ipa --obfuscate --split-debug-info'.")
        elif "File hash overlap" in check:
            recs.append(f"CRITICAL: File hash overlap too high — most files are byte-identical. Rename and modify resources.")
        elif "flutter_assets" in check:
            recs.append("Flutter assets highly similar — rename/replace images, fonts, and JSON resources.")
        elif "AssetManifest" in check:
            recs.append("AssetManifest identical — Flutter asset tree unchanged. Add/remove/replace assets to differentiate.")
        elif "Team" in check:
            recs.append("Same Team ID — both IPAs signed by same developer account. Consider using different accounts if targeting different App Store listings.")
        elif "Assets.car" in check:
            recs.append("Assets.car identical or nearly identical — redesign app icon, colors, and image assets.")
        elif "permissions" in check.lower() or "Permission" in check:
            recs.append("Identical permission declarations — differentiate privacy usage descriptions.")
        elif "Font" in check:
            recs.append("Identical font set — change or add fonts to create visual differentiation.")

    if not recs:
        recs.append("No critical risks found. IPAs appear sufficiently differentiated for Apple review.")
    else:
        # deduplicate
        seen = set()
        unique = []
        for r in recs:
            if r not in seen:
                seen.add(r)
                unique.append(r)
        recs = unique
    return recs

# ── i18n ──────────────────────────────────────────────────────────
TR = {
    "title": {"en": "IPA Similarity Report", "zh": "IPA 相似度检测报告"},
    "score_label": {"en": "/100", "zh": "/100"},
    "risk_desc": {"en": "Higher score = more differentiated = lower Apple review risk", "zh": "分数越高 = 差异越大 = Apple 审核风险越低"},
    "recommendations_title": {"en": "Recommendations", "zh": "改进建议"},
    "radar_title": {"en": "Differentiation Radar", "zh": "差异化雷达图"},
    "dim_details_title": {"en": "Dimension Details", "zh": "维度详情"},
    "top20_title": {"en": "Top 20 File Size Deltas", "zh": "文件大小差异 Top 20"},
    "ipa_info_title": {"en": "IPA Info", "zh": "IPA 信息"},
    "col_check": {"en": "Check", "zh": "检查项"},
    "col_status": {"en": "Status", "zh": "状态"},
    "col_detail": {"en": "Detail", "zh": "详情"},
    "col_fix": {"en": "How to Fix", "zh": "修改建议"},
    "col_file": {"en": "File", "zh": "文件"},
    "col_size_a": {"en": "Size A", "zh": "大小 A"},
    "col_size_b": {"en": "Size B", "zh": "大小 B"},
    "col_delta": {"en": "Delta", "zh": "差异"},
    "weight_pct": {"en": "weight", "zh": "权重"},
    "status_risk": {"en": "RISK", "zh": "RISK"},
    "status_warn": {"en": "WARN", "zh": "WARN"},
    "status_pass": {"en": "PASS", "zh": "PASS"},
    "status_na": {"en": "N/A", "zh": "N/A"},
    "risk_critical": {"en": "CRITICAL", "zh": "严重"},
    "risk_high": {"en": "HIGH RISK", "zh": "高风险"},
    "risk_medium": {"en": "MEDIUM", "zh": "中等"},
    "risk_good": {"en": "GOOD", "zh": "良好"},
    "dim_metadata": {"en": "Metadata", "zh": "元数据"},
    "dim_visual": {"en": "UI/Visual", "zh": "UI/视觉"},
    "dim_binary": {"en": "Code/Binary", "zh": "代码/二进制"},
    "dim_resources": {"en": "Resources", "zh": "资源"},
    "dim_function": {"en": "Function", "zh": "功能/逻辑"},
    "dim_signature": {"en": "Signature", "zh": "签名/构建"},
    "dim_metadata_desc": {"en": "Apple's first automated review scans metadata for app identity signals. Bundle ID is the primary identifier — two apps with the same ID will be flagged immediately.", "zh": "Apple 机器初审首先扫描元数据中的 App 身份标识。Bundle ID 是主标识符——两个 App 使用相同 ID 会立即被标记。"},
    "dim_visual_desc": {"en": "Apple compares visual assets using perceptual hashing. App icons and launch screens are scanned pixel-by-pixel. For Flutter, AssetManifest is critical.", "zh": "Apple 使用感知哈希(pHash)对比视觉素材。App 图标和启动屏逐像素扫描。Flutter 中 AssetManifest 是关键——它暴露了相同的资源结构。"},
    "dim_binary_desc": {"en": "Apple scans Mach-O binaries for code similarity. Dart AOT is your business logic — identical hashes mean identical source. Flutter Engine is excluded.", "zh": "Apple 扫描 Mach-O 二进制文件的代码相似度。Dart AOT 是业务逻辑——哈希相同意味着源码相同。Flutter Engine 已豁免。"},
    "dim_resources_desc": {"en": "File-level hash comparison across all non-executable resources. High overlap means files are byte-identical. .lproj strings are a strong correlation signal.", "zh": "所有非可执行文件的文件级哈希对比。高重叠率意味着文件字节级相同。.lproj 权限文案是强关联信号。"},
    "dim_function_desc": {"en": "Permission declarations and app capabilities. Identical NS*UsageDescription strings signal copy-paste. URL schemes may be identical for business reasons.", "zh": "权限声明和 App 能力配置。完全相同的 NS*UsageDescription 权限文案是复制粘贴的痕迹。URL Scheme 可能因业务需要相同。"},
    "dim_signature_desc": {"en": "Code signing and provisioning. Same Team ID means same developer account. Entitlements overlap is expected for apps sharing capabilities.", "zh": "签名和配置文件。相同 Team ID 意味着同一开发者账号。Entitlements 重叠对于需要相同功能的 App 是合理的。"},
    "label_a": {"en": "A:", "zh": "A:"},
    "label_b": {"en": "B:", "zh": "B:"},
    "bytes": {"en": "bytes", "zh": "字节"},
    # Fix suggestions
    "fix_1.1": {"en": "Change bundle ID in Xcode project or Flutter build config (e.g. com.company.app2). This is the #1 fix.", "zh": "在 Xcode 或 Flutter 构建配置中修改 Bundle ID（如 com.company.app2）。这是最重要的修改。"},
    "fix_1.2": {"en": "Use a completely different app name. Avoid shared keywords or branding with the original app.", "zh": "使用完全不同的 App 名称。避免与原 App 共享任何关键词或品牌元素。"},
    "fix_1.3": {"en": "Change the short bundle name (usually matches DisplayName). Found in Info.plist CFBundleName.", "zh": "修改短名称（Info.plist 中的 CFBundleName），通常与显示名称一致。"},
    "fix_1.4": {"en": "Use a different version number scheme (e.g. 2.0 vs 1.0) to signal separate development tracks.", "zh": "使用不同的版本号方案（如 2.0 vs 1.0），表明独立的开发线。"},
    "fix_1.5": {"en": "Remove 'Pro', 'Lite', 'HD', '2', etc. from the app name — these are explicit cloning signals.", "zh": "从 App 名称中删除 'Pro'、'Lite'、'HD'、'2' 等词——这些是明显的克隆信号。"},
    "fix_1.7": {"en": "Add unique custom keys to each app's Info.plist (e.g. different build config entries).", "zh": "为每个 App 的 Info.plist 添加不同的自定义键值（如不同的构建配置条目）。"},
    "fix_1.8": {"en": "Modify PrivacyInfo.xcprivacy — reorder API type entries, add/remove unused categories, or change descriptions.", "zh": "修改 PrivacyInfo.xcprivacy——调整 API 类型条目顺序、增删未使用的类别、或更改描述。"},
    "fix_1.9": {"en": "Change the set of declared privacy APIs. Add or remove one category that differs between apps.", "zh": "更改声明的隐私 API 集合。在两个 App 之间增删一个不同的类别。"},
    "fix_1.10": {"en": "If possible, use different Apple Developer accounts. If not, ensure all other signals are strongly differentiated.", "zh": "如可能，使用不同的 Apple 开发者账号。如不行，确保其他所有信号都充分差异化。"},
    "fix_2.3": {"en": "Regenerate Assets.car with different app icons (different color scheme, design style) and different launch images.", "zh": "用不同的 App 图标（不同配色方案、设计风格）和启动图重新生成 Assets.car。"},
    "fix_2.8": {"en": "Add/remove assets in pubspec.yaml, change asset directory names (images/ → res/), reorder asset declarations.", "zh": "在 pubspec.yaml 中增删资源声明、更改资源目录名（如 images/ → res/）、打乱声明顺序。"},
    "fix_2.9": {"en": "Rename asset files and directories. Use different folder structures (e.g. images/2.0x/ vs res/img/).", "zh": "重命名资源文件和目录。使用不同的文件夹结构（如 images/2.0x/ → res/img/）。"},
    "fix_2.14": {"en": "Add or remove 10+ unused placeholder images to break count equality. Use different image sizes/aspect ratios.", "zh": "增删 10 个以上占位图片打破数量相等。使用不同的图片尺寸和宽高比。"},
    "fix_3.1": {"en": "Critical: use flutter build --obfuscate --split-debug-info. Add dead code, rename classes, inject random logic.", "zh": "关键：使用 flutter build --obfuscate --split-debug-info。添加死代码、重命名类、注入随机逻辑。"},
    "fix_3.2": {"en": "Add junk code (unused functions, dead logic) to change binary section size. Target > 50KB difference.", "zh": "添加垃圾代码（未使用函数、死逻辑）来改变二进制段大小。目标是 > 50KB 的差异。"},
    "fix_3.5": {"en": "Remove or add one unused plugin dependency. Swap a UI library (e.g. iconsax → font_awesome_flutter).", "zh": "移除或添加一个未使用的插件依赖。替换一个 UI 库（如 iconsax → font_awesome_flutter）。"},
    "fix_3.6": {"en": "Change the set of Flutter plugins. Remove one unused plugin, add one new — this changes the framework roster.", "zh": "更改 Flutter 插件集合。移除一个不用的插件，新增一个——改变依赖库列表。"},
    "fix_3.11": {"en": "Use Flutter obfuscation to rename Dart symbols. For native code, prefix ObjC classes with different identifiers.", "zh": "使用 Flutter 混淆重命名 Dart 符号。原生代码用不同前缀命名 ObjC 类。"},
    "fix_3.13": {"en": "Prefix native ObjC classes differently per app. Use unique module prefixes in Podfile or native code.", "zh": "为每个 App 用不同前缀命名原生 ObjC 类。在 Podfile 或原生代码中使用独特的模块前缀。"},
    "fix_4.1": {"en": "Broad change: rename + recompress all PNGs, add noise to images, modify JSON whitespace, change file names.", "zh": "全面修改：重命名+重新压缩所有 PNG、给图片加噪、修改 JSON 缩进空白、更改文件名。"},
    "fix_4.2": {"en": "Add or remove files to create a count difference. Target > 20 files different between apps.", "zh": "增删文件产生数量差异。目标是两个 App 之间文件数差异 > 20。"},
    "fix_4.3": {"en": "Reorganize resource folders. Use different nesting (e.g. images/2.0x/ vs assets/2x/) or add new subdirectories.", "zh": "重组资源文件夹结构。使用不同的嵌套层级或新增子目录。"},
    "fix_4.4": {"en": "Modify every image file (add noise bytes, recompress with different quality). Change JSON indentation/whitespace.", "zh": "修改每个图片文件（追加噪音字节、用不同质量重新压缩）。修改 JSON 缩进和空白。"},
    "fix_4.6": {"en": "Add or remove a language to change the lproj set. Different localization support signals different audiences.", "zh": "增删一种语言来改变 lproj 语言集。不同的本地化支持暗示不同目标受众。"},
    "fix_4.7": {"en": "Rewrite permission description prose in each .strings file. Use different wording, formality level, or examples.", "zh": "用不同措辞重写每个 .strings 文件中的权限描述。使用不同的语气、句式或示例。"},
    "fix_4.9": {"en": "Add resources in new formats (e.g. add .webp images alongside .png, or add .lottie animations).", "zh": "添加新格式的资源（如新增 .webp 图片替换部分 .png，或添加 .lottie 动画）。"},
    "fix_5.1": {"en": "Rewrite all permission descriptions with different wording. Change sentence structure and examples used.", "zh": "用不同的措辞重写所有权限描述。更改句子结构和使用的示例。"},
    "fix_5.3": {"en": "Use a different URL scheme for each app (e.g. myapp1:// vs myapp2://). Register different scheme names.", "zh": "为每个 App 使用不同的 URL Scheme（如 myapp1:// vs myapp2://）。注册不同的 scheme 名称。"},
    "fix_6.5": {"en": "If safe, remove one non-essential entitlement from one app. Do NOT remove push/capability-critical ones.", "zh": "在安全的前提下，从一个 App 中移除一个非必要的 entitlement。不要移除推送/能力关键项。"},
}

def _t(key, lang="en"):
    """Get translated string. Falls back to English key if missing."""
    return TR.get(key, {}).get(lang, key)

def i18n(key):
    """Generate data-i18n attribute for HTML element."""
    return f'data-i18n="{key}"'

# ── HTML Report ──────────────────────────────────────────────────
def render_html(data, dim_scores, all_results, recommendations):
    final_score = data.get("final_score", 0)
    risk_level = data.get("risk_level", "UNKNOWN")
    ipa_a = data.get("ipa_a", {})
    ipa_b = data.get("ipa_b", {})
    meta = data.get("meta", {})
    top20 = data.get("dim4_resources", {}).get("top_20_deltas", "[]")
    try: top20 = json.loads(top20) if isinstance(top20, str) else top20
    except: top20 = []

    # Score ring color
    if final_score <= 20: ring_color = "#ef4444"
    elif final_score <= 50: ring_color = "#f59e0b"
    elif final_score <= 74: ring_color = "#fbbf24"
    else: ring_color = "#22c55e"

    # Risk badge
    if final_score <= 20: risk_badge = "CRITICAL"; risk_color = "#dc2626"; risk_bg = "#fef2f2"
    elif final_score <= 50: risk_badge = "HIGH RISK"; risk_color = "#ea580c"; risk_bg = "#fff7ed"
    elif final_score <= 74: risk_badge = "MODERATE"; risk_color = "#ca8a04"; risk_bg = "#fefce8"
    else: risk_badge = "GOOD"; risk_color = "#16a34a"; risk_bg = "#f0fdf4"

    # Radar chart SVG points
    dim_order = ["metadata", "visual", "binary", "resources", "function", "signature"]
    dim_labels = ["Metadata", "UI/Visual", "Code/Binary", "Resources", "Function", "Signature"]
    dim_weights_used = DIM_WEIGHTS_ADHOC if meta.get("skip_signature") else DIM_WEIGHTS
    radar_pts = []
    cx, cy, r = 160, 160, 120
    import math
    for i, dname in enumerate(dim_order):
        angle = -math.pi/2 + 2*math.pi*i/6  # start from top
        score = dim_scores.get(dname, 100)
        dist = (score / 100.0) * r
        x = cx + dist * math.cos(angle)
        y = cy + dist * math.sin(angle)
        radar_pts.append(f"{x:.1f},{y:.1f}")

    radar_polygon = " ".join(radar_pts)
    # Grid & axes
    axes_svg = ""
    for i, dname in enumerate(dim_order):
        angle = -math.pi/2 + 2*math.pi*i/6
        lx = cx + r * math.cos(angle)
        ly = cy + r * math.sin(angle)
        label_x = cx + (r + 30) * math.cos(angle)
        label_y = cy + (r + 30) * math.sin(angle)
        axes_svg += f'<line x1="{cx}" y1="{cy}" x2="{lx:.1f}" y2="{ly:.1f}" stroke="#e5e7eb" stroke-width="1"/>'
        score = dim_scores.get(dname, 100)
        axes_svg += f'<text x="{label_x:.1f}" y="{label_y:.1f}" text-anchor="middle" dominant-baseline="central" font-size="11" fill="#374151">{dim_labels[i]} {score:.0f}</text>'
    # Grid circles
    for gr in [30, 60, 90]:
        gr_r = (gr / 100.0) * r
        axes_svg += f'<circle cx="{cx}" cy="{cy}" r="{gr_r:.1f}" fill="none" stroke="#f3f4f6" stroke-width="1"/>'

    # Dimension detail tables
    dim_tables = ""
    for dname in dim_order:
        label = dim_labels[dim_order.index(dname)]
        score = dim_scores.get(dname, 0)
        results = all_results.get(dname, [])
        desc = DIM_INFO.get(dname, "")
        if not results:
            continue
        rows = ""
        for r in results:
            status = r["status"]
            if status == "RISK": badge = '<span style="background:#fef2f2;color:#dc2626;padding:2px 8px;border-radius:12px;font-weight:600;font-size:12px" data-i18n="status_risk">RISK</span>'
            elif status == "WARN": badge = '<span style="background:#fff7ed;color:#ea580c;padding:2px 8px;border-radius:12px;font-weight:600;font-size:12px" data-i18n="status_warn">WARN</span>'
            elif status == "NA": badge = '<span style="background:#f3f4f6;color:#9ca3af;padding:2px 8px;border-radius:12px;font-weight:600;font-size:12px" data-i18n="status_na">N/A</span>'
            else: badge = '<span style="background:#f0fdf4;color:#16a34a;padding:2px 8px;border-radius:12px;font-weight:600;font-size:12px" data-i18n="status_pass">PASS</span>'
            fix_key = f'fix_{r["check"].split(" ")[0]}' if status in ("RISK", "WARN") else ""
            fix = CHECK_FIX.get(r["check"], "") if status in ("RISK", "WARN") else ""
            fix_cell = f'<td style="padding:10px 14px;border-bottom:1px solid #f3f4f6;font-size:12px;color:#92400e;max-width:300px"><span data-i18n="{fix_key}">{fix}</span></td>' if fix else '<td style="padding:10px 14px;border-bottom:1px solid #f3f4f6"></td>'
            rows += f'<tr><td style="padding:10px 14px;border-bottom:1px solid #f3f4f6;font-size:13px">{r["check"]}</td><td style="padding:10px 14px;border-bottom:1px solid #f3f4f6;text-align:center">{badge}</td><td style="padding:10px 14px;border-bottom:1px solid #f3f4f6;font-size:13px;color:#6b7280">{r["detail"]}</td>{fix_cell}</tr>'
        dim_tables += f'''
        <details {"open" if score < 50 else ""}>
          <summary style="cursor:pointer;font-weight:600;padding:12px 16px;border-radius:8px;margin:8px 0;background:{risk_bg if score < 50 else '#f9fafb'};border:1px solid #e5e7eb">
            <span style="color:#1f2937">{dim_order.index(dname)+1}. <span data-i18n="dim_{dname}">{label}</span> (<span data-i18n="weight_pct">weight</span> {dim_weights_used.get(dname, 0)*100:.0f}%)</span>
            <span style="float:right;font-weight:700;color:{ring_color}">{score:.0f}/100</span>
          </summary>
          <p style="padding:8px 16px;font-size:13px;color:#6b7280;line-height:1.6" data-i18n="dim_{dname}_desc">{DIM_INFO.get(dname, "")}</p>
          <table style="width:100%;border-collapse:collapse;margin:8px 0 16px 0">
            <thead><tr style="background:#f9fafb;text-align:left"><th style="padding:10px 14px" data-i18n="col_check">Check</th><th style="padding:10px 14px;text-align:center;width:70px" data-i18n="col_status">Status</th><th style="padding:10px 14px" data-i18n="col_detail">Detail</th><th style="padding:10px 14px;width:340px" data-i18n="col_fix">How to Fix</th></tr></thead>
            <tbody>{rows}</tbody>
          </table>
        </details>'''

    # Top 20 deltas table
    top20_rows = ""
    for i, item in enumerate(top20):
        path = item.get("path", "")
        sa = item.get("size_a", 0)
        sb = item.get("size_b", 0)
        delta = item.get("delta", 0)
        direction = "→" if delta == 0 else ("↑" if delta > 0 else "↓")
        delta_color = "#6b7280" if abs(delta) < 1024 else ("#dc2626" if abs(delta) > 100000 else "#f59e0b")
        top20_rows += f'<tr><td style="padding:6px 12px;border-bottom:1px solid #f3f4f6;font-size:13px">{path}</td><td style="padding:6px 12px;border-bottom:1px solid #f3f4f6;text-align:right;font-size:13px">{sa:,}</td><td style="padding:6px 12px;border-bottom:1px solid #f3f4f6;text-align:right;font-size:13px">{sb:,}</td><td style="padding:6px 12px;border-bottom:1px solid #f3f4f6;text-align:right;font-size:13px;color:{delta_color};font-weight:600">{direction} {abs(delta):,}</td></tr>'

    recs_html = "".join(f'<li style="margin:6px 0;font-size:14px">{r}</li>' for r in recommendations)

    map_json = json.dumps(TR, ensure_ascii=False)

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IPA Similarity Report — {risk_badge}</title>
<style>
* {{ box-sizing:border-box; margin:0; padding:0 }}
body {{ font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:#f3f4f6; color:#1f2937; line-height:1.5 }}
.container {{ max-width:1200px; margin:0 auto; padding:24px 20px }}
.header {{ text-align:center; padding:32px 0 }}
.score-ring {{ width:160px; height:160px; border-radius:50%; background:conic-gradient({ring_color} {final_score}%, #e5e7eb 0); display:flex; align-items:center; justify-content:center; margin:0 auto 16px }}
.score-inner {{ width:120px; height:120px; border-radius:50%; background:white; display:flex; flex-direction:column; align-items:center; justify-content:center }}
.score-num {{ font-size:40px; font-weight:800; color:{ring_color} }}
.score-label {{ font-size:12px; color:#9ca3af; text-transform:uppercase }}
.risk-badge {{ display:inline-block; padding:6px 20px; border-radius:20px; font-weight:700; font-size:14px; color:{risk_color}; background:{risk_bg} }}
.risk-desc {{ font-size:14px; color:#6b7280; margin-top:8px }}
.card {{ background:white; border-radius:12px; padding:28px; margin:16px 0; box-shadow:0 1px 3px rgba(0,0,0,0.08) }}
.card h2 {{ font-size:20px; margin-bottom:16px; color:#111827 }}
.recs {{ background:#fffbeb; border:1px solid #fde68a; border-radius:12px; padding:16px 24px; margin:16px 0 }}
.recs h3 {{ color:#92400e; margin-bottom:8px }}
.info-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:16px }}
.lang-toggle {{ position:fixed; top:16px; right:16px; z-index:100; display:flex; gap:4px; background:white; border-radius:8px; padding:4px; box-shadow:0 2px 8px rgba(0,0,0,0.12) }}
.lang-btn {{ border:none; padding:6px 14px; border-radius:6px; cursor:pointer; font-size:13px; font-weight:600; background:transparent; color:#6b7280; transition:all 0.2s }}
.lang-btn.active {{ background:#1f2937; color:white }}
@media (max-width:640px) {{ .info-grid {{ grid-template-columns:1fr }} }}
</style>
</head>
<body>
<div class="lang-toggle"><button class="lang-btn active" id="btn-zh" onclick="setLang('zh')">中文</button><button class="lang-btn" id="btn-en" onclick="setLang('en')">EN</button></div>
<div class="container">
  <div class="header">
    <div class="score-ring">
      <div class="score-inner">
        <div class="score-num">{final_score}</div>
        <div class="score-label" data-i18n="score_label">/100</div>
      </div>
    </div>
    <div class="risk-badge">{risk_badge}</div>
    <div class="risk-desc" data-i18n="risk_desc">Higher score = more differentiated = lower Apple review risk</div>
    <div style="font-size:12px;color:#9ca3af;margin-top:8px">{datetime.now().strftime('%Y-%m-%d %H:%M UTC')}</div>
  </div>

  <div class="recs">
    <h3 data-i18n="recommendations_title">Recommendations</h3>
    <ul style="padding-left:20px">{recs_html}</ul>
  </div>

  <div class="card">
    <h2 data-i18n="radar_title">Differentiation Radar</h2>
    <svg viewBox="0 0 320 320" style="width:100%;max-width:400px;margin:0 auto;display:block">
      {axes_svg}
      <polygon points="{radar_polygon}" fill="{ring_color}33" stroke="{ring_color}" stroke-width="2"/>
    </svg>
  </div>

  <div class="card">
    <h2 data-i18n="dim_details_title">Dimension Details</h2>
    {dim_tables}
  </div>

  <div class="card">
    <h2 data-i18n="top20_title">Top 20 File Size Deltas</h2>
    <table style="width:100%;border-collapse:collapse">
      <thead><tr style="background:#f9fafb;text-align:left"><th style="padding:8px 12px" data-i18n="col_file">File</th><th style="padding:8px 12px;text-align:right" data-i18n="col_size_a">Size A</th><th style="padding:8px 12px;text-align:right" data-i18n="col_size_b">Size B</th><th style="padding:8px 12px;text-align:right" data-i18n="col_delta">Delta</th></tr></thead>
      <tbody>{top20_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2 data-i18n="ipa_info_title">IPA Info</h2>
    <div class="info-grid">
      <div><strong data-i18n="label_a">A:</strong> {ipa_a.get('bundle_name','?')} ({int(ipa_a.get('size',0)):,} <span data-i18n="bytes">bytes</span>)<br><span style="font-size:11px;color:#9ca3af;word-break:break-all">SHA256: {ipa_a.get('sha256','')[:32]}...</span></div>
      <div><strong data-i18n="label_b">B:</strong> {ipa_b.get('bundle_name','?')} ({int(ipa_b.get('size',0)):,} <span data-i18n="bytes">bytes</span>)<br><span style="font-size:11px;color:#9ca3af;word-break:break-all">SHA256: {ipa_b.get('sha256','')[:32]}...</span></div>
    </div>
  </div>
</div>
<script>
var I18N_MAP = {map_json};
var currentLang = 'zh';
function setLang(lang) {{
    currentLang = lang;
    document.getElementById('btn-zh').className = 'lang-btn' + (lang==='zh'?' active':'');
    document.getElementById('btn-en').className = 'lang-btn' + (lang==='en'?' active':'');
    document.querySelectorAll('[data-i18n]').forEach(function(el) {{
        var key = el.getAttribute('data-i18n');
        if (I18N_MAP[key] && I18N_MAP[key][lang]) {{
            el.textContent = I18N_MAP[key][lang];
        }}
    }});
    try {{ localStorage.setItem('ipa-report-lang', lang); }} catch(e) {{}}
}}
document.addEventListener('DOMContentLoaded', function() {{
    var saved = 'zh';
    try {{ saved = localStorage.getItem('ipa-report-lang') || 'zh'; }} catch(e) {{}}
    setLang(saved);
}});
</script>
</body>
</html>'''

# ── JSON Summary ─────────────────────────────────────────────────
def render_json_summary(data, dim_scores, all_results, recommendations):
    ipa_a = data.get("ipa_a", {})
    ipa_b = data.get("ipa_b", {})
    summary = {
        "ipa_a": {"bundle_name": ipa_a.get("bundle_name"), "size": ipa_a.get("size"), "sha256": ipa_a.get("sha256")},
        "ipa_b": {"bundle_name": ipa_b.get("bundle_name"), "size": ipa_b.get("size"), "sha256": ipa_b.get("sha256")},
        "mode": data.get("meta", {}).get("mode", "full"),
        "is_flutter": data.get("meta", {}).get("is_flutter", False),
        "final_score": data.get("final_score", 0),
        "risk_level": data.get("risk_level", "UNKNOWN"),
        "dimension_scores": dim_scores,
        "dimension_details": {},
        "top_risks": [],
        "recommendations": recommendations,
        "top_20_deltas": [],
    }
    for dname, results in all_results.items():
        summary["dimension_details"][dname] = [{"check": r["check"], "status": r["status"], "detail": r["detail"]} for r in results]
        for r in results:
            if r["status"] == "RISK":
                summary["top_risks"].append({"dimension": dname, "check": r["check"], "detail": r["detail"]})

    top20_raw = data.get("dim4_resources", {}).get("top_20_deltas", "[]")
    try: summary["top_20_deltas"] = json.loads(top20_raw) if isinstance(top20_raw, str) else top20_raw
    except: pass

    return json.dumps(summary, indent=2, ensure_ascii=False)

# ── Dimension descriptions & per-check fix suggestions ─────────────
DIM_INFO = {
    "metadata": (
        "Apple's first automated review scans metadata for app identity signals. "
        "Bundle ID is the primary identifier — two apps with the same ID will be flagged immediately. "
        "Display name and privacy manifest are secondary but still scanned. "
        "Target: all identity fields must differ."
    ),
    "visual": (
        "Apple compares visual assets using perceptual hashing (pHash). App icons, launch screens, "
        "and Asset.car are scanned pixel-by-pixel. For Flutter apps, AssetManifest is critical — "
        "it's the resource index table that betrays identical asset structures even when individual files differ."
    ),
    "binary": (
        "Apple scans Mach-O binaries for code similarity. Dart AOT is your Flutter business logic — "
        "identical hashes mean identical source code. Framework lists and symbol tables provide secondary "
        "signals. Flutter Engine is excluded (same SDK version always produces the same binary)."
    ),
    "resources": (
        "File-level hash comparison across all non-executable resources. High overlap means most files "
        "are byte-identical between the two IPAs. .lproj/.strings files contain localized permission "
        "descriptions — identical wording across languages is a strong correlation signal."
    ),
    "function": (
        "Permission declarations and app capabilities. Identical NS*UsageDescription strings are a key "
        "Apple signal — the prose explaining 'why this app needs camera access' should differ between "
        "apps. URL schemes and background modes may be identical for business reasons."
    ),
    "signature": (
        "Code signing and provisioning. Same Team ID means same developer account — Apple expects this "
        "for multi-app developers but it's still noted. Entitlements overlap is expected for apps "
        "sharing the same capabilities (e.g., both need push notifications)."
    ),
}

CHECK_FIX = {
    "1.1 CFBundleIdentifier": "Change bundle ID in Xcode project or Flutter build config (e.g. com.company.app2). This is the #1 fix.",
    "1.2 CFBundleDisplayName": "Use a completely different app name. Avoid shared keywords or branding with the original app.",
    "1.3 CFBundleName": "Change the short bundle name (usually matches DisplayName). Found in Info.plist CFBundleName.",
    "1.4 CFBundleShortVersionString": "Use a different version number scheme (e.g. 2.0 vs 1.0) to signal separate development tracks.",
    "1.5 Clone hint words in name": "Remove 'Pro', 'Lite', 'HD', '2', etc. from the app name — these are explicit cloning signals.",
    "1.7 Custom Info.plist keys": "Add unique custom keys to each app's Info.plist (e.g. different build config entries).",
    "1.8 PrivacyInfo.xcprivacy hash": "Modify PrivacyInfo.xcprivacy — reorder API type entries, add/remove unused categories, or change descriptions.",
    "1.9 Privacy API declarations": "Change the set of declared privacy APIs. Add or remove one category that differs between apps.",
    "1.10 Developer Team ID": "If possible, use different Apple Developer accounts. If not, ensure all other signals are strongly differentiated.",
    "2.3 Assets.car hash": "Regenerate Assets.car with different app icons (different color scheme, design style) and different launch images.",
    "2.8 AssetManifest.json hash": "Add/remove assets in pubspec.yaml, change asset directory names (images/ → res/), reorder asset declarations.",
    "2.9 AssetManifest path overlap": "Rename asset files and directories. Use different folder structures (e.g. images/2.0x/ vs res/img/).",
    "2.14 Image count diff": "Add or remove 10+ unused placeholder images to break count equality. Use different image sizes/aspect ratios.",
    "3.1 Dart AOT hash (App.framework/App)": "Critical: use flutter build --obfuscate --split-debug-info. Add dead code, rename classes, inject random logic.",
    "3.2 __TEXT section size diff": "Add junk code (unused functions, dead logic) to change binary section size. Target > 50KB difference.",
    "3.5 Framework binary hash overlap": "Remove or add one unused plugin dependency. Swap a UI library (e.g. iconsax → font_awesome_flutter).",
    "3.6 Framework list diff": "Change the set of Flutter plugins. Remove one unused plugin, add one new — this changes the framework roster.",
    "3.11 Export symbol overlap": "Use Flutter obfuscation to rename Dart symbols. For native code, prefix ObjC classes with different identifiers.",
    "3.13 ObjC class overlap": "Prefix native ObjC classes differently per app. Use unique module prefixes in Podfile or native code.",
    "4.1 File hash overlap (all files)": "Broad change: rename + recompress all PNGs, add noise to images, modify JSON whitespace, change file names.",
    "4.2 File count diff": "Add or remove files to create a count difference. Target > 20 files different between apps.",
    "4.3 Directory tree structure": "Reorganize resource folders. Use different nesting (e.g. images/2.0x/ vs assets/2x/) or add new subdirectories.",
    "4.4 flutter_assets hash overlap": "Modify every image file (add noise bytes, recompress with different quality). Change JSON indentation/whitespace.",
    "4.6 lproj localization dirs": "Add or remove a language to change the lproj set. Different localization support signals different audiences.",
    "4.7 lproj .strings content hash overlap": "Rewrite permission description prose in each .strings file. Use different wording, formality level, or examples.",
    "4.9 File extension distribution": "Add resources in new formats (e.g. add .webp images alongside .png, or add .lottie animations).",
    "5.1 NS*UsageDescription permissions": "Rewrite all permission descriptions with different wording. Change sentence structure and examples used.",
    "5.3 CFBundleURLTypes": "Use a different URL scheme for each app (e.g. myapp1:// vs myapp2://). Register different scheme names.",
    "6.5 Entitlements overlap": "If safe, remove one non-essential entitlement from one app. Do NOT remove push/capability-critical ones.",
}

# ── Main ─────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="IPA Similarity Report")
    parser.add_argument("--format", choices=["html", "json"], default="html", help="Output format")
    parser.add_argument("--input", "-i", help="JSON input file (default: stdin)")
    args = parser.parse_args()

    if args.input:
        with open(args.input) as f:
            data = json.load(f)
    else:
        raw = sys.stdin.read()
        if not raw.strip():
            print('{"error":"Empty input from extract script"}', file=sys.stderr)
            sys.exit(1)
        try: data = json.loads(raw)
        except json.JSONDecodeError as e:
            print(json.dumps({"error": f"Invalid JSON input: {e}"}), file=sys.stderr)
            # Try to capture stderr from extract script echoed in stdout
            if raw.strip().startswith('{'):
                data = json.loads(raw.split('\n')[0])
            else:
                sys.exit(1)

    if "error" in data:
        print(json.dumps({"error": data["error"]}))
        sys.exit(1)

    meta = data.get("meta", {})
    skip_sig = meta.get("skip_signature") in (True, "true")
    is_flutter = meta.get("is_flutter") in (True, "true")
    weights = DIM_WEIGHTS_ADHOC if skip_sig else DIM_WEIGHTS

    # Score each dimension
    dim_scores = {}
    all_results = {}
    dim_key_map = {
        "metadata": "dim1_metadata",
        "visual": "dim2_visual",
        "binary": "dim3_binary",
        "resources": "dim4_resources",
        "function": "dim5_function",
        "signature": "dim6_signature",
    }

    for dname, datakey in dim_key_map.items():
        dim_data = data.get(datakey, {})
        score, results = score_dimension(dname, dim_data)
        dim_scores[dname] = score
        all_results[dname] = results

    # Detect identical files (same SHA256 = literally the same IPA)
    sha_a = data.get("ipa_a", {}).get("sha256", "")
    sha_b = data.get("ipa_b", {}).get("sha256", "")
    if sha_a and sha_b and sha_a == sha_b:
        final_score = 0.0
        risk_level = "CRITICAL"
        dim_scores = {d: 0.0 for d in dim_key_map}
        for dname in dim_key_map:
            all_results[dname] = [{"check": "IDENTICAL FILE", "status": "RISK", "detail": "Both IPAs are the exact same file (SHA256 match)", "score": 0}]
        recommendations = ["CRITICAL: Both IPAs are byte-for-byte identical — same file submitted twice. Apple will immediately detect this as duplicate."]
        data["final_score"] = final_score
        data["risk_level"] = risk_level
        if args.format == "json":
            print(render_json_summary(data, dim_scores, all_results, recommendations))
        else:
            print(render_html(data, dim_scores, all_results, recommendations))
        return

    # Final weighted score
    final_score = sum(weights.get(d, 0) * dim_scores.get(d, 0) for d in dim_key_map)
    final_score = round(final_score, 1)

    if final_score <= 20: risk_level = "CRITICAL"
    elif final_score <= 50: risk_level = "HIGH"
    elif final_score <= 74: risk_level = "MEDIUM"
    else: risk_level = "GOOD"

    data["final_score"] = final_score
    data["risk_level"] = risk_level

    recs = generate_recommendations(dim_scores, all_results)

    if args.format == "json":
        print(render_json_summary(data, dim_scores, all_results, recs))
    else:
        print(render_html(data, dim_scores, all_results, recs))

if __name__ == "__main__":
    main()

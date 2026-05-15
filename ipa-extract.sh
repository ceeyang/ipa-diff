#!/bin/bash
set -euo pipefail

# IPA Similarity Checker v3 — Extract Script
# Unpacks two IPAs, collects all comparison data, emits JSON to stdout.
# Usage: ./ipa-extract.sh app-a.ipa app-b.ipa [--mode full|quick] [--skip-signature]

MODE="full"
SKIP_SIGNATURE="false"
IPA_A=""
IPA_B=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode) MODE="$2"; shift 2 ;;
        --skip-signature) SKIP_SIGNATURE="true"; shift ;;
        -*) echo "Unknown flag: $1"; exit 1 ;;
        *) [[ -z "$IPA_A" ]] && IPA_A="$1" || IPA_B="$1"; shift ;;
    esac
done

if [[ -z "$IPA_A" || -z "$IPA_B" ]]; then
    echo '{"error":"Two IPA paths required"}'
    exit 1
fi

if [[ ! -f "$IPA_A" ]]; then echo "{\"error\":\"$IPA_A not found\"}"; exit 1; fi
if [[ ! -f "$IPA_B" ]]; then echo "{\"error\":\"$IPA_B not found\"}"; exit 1; fi

TMP_A=$(mktemp -d /tmp/ipa_diff_a_XXXXXX)
TMP_B=$(mktemp -d /tmp/ipa_diff_b_XXXXXX)

echo "📦 Unpacking IPA A..." >&2
unzip -qo "$IPA_A" -d "$TMP_A"
echo "📦 Unpacking IPA B..." >&2
unzip -qo "$IPA_B" -d "$TMP_B"

APP_A=$(find "$TMP_A/Payload" -maxdepth 1 -name '*.app' -type d | head -1)
APP_B=$(find "$TMP_B/Payload" -maxdepth 1 -name '*.app' -type d | head -1)

if [[ -z "$APP_A" || -z "$APP_B" ]]; then
    echo '{"error":"Could not locate .app bundle in one or both IPAs"}'
    exit 1
fi

BUNDLE_A=$(basename "$APP_A" .app)
BUNDLE_B=$(basename "$APP_B" .app)

echo "📋 Scanning all files..." >&2

# Detect Flutter
IS_FLUTTER="false"
if [[ -d "$APP_A/Frameworks/Flutter.framework" ]]; then IS_FLUTTER="true"; fi

# Auto-detect adhoc signing (both unsigned = auto skip signature scoring)
if [[ "$SKIP_SIGNATURE" != "true" ]]; then
    SIG_A=$(codesign -dv "$APP_A" 2>&1 || echo "not signed")
    SIG_B=$(codesign -dv "$APP_B" 2>&1 || echo "not signed")
    SIG_TYPE_A=$(echo "$SIG_A" | grep -oE 'Signature=adhoc' | head -1 || echo "")
    SIG_TYPE_B=$(echo "$SIG_B" | grep -oE 'Signature=adhoc' | head -1 || echo "")
    if [[ -n "$SIG_TYPE_A" && -n "$SIG_TYPE_B" ]]; then
        SKIP_SIGNATURE="true"
    fi
fi

SIZE_A=$(stat -f%z "$IPA_A" 2>/dev/null || echo 0)
SIZE_B=$(stat -f%z "$IPA_B" 2>/dev/null || echo 0)
SHA256_A=$(shasum -a 256 "$IPA_A" | awk '{print $1}')
SHA256_B=$(shasum -a 256 "$IPA_B" | awk '{print $1}')

# ─── JSON helpers ───
json_str() {
    local escaped
    escaped=$(python3 -c "import sys,json; sys.stdout.write(json.dumps(sys.argv[1]))" "$1" 2>/dev/null)
    printf '%s' "${escaped:-"\"\""}"
}
json_num() { printf '%s' "$1"; }
json_bool() { printf '%s' "$1"; }
json_obj() { local first=1; printf '{'; for kv in "$@"; do [[ "$first" -eq 1 ]] && first=0 || printf ','; printf '%s' "$kv"; done; printf '}'; }
json_arr() {
    local first=1; printf '['
    for item in "$@"; do
        [[ "$first" -eq 1 ]] && first=0 || printf ','
        printf '%s' "$item"
    done
    printf ']'
}
json_kv() { printf '"%s":%s' "$1" "$2"; }
json_kv_str() { printf '"%s":%s' "$1" "$(json_str "$2")"; }
json_kv_num() { printf '"%s":%s' "$1" "$2"; }
json_kv_bool() { printf '"%s":%s' "$1" "$2"; }

md5_of() { md5 -q "$1" 2>/dev/null || echo "MISSING"; }
file_size() { stat -f%z "$1" 2>/dev/null || echo 0; }

# ─── File walk ───
collect_files() {
    local app_dir="$1"
    local prefix="$2"
    cd "$app_dir/.."
    local base=$(basename "$app_dir")
    find "$base" -type f | sort | while read -r f; do
        local sz=$(file_size "$f")
        local md5h=$(md5_of "$f")
        local rel="${f#$base/}"
        printf '%s\t%s\t%s\t%s\n' "$prefix" "$rel" "$sz" "$md5h"
    done
}

FILES_DATA=$(mktemp /tmp/ipa_files_XXXXXX)
trap "rm -rf '$TMP_A' '$TMP_B' '$FILES_DATA'" EXIT
collect_files "$APP_A" "A" >> "$FILES_DATA"
collect_files "$APP_B" "B" >> "$FILES_DATA"

# ─── Global plist cache (extract once, reuse in dim1/dim5/dim6) ───
extract_plist() { plutil -convert json -o - "$1" 2>/dev/null || echo '{}'; }
PLIST_A=$(extract_plist "$APP_A/Info.plist")
PLIST_B=$(extract_plist "$APP_B/Info.plist")

# ─── Dimension 1: Metadata ───
build_dim1() {
    local plist_a="$PLIST_A"
    local plist_b="$PLIST_B"

    local bid_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('CFBundleIdentifier',''))" 2>/dev/null)
    local bid_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('CFBundleIdentifier',''))" 2>/dev/null)
    local name_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('CFBundleDisplayName', d.get('CFBundleName','')))" 2>/dev/null)
    local name_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('CFBundleDisplayName', d.get('CFBundleName','')))" 2>/dev/null)
    local bname_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('CFBundleName',''))" 2>/dev/null)
    local bname_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('CFBundleName',''))" 2>/dev/null)
    local ver_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('CFBundleShortVersionString',''))" 2>/dev/null)
    local ver_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('CFBundleShortVersionString',''))" 2>/dev/null)
    local minos_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('MinimumOSVersion',''))" 2>/dev/null)
    local minos_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('MinimumOSVersion',''))" 2>/dev/null)

    # 1.5 clone hint words in display name
    local clone_hint_a="false"; local clone_hint_b="false"
    if echo "$name_a" | grep -qiE '\b(Pro|Lite|HD|Plus|Max|2|II|III|Copy|Clone)\b'; then clone_hint_a="true"; fi
    if echo "$name_b" | grep -qiE '\b(Pro|Lite|HD|Plus|Max|2|II|III|Copy|Clone)\b'; then clone_hint_b="true"; fi

    # custom plist key diff
    local std_keys="CFBundleIdentifier CFBundleDisplayName CFBundleName CFBundleShortVersionString CFBundleVersion MinimumOSVersion UIDeviceFamily UIRequiredDeviceCapabilities UIBackgroundModes CFBundleURLTypes NSAppTransportSecurity ITSAppUsesNonExemptEncryption CFBundleIcons CFBundleIcons~ipad UILaunchStoryboardName UIStatusBarStyle CFBundlePackageType CFBundleExecutable CFBundleInfoDictionaryVersion CFBundleSignature CFBundleDevelopmentRegion LSRequiresIPhoneOS DTPlatformName DTPlatformVersion DTSDKName DTSDKBuild DTXcode DTXcodeBuild DTCompiler CFBundleSupportedPlatforms BuildMachineOSBuild UISupportedInterfaceOrientations UISupportedInterfaceOrientations~ipad"
    local custom_a=$(echo "$plist_a" | python3 -c "
import sys,json
d=json.load(sys.stdin)
std=set('${std_keys}'.split())
custom=[k for k in d if k not in std]
print(json.dumps(sorted(custom)))
" 2>/dev/null)
    local custom_b=$(echo "$plist_b" | python3 -c "
import sys,json
d=json.load(sys.stdin)
std=set('${std_keys}'.split())
custom=[k for k in d if k not in std]
print(json.dumps(sorted(custom)))
" 2>/dev/null)

    # privacy xcprivacy
    local priv_hash_a="MISSING"; local priv_hash_b="MISSING"; local priv_api_a="[]"; local priv_api_b="[]"
    if [[ -f "$APP_A/PrivacyInfo.xcprivacy" ]]; then
        priv_hash_a=$(md5_of "$APP_A/PrivacyInfo.xcprivacy")
        priv_api_a=$(plutil -convert json -o - "$APP_A/PrivacyInfo.xcprivacy" 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('NSPrivacyAccessedAPITypes',[])))" 2>/dev/null || echo "[]")
    fi
    if [[ -f "$APP_B/PrivacyInfo.xcprivacy" ]]; then
        priv_hash_b=$(md5_of "$APP_B/PrivacyInfo.xcprivacy")
        priv_api_b=$(plutil -convert json -o - "$APP_B/PrivacyInfo.xcprivacy" 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('NSPrivacyAccessedAPITypes',[])))" 2>/dev/null || echo "[]")
    fi

    # team ID from codesign (quick grab)
    local team_a=""; local team_b=""
    team_a=$(codesign -dv "$APP_A" 2>&1 | grep "TeamIdentifier" | sed 's/TeamIdentifier=//' || echo "")
    team_b=$(codesign -dv "$APP_B" 2>&1 | grep "TeamIdentifier" | sed 's/TeamIdentifier=//' || echo "")

    # profile UUID
    local prof_uuid_a=""; local prof_uuid_b=""
    if [[ -f "$APP_A/embedded.mobileprovision" ]]; then
        local mp_json_uuid_a=$(security cms -D -i "$APP_A/embedded.mobileprovision" 2>/dev/null | plutil -convert json -o - - 2>/dev/null || echo "{}")
        prof_uuid_a=$(echo "$mp_json_uuid_a" | python3 -c "import sys,json; print(json.load(sys.stdin).get('UUID',''))" 2>/dev/null || echo "")
    fi
    if [[ -f "$APP_B/embedded.mobileprovision" ]]; then
        local mp_json_uuid_b=$(security cms -D -i "$APP_B/embedded.mobileprovision" 2>/dev/null | plutil -convert json -o - - 2>/dev/null || echo "{}")
        prof_uuid_b=$(echo "$mp_json_uuid_b" | python3 -c "import sys,json; print(json.load(sys.stdin).get('UUID',''))" 2>/dev/null || echo "")
    fi

    cat <<DIM1
    $(json_kv_str "1.1_CFBundleIdentifier_a" "$bid_a"),
    $(json_kv_str "1.1_CFBundleIdentifier_b" "$bid_b"),
    $(json_kv_bool "1.1_identical" "$([[ "$bid_a" == "$bid_b" ]] && echo true || echo false)"),
    $(json_kv_str "1.2_CFBundleDisplayName_a" "$name_a"),
    $(json_kv_str "1.2_CFBundleDisplayName_b" "$name_b"),
    $(json_kv_bool "1.2_identical" "$([[ "$name_a" == "$name_b" ]] && echo true || echo false)"),
    $(json_kv_str "1.3_CFBundleName_a" "$bname_a"),
    $(json_kv_str "1.3_CFBundleName_b" "$bname_b"),
    $(json_kv_bool "1.3_identical" "$([[ "$bname_a" == "$bname_b" ]] && echo true || echo false)"),
    $(json_kv_str "1.4_CFBundleShortVersionString_a" "$ver_a"),
    $(json_kv_str "1.4_CFBundleShortVersionString_b" "$ver_b"),
    $(json_kv_bool "1.4_identical" "$([[ "$ver_a" == "$ver_b" ]] && echo true || echo false)"),
    $(json_kv_bool "1.5_clone_hint_a" "$clone_hint_a"),
    $(json_kv_bool "1.5_clone_hint_b" "$clone_hint_b"),
    $(json_kv_str "1.6_MinimumOSVersion_a" "$minos_a"),
    $(json_kv_str "1.6_MinimumOSVersion_b" "$minos_b"),
    $(json_kv_str "1.7_custom_keys_a" "$custom_a"),
    $(json_kv_str "1.7_custom_keys_b" "$custom_b"),
    $(json_kv_str "1.8_PrivacyInfo_hash_a" "$priv_hash_a"),
    $(json_kv_str "1.8_PrivacyInfo_hash_b" "$priv_hash_b"),
    $(json_kv_bool "1.8_identical" "$([[ "$priv_hash_a" == "$priv_hash_b" ]] && echo true || echo false)"),
    $(json_kv_str "1.9_PrivacyAPI_a" "$priv_api_a"),
    $(json_kv_str "1.9_PrivacyAPI_b" "$priv_api_b"),
    $(json_kv_str "1.10_TeamID_a" "$team_a"),
    $(json_kv_str "1.10_TeamID_b" "$team_b"),
    $(json_kv_bool "1.10_identical" "$([[ -n "$team_a" && "$team_a" == "$team_b" ]] && echo true || echo false)"),
    $(json_kv_str "1.11_ProfileUUID_a" "$prof_uuid_a"),
    $(json_kv_str "1.11_ProfileUUID_b" "$prof_uuid_b"),
    $(json_kv_bool "1.11_identical" "$([[ -n "$prof_uuid_a" && "$prof_uuid_a" == "$prof_uuid_b" ]] && echo true || echo false)")
DIM1
}

# ─── Dimension 2: Visual / UI ───
build_dim2() {
    local acar_hash_a="MISSING"; local acar_hash_b="MISSING"; local acar_size_a=0; local acar_size_b=0
    local acar_path_a=$(find "$APP_A" -name 'Assets.car' -type f | head -1)
    local acar_path_b=$(find "$APP_B" -name 'Assets.car' -type f | head -1)
    if [[ -n "$acar_path_a" ]]; then acar_hash_a=$(md5_of "$acar_path_a"); acar_size_a=$(file_size "$acar_path_a"); fi
    if [[ -n "$acar_path_b" ]]; then acar_hash_b=$(md5_of "$acar_path_b"); acar_size_b=$(file_size "$acar_path_b"); fi

    local acar_diff=0
    if [[ "$acar_size_a" -gt 0 && "$acar_size_b" -gt 0 ]]; then
        acar_diff=$((acar_size_a > acar_size_b ? acar_size_a - acar_size_b : acar_size_b - acar_size_a))
    fi

    # LaunchScreen nibs
    local ls_nibs_a="[]"; local ls_nibs_b="[]"
    local ls_dir_a=$(find "$APP_A" -name 'LaunchScreen*.storyboardc' -type d | head -1)
    local ls_dir_b=$(find "$APP_B" -name 'LaunchScreen*.storyboardc' -type d | head -1)
    if [[ -n "$ls_dir_a" ]]; then ls_nibs_a=$(find "$ls_dir_a" -name '*.nib' -type f -exec md5 -q {} \; | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null); fi
    if [[ -n "$ls_dir_b" ]]; then ls_nibs_b=$(find "$ls_dir_b" -name '*.nib' -type f -exec md5 -q {} \; | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null); fi

    # LaunchScreen strings
    local ls_str_a="[]"; local ls_str_b="[]"
    if [[ -n "$ls_dir_a" ]]; then ls_str_a=$(find "$ls_dir_a" -name '*.nib' -type f -exec strings {} \; 2>/dev/null | sort -u | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null); fi
    if [[ -n "$ls_dir_b" ]]; then ls_str_b=$(find "$ls_dir_b" -name '*.nib' -type f -exec strings {} \; 2>/dev/null | sort -u | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null); fi

    # Main storyboard nibs
    local ms_nibs_a="[]"; local ms_nibs_b="[]"
    local ms_dir_a=$(find "$APP_A" -name 'Main*.storyboardc' -type d | head -1)
    local ms_dir_b=$(find "$APP_B" -name 'Main*.storyboardc' -type d | head -1)
    if [[ -n "$ms_dir_a" ]]; then ms_nibs_a=$(find "$ms_dir_a" -name '*.nib' -type f -exec md5 -q {} \; | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null); fi
    if [[ -n "$ms_dir_b" ]]; then ms_nibs_b=$(find "$ms_dir_b" -name '*.nib' -type f -exec md5 -q {} \; | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null); fi

    # AssetManifest.bin (Flutter >=3.x) or AssetManifest.json (legacy)
    local am_hash_a="MISSING"; local am_hash_b="MISSING"; local am_overlap=1.0; local am_count_a=0; local am_count_b=0
    local am_path="$APP_A/Frameworks/App.framework/flutter_assets/AssetManifest.bin"
    [[ ! -f "$am_path" ]] && am_path="$APP_A/Frameworks/App.framework/flutter_assets/AssetManifest.json"
    if [[ -f "$am_path" ]]; then
        am_hash_a=$(md5_of "$am_path")
        am_count_a=$(strings "$am_path" 2>/dev/null | python3 -c "
import sys, re
seen=set()
for line in sys.stdin:
    line=line.strip()
    if re.search(r'\.(png|jpg|jpeg|webp|gif|svg|json|mp3|mp4|wav|lottie|zip|txt|xml|plist)\b', line, re.I):
        line=re.sub(r'^.*?(assets?/|images?/|resources?/)', r'\1', line)
        seen.add(line)
print(len(seen))
" 2>/dev/null || echo 0)
    fi
    local am_path_b="$APP_B/Frameworks/App.framework/flutter_assets/AssetManifest.bin"
    [[ ! -f "$am_path_b" ]] && am_path_b="$APP_B/Frameworks/App.framework/flutter_assets/AssetManifest.json"
    if [[ -f "$am_path_b" ]]; then
        am_hash_b=$(md5_of "$am_path_b")
        am_count_b=$(strings "$am_path_b" 2>/dev/null | python3 -c "
import sys, re
seen=set()
for line in sys.stdin:
    line=line.strip()
    if re.search(r'\.(png|jpg|jpeg|webp|gif|svg|json|mp3|mp4|wav|lottie|zip|txt|xml|plist)\b', line, re.I):
        line=re.sub(r'^.*?(assets?/|images?/|resources?/)', r'\1', line)
        seen.add(line)
print(len(seen))
" 2>/dev/null || echo 0)
    fi
    # Path overlap from .bin strings
    if [[ "$am_hash_a" != "MISSING" && "$am_hash_b" != "MISSING" ]]; then
        am_overlap=$(python3 -c "
import subprocess, sys, re, json

def paths_from_bin(fpath):
    raw = subprocess.check_output(['strings', fpath]).decode('utf-8', errors='ignore')
    seen = set()
    for line in raw.split('\n'):
        line = line.strip()
        if re.search(r'\.(png|jpg|jpeg|webp|gif|svg|json|mp3|mp4|wav|lottie|zip|txt|xml|plist)\b', line, re.I):
            line = re.sub(r'^.*?(assets?/|images?/|resources?/)', r'\1', line)
            seen.add(line)
    return seen

a = paths_from_bin('''$am_path''')
b = paths_from_bin('''$am_path_b''')
union = len(a | b)
overlap = len(a & b) / union if union > 0 else 0
print(round(overlap, 4))
" 2>/dev/null || echo 1.0)
    fi

    # Fonts — scan .app bundle + flutter_assets for Flutter apps
    local fonts_a="[]"; local fonts_b="[]"
    local fonts_dirs_a="$APP_A"
    local fonts_dirs_b="$APP_B"
    if [[ "$IS_FLUTTER" == "true" ]]; then
        fonts_dirs_a="$APP_A $APP_A/Frameworks/App.framework/flutter_assets"
        fonts_dirs_b="$APP_B $APP_B/Frameworks/App.framework/flutter_assets"
    fi
    fonts_a=$(find $fonts_dirs_a \( -name '*.ttf' -o -name '*.otf' \) -type f -exec basename {} \; 2>/dev/null | sort -u | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")
    fonts_b=$(find $fonts_dirs_b \( -name '*.ttf' -o -name '*.otf' \) -type f -exec basename {} \; 2>/dev/null | sort -u | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")
    local fonts_hash_a="[]"; local fonts_hash_b="[]"
    fonts_hash_a=$(find $fonts_dirs_a \( -name '*.ttf' -o -name '*.otf' \) -type f -exec md5 -q {} \; 2>/dev/null | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")
    fonts_hash_b=$(find $fonts_dirs_b \( -name '*.ttf' -o -name '*.otf' \) -type f -exec md5 -q {} \; 2>/dev/null | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")

    # Image count — scan entire flutter_assets tree, not just assets/
    local img_count_a=0; local img_count_b=0
    local fa_dir_a="$APP_A/Frameworks/App.framework/flutter_assets"
    local fa_dir_b="$APP_B/Frameworks/App.framework/flutter_assets"
    img_count_a=$(find "$fa_dir_a" \( -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' -o -name '*.webp' -o -name '*.gif' -o -name '*.svg' \) -type f 2>/dev/null | wc -l | tr -d ' ')
    img_count_b=$(find "$fa_dir_b" \( -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' -o -name '*.webp' -o -name '*.gif' -o -name '*.svg' \) -type f 2>/dev/null | wc -l | tr -d ' ')

    cat <<DIM2
    $(json_kv_str "2.1_AppIcon_per_size" "not_extracted"),
    $(json_kv_str "2.2_AppIcon_full_hash" "not_extracted"),
    $(json_kv_str "2.3_Assets_car_hash_a" "$acar_hash_a"),
    $(json_kv_str "2.3_Assets_car_hash_b" "$acar_hash_b"),
    $(json_kv_num "2.3_Assets_car_size_a" "$acar_size_a"),
    $(json_kv_num "2.3_Assets_car_size_b" "$acar_size_b"),
    $(json_kv_num "2.3_Assets_car_diff_bytes" "$acar_diff"),
    $(json_kv_bool "2.3_identical" "$([[ "$acar_hash_a" == "$acar_hash_b" ]] && echo true || echo false)"),
    $(json_kv_str "2.5_LaunchScreen_nib_hashes_a" "$ls_nibs_a"),
    $(json_kv_str "2.5_LaunchScreen_nib_hashes_b" "$ls_nibs_b"),
    $(json_kv_str "2.6_LaunchScreen_strings_a" "$ls_str_a"),
    $(json_kv_str "2.6_LaunchScreen_strings_b" "$ls_str_b"),
    $(json_kv_str "2.7_Main_storyboard_nib_hashes_a" "$ms_nibs_a"),
    $(json_kv_str "2.7_Main_storyboard_nib_hashes_b" "$ms_nibs_b"),
    $(json_kv_str "2.8_AssetManifest_hash_a" "$am_hash_a"),
    $(json_kv_str "2.8_AssetManifest_hash_b" "$am_hash_b"),
    $(json_kv_bool "2.8_identical" "$([[ "$am_hash_a" == "$am_hash_b" && "$am_hash_a" != "MISSING" ]] && echo true || echo false)"),
    $(json_kv_num "2.9_AssetManifest_path_overlap" "$am_overlap"),
    $(json_kv_num "2.9_AssetManifest_count_a" "$am_count_a"),
    $(json_kv_num "2.9_AssetManifest_count_b" "$am_count_b"),
    $(json_kv_str "2.10_Font_hashes_a" "$fonts_hash_a"),
    $(json_kv_str "2.10_Font_hashes_b" "$fonts_hash_b"),
    $(json_kv_str "2.11_Font_names_a" "$fonts_a"),
    $(json_kv_str "2.11_Font_names_b" "$fonts_b"),
    $(json_kv_num "2.14_Image_count_a" "$img_count_a"),
    $(json_kv_num "2.14_Image_count_b" "$img_count_b")
DIM2
}

# ─── Dimension 3: Code / Binary ───
build_dim3() {
    local dart_hash_a="MISSING"; local dart_hash_b="MISSING"; local dart_size_a=0; local dart_size_b=0
    local dart_path="$APP_A/Frameworks/App.framework/App"
    if [[ -f "$dart_path" ]]; then dart_hash_a=$(md5_of "$dart_path"); dart_size_a=$(file_size "$dart_path"); fi
    dart_path="$APP_B/Frameworks/App.framework/App"
    if [[ -f "$dart_path" ]]; then dart_hash_b=$(md5_of "$dart_path"); dart_size_b=$(file_size "$dart_path"); fi

    # __TEXT segment size via otool (use segment filesize, not section size)
    local text_a=0; local text_b=0
    if [[ "$IS_FLUTTER" == "true" && -f "$APP_A/Frameworks/App.framework/App" ]]; then
        text_a=$(otool -l "$APP_A/Frameworks/App.framework/App" 2>/dev/null | awk '
        /segname __TEXT/ {found=1; next}
        found && /filesize/ {gsub(/.*filesize /,""); print; found=0; exit}
        ')
        text_a=${text_a:-0}
        text_b=$(otool -l "$APP_B/Frameworks/App.framework/App" 2>/dev/null | awk '
        /segname __TEXT/ {found=1; next}
        found && /filesize/ {gsub(/.*filesize /,""); print; found=0; exit}
        ')
        text_b=${text_b:-0}
    fi

    # Flutter engine hash
    local fe_hash_a="MISSING"; local fe_hash_b="MISSING"
    if [[ -f "$APP_A/Frameworks/Flutter.framework/Flutter" ]]; then fe_hash_a=$(md5_of "$APP_A/Frameworks/Flutter.framework/Flutter"); fi
    if [[ -f "$APP_B/Frameworks/Flutter.framework/Flutter" ]]; then fe_hash_b=$(md5_of "$APP_B/Frameworks/Flutter.framework/Flutter"); fi

    # Framework binary hash overlap
    local fw_hashes_a="{}"; local fw_hashes_b="{}"; local fw_overlap=1.0; local fw_list_a="[]"; local fw_list_b="[]"
    fw_hashes_a=$(python3 -c "
import os,json,hashlib
base='$APP_A/Frameworks'
result={}
if os.path.isdir(base):
    for fw in os.listdir(base):
        fw_dir=os.path.join(base,fw)
        if os.path.isdir(fw_dir) and fw.endswith('.framework'):
            bin_name=fw[:-10]
            bin_path=os.path.join(fw_dir,bin_name)
            if os.path.isfile(bin_path):
                with open(bin_path,'rb') as f:
                    result[fw]=hashlib.md5(f.read()).hexdigest()
print(json.dumps(result))
" 2>/dev/null || echo "{}")
    fw_hashes_b=$(python3 -c "
import os,json,hashlib
base='$APP_B/Frameworks'
result={}
if os.path.isdir(base):
    for fw in os.listdir(base):
        fw_dir=os.path.join(base,fw)
        if os.path.isdir(fw_dir) and fw.endswith('.framework'):
            bin_name=fw[:-10]
            bin_path=os.path.join(fw_dir,bin_name)
            if os.path.isfile(bin_path):
                with open(bin_path,'rb') as f:
                    result[fw]=hashlib.md5(f.read()).hexdigest()
print(json.dumps(result))
" 2>/dev/null || echo "{}")
    fw_list_a=$(python3 -c "import json; print(json.dumps(sorted(json.loads('''$fw_hashes_a''').keys())))" 2>/dev/null || echo "[]")
    fw_list_b=$(python3 -c "import json; print(json.dumps(sorted(json.loads('''$fw_hashes_b''').keys())))" 2>/dev/null || echo "[]")
    fw_overlap=$(python3 -c "
import json
ha=json.loads('''$fw_hashes_a''')
hb=json.loads('''$fw_hashes_b''')
all_keys=set(list(ha.keys())+list(hb.keys()))
if not all_keys: print(1.0)
else:
    match=sum(1 for k in all_keys if k in ha and k in hb and ha[k]==hb[k])
    print(round(match/len(all_keys),4))
" 2>/dev/null || echo 1.0)

    # Snapshots
    local iso_a=0; local iso_b=0; local vm_a=0; local vm_b=0; local kernel_a=0; local kernel_b=0
    iso_a=$(file_size "$APP_A/Frameworks/App.framework/isolate_snapshot_data" 2>/dev/null || echo 0)
    iso_b=$(file_size "$APP_B/Frameworks/App.framework/isolate_snapshot_data" 2>/dev/null || echo 0)
    vm_a=$(file_size "$APP_A/Frameworks/App.framework/vm_snapshot_data" 2>/dev/null || echo 0)
    vm_b=$(file_size "$APP_B/Frameworks/App.framework/vm_snapshot_data" 2>/dev/null || echo 0)
    kernel_a=$(file_size "$APP_A/Frameworks/App.framework/kernel_blob.bin" 2>/dev/null || echo 0)
    kernel_b=$(file_size "$APP_B/Frameworks/App.framework/kernel_blob.bin" 2>/dev/null || echo 0)

    # Export symbol overlap (full mode only)
    local sym_overlap="null"; local sym_count_a=0; local sym_count_b=0
    if [[ "$MODE" == "full" && "$IS_FLUTTER" == "true" && -f "$APP_A/Frameworks/App.framework/App" ]]; then
        local syms_a=$(nm -gU "$APP_A/Frameworks/App.framework/App" 2>/dev/null | awk '{print $3}' | grep -v '^$' | sort -u)
        local syms_b=$(nm -gU "$APP_B/Frameworks/App.framework/App" 2>/dev/null | awk '{print $3}' | grep -v '^$' | sort -u)
        sym_count_a=$(echo "$syms_a" | grep -c . 2>/dev/null || echo 0)
        sym_count_b=$(echo "$syms_b" | grep -c . 2>/dev/null || echo 0)
        if [[ "$sym_count_a" -gt 0 && "$sym_count_b" -gt 0 ]]; then
            sym_overlap=$(comm -12 <(echo "$syms_a") <(echo "$syms_b") | wc -l | tr -d ' ')
            local sym_union=$(comm <(echo "$syms_a") <(echo "$syms_b") | grep -c .)
            sym_overlap=$(python3 -c "print(round($sym_overlap/$sym_union,4))" 2>/dev/null || echo "null")
        fi
    fi

    # Linked frameworks (full mode)
    local linked_a="[]"; local linked_b="[]"
    if [[ "$MODE" == "full" ]]; then
        linked_a=$(otool -L "$APP_A/$BUNDLE_A" 2>/dev/null | awk '/\t/ {print $1}' | sed 's/(.*//' | sort -u | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")
        linked_b=$(otool -L "$APP_B/$BUNDLE_B" 2>/dev/null | awk '/\t/ {print $1}' | sed 's/(.*//' | sort -u | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")
    fi

    # ObjC class list (full mode)
    local objc_overlap="null"
    if [[ "$MODE" == "full" && -f "$APP_A/$BUNDLE_A" ]]; then
        local cls_a=$(nm -g "$APP_A/$BUNDLE_A" 2>/dev/null | grep -E 'OBJC_CLASS_\$_|_OBJC_METACLASS_\$_' | sed 's/.*_//' | sort -u)
        local cls_b=$(nm -g "$APP_B/$BUNDLE_B" 2>/dev/null | grep -E 'OBJC_CLASS_\$_|_OBJC_METACLASS_\$_' | sed 's/.*_//' | sort -u)
        local cc_a=$(echo "$cls_a" | grep -c . 2>/dev/null || echo 0)
        local cc_b=$(echo "$cls_b" | grep -c . 2>/dev/null || echo 0)
        if [[ "$cc_a" -gt 0 && "$cc_b" -gt 0 ]]; then
            local overlap_count=$(comm -12 <(echo "$cls_a") <(echo "$cls_b") | grep -c . 2>/dev/null || echo 0)
            local union_count=$(printf '%s\n%s\n' "$cls_a" "$cls_b" | sort -u | grep -c . 2>/dev/null || echo 1)
            objc_overlap=$(python3 -c "print(round($overlap_count/$union_count,4))" 2>/dev/null || echo "null")
        fi
    fi

    # Build flags
    local flags_a=""; local flags_b=""
    if [[ -f "$APP_A/$BUNDLE_A" ]]; then
        flags_a=$(otool -hv "$APP_A/$BUNDLE_A" 2>/dev/null | head -5 | python3 -c "import sys,json; print(json.dumps(sys.stdin.read().strip()))" 2>/dev/null || echo '""')
    fi
    if [[ -f "$APP_B/$BUNDLE_B" ]]; then
        flags_b=$(otool -hv "$APP_B/$BUNDLE_B" 2>/dev/null | head -5 | python3 -c "import sys,json; print(json.dumps(sys.stdin.read().strip()))" 2>/dev/null || echo '""')
    fi

    cat <<DIM3
    $(json_kv_str "3.1_DartAOT_hash_a" "$dart_hash_a"),
    $(json_kv_str "3.1_DartAOT_hash_b" "$dart_hash_b"),
    $(json_kv_num "3.1_DartAOT_size_a" "$dart_size_a"),
    $(json_kv_num "3.1_DartAOT_size_b" "$dart_size_b"),
    $(json_kv_bool "3.1_identical" "$([[ "$dart_hash_a" == "$dart_hash_b" && "$dart_hash_a" != "MISSING" ]] && echo true || echo false)"),
    $(json_kv_num "3.2_TEXT_section_size_a" "$text_a"),
    $(json_kv_num "3.2_TEXT_section_size_b" "$text_b"),
    $(json_kv_str "3.4_FlutterEngine_hash_a" "$fe_hash_a"),
    $(json_kv_str "3.4_FlutterEngine_hash_b" "$fe_hash_b"),
    $(json_kv_bool "3.4_identical" "$([[ "$fe_hash_a" == "$fe_hash_b" && "$fe_hash_a" != "MISSING" ]] && echo true || echo false)"),
    $(json_kv_num "3.5_Framework_hash_overlap" "$fw_overlap"),
    $(json_kv_str "3.6_Framework_list_a" "$fw_list_a"),
    $(json_kv_str "3.6_Framework_list_b" "$fw_list_b"),
    $(json_kv_num "3.8_isolate_snapshot_size_a" "$iso_a"),
    $(json_kv_num "3.8_isolate_snapshot_size_b" "$iso_b"),
    $(json_kv_num "3.9_vm_snapshot_size_a" "$vm_a"),
    $(json_kv_num "3.9_vm_snapshot_size_b" "$vm_b"),
    $(json_kv_num "3.10_kernel_blob_size_a" "$kernel_a"),
    $(json_kv_num "3.10_kernel_blob_size_b" "$kernel_b"),
    $(json_kv_str "3.11_symbol_overlap" "$sym_overlap"),
    $(json_kv_num "3.11_symbol_count_a" "$sym_count_a"),
    $(json_kv_num "3.11_symbol_count_b" "$sym_count_b"),
    $(json_kv_str "3.13_ObjC_class_overlap" "$objc_overlap"),
    $(json_kv_str "3.14_linked_frameworks_a" "$linked_a"),
    $(json_kv_str "3.14_linked_frameworks_b" "$linked_b"),
    $(json_kv_str "3.15_build_flags_a" "$flags_a"),
    $(json_kv_str "3.15_build_flags_b" "$flags_b")
DIM3
}

# ─── Dimension 4: Resources ───
build_dim4() {
    # Hash overlap using FILES_DATA
    local hash_overlap=$(python3 -c "
import sys
data=open('$FILES_DATA').read().strip().split('\n')
fa={}; fb={}
skip = ['/App', '/Flutter', '.framework', 'AssetManifest.', 'FontManifest.',
    'NativeAssetsManifest.', 'NOTICES.Z', '/fonts/MaterialIcons',
    '/packages/', '/shaders/', '.DS_Store', 'embedded.mobileprovision',
    'PkgInfo', 'CodeResources', '_CodeSignature']
for line in data:
    if not line: continue
    parts=line.split('\t')
    if len(parts)<4: continue
    prefix,rel,sz,md5h=parts[0],parts[2],parts[3],parts[4] if len(parts)>4 else parts[3]
    if any(p in rel for p in skip): continue
    if prefix=='A': fa[rel]=md5h
    elif prefix=='B': fb[rel]=md5h
all_files=set(list(fa.keys())+list(fb.keys()))
if not all_files: print(1.0)
else:
    match=sum(1 for f in all_files if f in fa and f in fb and fa[f]==fb[f])
    print(round(match/len(all_files),4))
" 2>/dev/null || echo 1.0)

    # File count
    local fc_a=$(grep '^A\t' "$FILES_DATA" | grep -c . 2>/dev/null || echo 0)
    local fc_b=$(grep '^B\t' "$FILES_DATA" | grep -c . 2>/dev/null || echo 0)

    # Directory tree diff
    local dirs_a=$(find "$APP_A" -type d | sed "s|$APP_A/||" | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")
    local dirs_b=$(find "$APP_B" -type d | sed "s|$APP_B/||" | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")

    # flutter_assets hash overlap — exclude system files
    local fa_overlap=1.0
    if [[ "$IS_FLUTTER" == "true" ]]; then
        fa_overlap=$(python3 -c "
data=open('$FILES_DATA').read().strip().split('\n')
fa={}; fb={}
skip_patterns = ['AssetManifest.bin','AssetManifest.json','FontManifest.json',
    'NativeAssetsManifest.json','NOTICES.Z','fonts/MaterialIcons','packages/',
    'shaders/','.DS_Store']
for line in data:
    if not line or 'flutter_assets' not in line: continue
    parts=line.split('\t')
    if len(parts)<4: continue
    prefix,rel,sz,md5h=parts[0],parts[2],parts[3],parts[4] if len(parts)>4 else parts[3]
    if any(p in rel for p in skip_patterns): continue
    if prefix=='A': fa[rel]=md5h
    elif prefix=='B': fb[rel]=md5h
all_files=set(list(fa.keys())+list(fb.keys()))
if not all_files: print(1.0)
else:
    match=sum(1 for f in all_files if f in fa and f in fb and fa[f]==fb[f])
    print(round(match/len(all_files),4))
" 2>/dev/null || echo 1.0)
    fi

    # lproj
    local lproj_a=$(find "$APP_A" -name '*.lproj' -type d -exec basename {} \; | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")
    local lproj_b=$(find "$APP_B" -name '*.lproj' -type d -exec basename {} \; | sort | python3 -c "import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" 2>/dev/null || echo "[]")

    # lproj .strings file content hashes (keyed by "lproj/filename" → md5)
    local lproj_strings_a="{}"; local lproj_strings_b="{}"; local lproj_strings_overlap=1.0
    if [[ "$MODE" == "full" ]]; then
        lproj_strings_a=$(python3 -c "
import os,json,hashlib,subprocess
base='$APP_A'
result={}
for root,dirs,files in os.walk(base):
    for d in dirs:
        if d.endswith('.lproj'):
            lproj_dir=os.path.join(root,d)
            for f in os.listdir(lproj_dir):
                if f.endswith('.strings'):
                    fp=os.path.join(lproj_dir,f)
                    key=f'{d}/{f}'
                    try:
                        raw=subprocess.check_output(['plutil','-convert','json','-o','-',fp])
                        result[key]=hashlib.md5(raw).hexdigest()
                    except: pass
print(json.dumps(result))
" 2>/dev/null || echo "{}")
        lproj_strings_b=$(python3 -c "
import os,json,hashlib,subprocess
base='$APP_B'
result={}
for root,dirs,files in os.walk(base):
    for d in dirs:
        if d.endswith('.lproj'):
            lproj_dir=os.path.join(root,d)
            for f in os.listdir(lproj_dir):
                if f.endswith('.strings'):
                    fp=os.path.join(lproj_dir,f)
                    key=f'{d}/{f}'
                    try:
                        raw=subprocess.check_output(['plutil','-convert','json','-o','-',fp])
                        result[key]=hashlib.md5(raw).hexdigest()
                    except: pass
print(json.dumps(result))
" 2>/dev/null || echo "{}")
        # compute overlap
        lproj_strings_overlap=$(python3 -c "
import json
a=json.loads('''$lproj_strings_a''')
b=json.loads('''$lproj_strings_b''')
all_keys=set(list(a.keys())+list(b.keys()))
if not all_keys: print(1.0)
else:
    match=sum(1 for k in all_keys if k in a and k in b and a[k]==b[k])
    print(round(match/len(all_keys),4))
" 2>/dev/null || echo 1.0)
    fi

    # PkgInfo
    local pkginfo_hash_a="MISSING"; local pkginfo_hash_b="MISSING"
    if [[ -f "$APP_A/PkgInfo" ]]; then pkginfo_hash_a=$(md5_of "$APP_A/PkgInfo"); fi
    if [[ -f "$APP_B/PkgInfo" ]]; then pkginfo_hash_b=$(md5_of "$APP_B/PkgInfo"); fi

    # File extension distribution
    local ext_dist_a=$(grep '^A\t' "$FILES_DATA" | awk -F'\t' '{print $2}' | sed 's/.*\.//' | sort | uniq -c | python3 -c "
import sys,json
d={}
for l in sys.stdin:
    parts=l.strip().split()
    if len(parts)>=2: d[parts[1]]=int(parts[0])
print(json.dumps(d))
" 2>/dev/null || echo "{}")
    local ext_dist_b=$(grep '^B\t' "$FILES_DATA" | awk -F'\t' '{print $2}' | sed 's/.*\.//' | sort | uniq -c | python3 -c "
import sys,json
d={}
for l in sys.stdin:
    parts=l.strip().split()
    if len(parts)>=2: d[parts[1]]=int(parts[0])
print(json.dumps(d))
" 2>/dev/null || echo "{}")

    # Top 20 file size deltas
    local top20=$(python3 -c "
data=open('$FILES_DATA').read().strip().split('\n')
files={}
for line in data:
    if not line: continue
    parts=line.split('\t')
    if len(parts)<4: continue
    prefix,rel,sz,md5h=parts[0],parts[2],parts[3],parts[4] if len(parts)>4 else parts[3]
    if rel not in files: files[rel]={}
    files[rel][prefix]=int(sz)
deltas=[]
for rel, sizes in files.items():
    sa=sizes.get('A',0)
    sb=sizes.get('B',0)
    deltas.append((abs(sa-sb), rel, sa, sb, sa-sb))
deltas.sort(reverse=True)
top=[{'path':d[1],'size_a':d[2],'size_b':d[3],'delta':d[4]} for d in deltas[:20]]
print(json.dumps(top))
" 2>/dev/null || echo "[]")

    cat <<DIM4
    $(json_kv_num "4.1_file_hash_overlap" "$hash_overlap"),
    $(json_kv_num "4.2_file_count_a" "$fc_a"),
    $(json_kv_num "4.2_file_count_b" "$fc_b"),
    $(json_kv_str "4.3_dir_tree_a" "$dirs_a"),
    $(json_kv_str "4.3_dir_tree_b" "$dirs_b"),
    $(json_kv_num "4.4_flutter_assets_hash_overlap" "$fa_overlap"),
    $(json_kv_str "4.6_lproj_a" "$lproj_a"),
    $(json_kv_str "4.6_lproj_b" "$lproj_b"),
    $(json_kv_str "4.7_lproj_strings_a" "$lproj_strings_a"),
    $(json_kv_str "4.7_lproj_strings_b" "$lproj_strings_b"),
    $(json_kv_num "4.7_lproj_strings_overlap" "$lproj_strings_overlap"),
    $(json_kv_str "4.8_PkgInfo_hash_a" "$pkginfo_hash_a"),
    $(json_kv_str "4.8_PkgInfo_hash_b" "$pkginfo_hash_b"),
    $(json_kv_str "4.9_ext_dist_a" "$ext_dist_a"),
    $(json_kv_str "4.9_ext_dist_b" "$ext_dist_b"),
    $(json_kv_str "top_20_deltas" "$top20")
DIM4
}

# ─── Dimension 5: Function / Logic ───
build_dim5() {
    local plist_a="$PLIST_A"
    local plist_b="$PLIST_B"

    # Permissions
    local perms_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(sorted([k+': '+str(d[k]) for k in d if 'UsageDescription' in k])))" 2>/dev/null || echo "[]")
    local perms_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(sorted([k+': '+str(d[k]) for k in d if 'UsageDescription' in k])))" 2>/dev/null || echo "[]")
    local perms_count_a=$(echo "$perms_a" | python3 -c "import sys,json; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
    local perms_count_b=$(echo "$perms_b" | python3 -c "import sys,json; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)

    # URL schemes
    local urls_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('CFBundleURLTypes',[])))" 2>/dev/null || echo "[]")
    local urls_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('CFBundleURLTypes',[])))" 2>/dev/null || echo "[]")

    # Background modes
    local bg_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('UIBackgroundModes',[])))" 2>/dev/null || echo "[]")
    local bg_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('UIBackgroundModes',[])))" 2>/dev/null || echo "[]")

    # Device capabilities
    local dev_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('UIRequiredDeviceCapabilities',[])))" 2>/dev/null || echo "[]")
    local dev_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('UIRequiredDeviceCapabilities',[])))" 2>/dev/null || echo "[]")

    # Device family
    local fam_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('UIDeviceFamily',[])))" 2>/dev/null || echo "[]")
    local fam_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('UIDeviceFamily',[])))" 2>/dev/null || echo "[]")

    # Queries schemes
    local qschemes_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('LSApplicationQueriesSchemes',[])))" 2>/dev/null || echo "[]")
    local qschemes_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('LSApplicationQueriesSchemes',[])))" 2>/dev/null || echo "[]")

    # ATS
    local ats_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('NSAppTransportSecurity',{})))" 2>/dev/null || echo "{}")
    local ats_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(d.get('NSAppTransportSecurity',{})))" 2>/dev/null || echo "{}")

    # Encryption
    local enc_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('ITSAppUsesNonExemptEncryption',''))" 2>/dev/null || echo "")
    local enc_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('ITSAppUsesNonExemptEncryption',''))" 2>/dev/null || echo "")

    cat <<DIM5
    $(json_kv_str "5.1_permissions_a" "$perms_a"),
    $(json_kv_str "5.1_permissions_b" "$perms_b"),
    $(json_kv_num "5.2_permission_count_a" "$perms_count_a"),
    $(json_kv_num "5.2_permission_count_b" "$perms_count_b"),
    $(json_kv_str "5.3_URL_schemes_a" "$urls_a"),
    $(json_kv_str "5.3_URL_schemes_b" "$urls_b"),
    $(json_kv_str "5.5_background_modes_a" "$bg_a"),
    $(json_kv_str "5.5_background_modes_b" "$bg_b"),
    $(json_kv_str "5.6_device_capabilities_a" "$dev_a"),
    $(json_kv_str "5.6_device_capabilities_b" "$dev_b"),
    $(json_kv_str "5.7_encryption_a" "$enc_a"),
    $(json_kv_str "5.7_encryption_b" "$enc_b"),
    $(json_kv_str "5.8_query_schemes_a" "$qschemes_a"),
    $(json_kv_str "5.8_query_schemes_b" "$qschemes_b"),
    $(json_kv_str "5.9_ATS_a" "$ats_a"),
    $(json_kv_str "5.9_ATS_b" "$ats_b"),
    $(json_kv_str "5.10_device_family_a" "$fam_a"),
    $(json_kv_str "5.10_device_family_b" "$fam_b")
DIM5
}

# ─── Dimension 6: Signature / Config ───
build_dim6() {
    if [[ "$SKIP_SIGNATURE" == "true" ]]; then
        cat <<DIM6
    $(json_kv_bool "6_skipped" true)
DIM6
        return
    fi

    local cs_a=$(codesign -dv "$APP_A" 2>&1 || echo "")
    local cs_b=$(codesign -dv "$APP_B" 2>&1 || echo "")

    local team_a=$(echo "$cs_a" | grep "TeamIdentifier" | sed 's/TeamIdentifier=//' || echo "")
    local team_b=$(echo "$cs_b" | grep "TeamIdentifier" | sed 's/TeamIdentifier=//' || echo "")
    local sigtype_a=$(echo "$cs_a" | grep -oE 'adhoc|development|distribution|app-store' || echo "unknown")
    local sigtype_b=$(echo "$cs_b" | grep -oE 'adhoc|development|distribution|app-store' || echo "unknown")
    local cdhash_a=$(echo "$cs_a" | grep "CDHash=" | sed 's/CDHash=//' || echo "")
    local cdhash_b=$(echo "$cs_b" | grep "CDHash=" | sed 's/CDHash=//' || echo "")
    local sealed_a=$(echo "$cs_a" | grep "sealed resources" | grep -oE '[0-9]+' | head -1 || echo "0")
    local sealed_b=$(echo "$cs_b" | grep "sealed resources" | grep -oE '[0-9]+' | head -1 || echo "0")

    # Entitlements
    local ent_a="{}"; local ent_b="{}"
    ent_a=$(codesign -d --entitlements - "$APP_A" 2>/dev/null | plutil -convert json -o - - 2>/dev/null || echo "{}")
    ent_b=$(codesign -d --entitlements - "$APP_B" 2>/dev/null | plutil -convert json -o - - 2>/dev/null || echo "{}")
    local ent_overlap=$(python3 -c "
import json
ea=json.loads('''$ent_a''')
eb=json.loads('''$ent_b''')
all_keys=set(list(ea.keys())+list(eb.keys()))
if not all_keys: print(1.0)
else:
    match=sum(1 for k in all_keys if k in ea and k in eb and ea[k]==eb[k])
    print(round(match/len(all_keys),4))
" 2>/dev/null || echo 1.0)

    # Profile info — use security cms to decode PKCS#7 signed plist
    local prof_name_a=""; local prof_name_b=""; local prof_exp_a=""; local prof_exp_b=""
    if [[ -f "$APP_A/embedded.mobileprovision" ]]; then
        local mp_json_a=$(security cms -D -i "$APP_A/embedded.mobileprovision" 2>/dev/null | plutil -convert json -o - - 2>/dev/null || echo "{}")
        prof_name_a=$(echo "$mp_json_a" | python3 -c "import sys,json; print(json.load(sys.stdin).get('Name',''))" 2>/dev/null || echo "")
        prof_exp_a=$(echo "$mp_json_a" | python3 -c "import sys,json; print(json.load(sys.stdin).get('ExpirationDate',''))" 2>/dev/null || echo "")
    fi
    if [[ -f "$APP_B/embedded.mobileprovision" ]]; then
        local mp_json_b=$(security cms -D -i "$APP_B/embedded.mobileprovision" 2>/dev/null | plutil -convert json -o - - 2>/dev/null || echo "{}")
        prof_name_b=$(echo "$mp_json_b" | python3 -c "import sys,json; print(json.load(sys.stdin).get('Name',''))" 2>/dev/null || echo "")
        prof_exp_b=$(echo "$mp_json_b" | python3 -c "import sys,json; print(json.load(sys.stdin).get('ExpirationDate',''))" 2>/dev/null || echo "")
    fi

    # Build info from plist (cached)
    local plist_a="$PLIST_A"
    local plist_b="$PLIST_B"
    local build_os_a=$(echo "$plist_a" | python3 -c "import sys,json; print(json.load(sys.stdin).get('BuildMachineOSBuild',''))" 2>/dev/null || echo "")
    local build_os_b=$(echo "$plist_b" | python3 -c "import sys,json; print(json.load(sys.stdin).get('BuildMachineOSBuild',''))" 2>/dev/null || echo "")
    local compiler_a=$(echo "$plist_a" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('DTCompiler','') + ' ' + d.get('DTSDKName',''))" 2>/dev/null || echo "")
    local compiler_b=$(echo "$plist_b" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('DTCompiler','') + ' ' + d.get('DTSDKName',''))" 2>/dev/null || echo "")

    local signer_a=$(echo "$cs_a" | grep "Authority=" | head -1 | sed 's/Authority=//' || echo "")

    cat <<DIM6
    $(json_kv_bool "6_skipped" false),
    $(json_kv_str "6.1_TeamID_a" "$team_a"),
    $(json_kv_str "6.1_TeamID_b" "$team_b"),
    $(json_kv_str "6.2_Signer_a" "$signer_a"),
    $(json_kv_str "6.2_SigningType_a" "$sigtype_a"),
    $(json_kv_str "6.2_SigningType_b" "$sigtype_b"),
    $(json_kv_str "6.3_ProfileName_a" "$prof_name_a"),
    $(json_kv_str "6.3_ProfileName_b" "$prof_name_b"),
    $(json_kv_str "6.4_ProfileExpiration_a" "$prof_exp_a"),
    $(json_kv_str "6.4_ProfileExpiration_b" "$prof_exp_b"),
    $(json_kv_num "6.5_Entitlements_overlap" "$ent_overlap"),
    $(json_kv_str "6.7_CDHash_a" "$cdhash_a"),
    $(json_kv_str "6.7_CDHash_b" "$cdhash_b"),
    $(json_kv_str "6.9_BuildMachineOS_a" "$build_os_a"),
    $(json_kv_str "6.9_BuildMachineOS_b" "$build_os_b"),
    $(json_kv_str "6.10_Compiler_a" "$compiler_a"),
    $(json_kv_str "6.10_Compiler_b" "$compiler_b"),
    $(json_kv_num "6.11_SealedResources_a" "$sealed_a"),
    $(json_kv_num "6.11_SealedResources_b" "$sealed_b")
DIM6
}

# ─── Assemble JSON ───
echo "🔬 Dimension 1/6: Metadata..." >&2
D1=$(build_dim1)
echo "🎨 Dimension 2/6: UI/Visual..." >&2
D2=$(build_dim2)
echo "⚙️  Dimension 3/6: Code/Binary..." >&2
D3=$(build_dim3)
echo "📄 Dimension 4/6: Resources..." >&2
D4=$(build_dim4)
echo "🔧 Dimension 5/6: Function..." >&2
D5=$(build_dim5)
echo "🔏 Dimension 6/6: Signature..." >&2
D6=$(build_dim6)

cat <<EOF
{
  "ipa_a": {
    "path": $(json_str "$IPA_A"),
    "size": $SIZE_A,
    "sha256": "$SHA256_A",
    "bundle_name": "$BUNDLE_A"
  },
  "ipa_b": {
    "path": $(json_str "$IPA_B"),
    "size": $SIZE_B,
    "sha256": "$SHA256_B",
    "bundle_name": "$BUNDLE_B"
  },
  "meta": {
    "mode": "$MODE",
    "skip_signature": $SKIP_SIGNATURE,
    "is_flutter": $IS_FLUTTER,
    "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  },
  "dim1_metadata": {
$D1
  },
  "dim2_visual": {
$D2
  },
  "dim3_binary": {
$D3
  },
  "dim4_resources": {
$D4
  },
  "dim5_function": {
$D5
  },
  "dim6_signature": {
$D6
  }
}
EOF

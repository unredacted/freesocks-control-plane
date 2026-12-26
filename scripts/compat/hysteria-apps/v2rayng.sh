#!/usr/bin/env bash
# v2rayNG on an Android emulator against a Hysteria target
# (docs/client-compatibility.md § "Hysteria in real apps"; the target is
# common.sh's target.env). Runs inside reactivecircus/android-emulator-runner,
# with adb on PATH and one emulator.
#
#   v2rayng.sh <apk>
#
# The app takes each raw config through its own importer
# (`v2rayng://install-sub`, which adds the subscription and fetches it), the
# `· UDP` entry is chosen and started from the app's own screen, and every
# check is a request through the app's own listener (forwarded to the runner).
# Results: test-results/compat/hysteria-apps/v2rayng/result.json (booleans
# only). Screens and the app's log are kept for the fixture only: on beta they
# show the node's name and address.
set -uo pipefail
APK=${1:?apk}
PKG=com.v2ray.ang
OUT=test-results/compat/hysteria-apps/v2rayng
DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=common.sh
. "$DIR/common.sh"
mkdir -p "$OUT"
UI="$HY_WORK/ui.xml"
step=0

dump() { # the screen's elements, for finding things on it
  adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1 && adb pull /sdcard/ui.xml "$UI" >/dev/null 2>&1
}
snap() {
  dump
  [ "$HY_KIND" = fixture ] || return 0
  step=$((step + 1))
  local name
  name=$(printf '%02d-%s' "$step" "$1")
  adb exec-out screencap -p >"$OUT/$name.png" 2>/dev/null || true
  cp "$UI" "$OUT/$name.xml" 2>/dev/null || true
}
tap_at() { # shellcheck disable=SC2086
  adb shell input tap $1
}
find_text() { python3 "$DIR/ui.py" "$UI" text "$1"; }
tap_text() { local at; at=$(find_text "$1") && tap_at "$at"; }
tap_id() { local at; at=$(python3 "$DIR/ui.py" "$UI" id "$1") && tap_at "$at"; }
scroll_down() { adb shell input swipe 160 450 160 200 300; sleep 1; }
scroll_top() { for _ in 1 2 3 4 5 6; do adb shell input swipe 160 200 160 500 150; done; sleep 1; }
launch() {
  adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
  sleep 5
}
stop_app() {
  adb shell am force-stop "$PKG"
  sleep 2
}
# import_sub <url>: through the app's own scheme. The scheme screen closes at
# once and the fetch ends in the background, after the list on screen was
# loaded: the app is opened again.
import_sub() {
  local q
  q=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$1")
  adb shell am start -a android.intent.action.VIEW -p "$PKG" -d "'v2rayng://install-sub?url=$q'" >/dev/null 2>&1
  sleep 12
  stop_app
  launch
}
# sub_tab: the list of the imported subscription (the app opens on its own
# `Default` group, which holds nothing here).
sub_tab() {
  dump
  tap_text '^import sub' || { echo 'no tab for the imported subscription'; return 1; }
  sleep 1
}
# names_on_screen <file>: every entry name in the list, scrolled top to bottom.
names_on_screen() {
  : >"$1"
  sub_tab
  scroll_top
  for _ in 1 2 3 4 5 6; do
    dump
    python3 "$DIR/ui.py" "$UI" texts >>"$1"
    scroll_down
  done
  scroll_top
}
# start_udp: the `· UDP` entry selected and started from the app's screen.
start_udp() {
  sub_tab || return 1
  scroll_top
  snap list
  local i
  for i in 1 2 3 4 5 6; do
    tap_text '· UDP$' && break
    ((i == 6)) && { echo 'no · UDP entry on screen'; return 1; }
    scroll_down
    dump
  done
  sleep 1
  snap selected
  # A Compose screen: the button has its label, not a resource id.
  dump
  tap_text '^Start service$' || { echo 'no start button'; return 1; }
  # The app's own listener, forwarded to the runner, up: a refusal below is
  # then the app's, not an app that never started.
  local end=$((SECONDS + 30))
  until bash -c 'exec 3<>/dev/tcp/127.0.0.1/10808' 2>/dev/null; do
    ((SECONDS > end)) && { echo 'the app never listened'; snap not-listening; return 1; }
    sleep 2
  done
  sleep 4
  snap started
}
# fresh: the app with no data, as installed (each raw config on its own, so a
# `· UDP` entry on screen is always the one just imported).
fresh() {
  adb shell pm clear "$PKG" >/dev/null
  adb shell appops set "$PKG" ACTIVATE_VPN allow
  adb shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS 2>/dev/null || true
}
# delete_entries: every entry of the imported subscription deleted from the
# app's list (More options > Delete configs, which removes what the group
# shows, the selected `· UDP` entry included; a row's own Delete refuses the
# selected entry, and a Hysteria key carries no other). Only the app's
# updater, fetching and parsing the raw config again, brings them back.
delete_entries() {
  sub_tab || return 1
  dump
  tap_text '^More options$' || { echo 'no More options'; return 1; }
  sleep 1
  dump
  tap_text '^Delete configs$' || { echo 'no Delete configs in the menu'; return 1; }
  sleep 2
  dump
  snap confirm-delete
  # The confirmation's own button.
  local at
  at=$(python3 "$DIR/ui.py" "$UI" label '^Delete$') || { echo 'no Delete confirmation'; return 1; }
  tap_at "$at"
  sleep 3
  local left="$HY_WORK/app-names-deleted.txt"
  names_on_screen "$left"
  ! grep -q '· UDP$' "$left" || { echo 'the · UDP entry is still listed'; return 1; }
}
# no_error_dialogs: Android's own "<app> isn't responding" and "keeps stopping"
# dialogs, off. A slow runner's launcher can hang while the emulator starts, and
# its dialog covers v2rayNG's screen, so nothing on it is found. The setting
# stops new ones only: one already up is closed. An app that hangs is then
# killed instead, v2rayNG included, so its checks still fail.
no_error_dialogs() {
  adb shell settings put global hide_error_dialogs 1
  for _ in 1 2 3 4 5; do
    # No dump (a hung app can hold it up): tried again.
    if dump && ! tap_id android:id/aerr_close; then return 0; fi
    sleep 2
  done
  echo 'an Android error dialog may still be on screen'
}
# dns_on_device (beta): the device itself looks a fresh name up and fetches it
# (toybox nc, inside the VPN the app runs), and the name was looked up by a
# resolver that is not the runner's own.
dns_on_device() {
  local i n r
  for i in 1 2 3; do
    n=$(dns_name)
    r=$(adb shell "printf 'GET /json HTTP/1.0\r\nHost: $n\r\nConnection: close\r\n\r\n' | nc -w 15 $n 80" |
      tr -d '\r' | sed -n '/^{/,$p' | resolver_of)
    not_own_resolver "$r" && return 0
    sleep 2
  done
  return 1
}
declare -A ok=([rawImport]=false [import]=false [connection]=false [udp]=false
  [refresh]=false [wrongPinRefused]=false [rogueRefused]=false [dns]=false)

no_error_dialogs
adb install -r "$APK" >/dev/null
fresh
adb forward tcp:10808 tcp:10808 >/dev/null
# The app's own log, kept for the fixture only (on beta
# it names the canary's URL).
LOGCAT="$HY_WORK/logcat.txt"
adb logcat -c
adb logcat -v time 'com.v2ray.ang:V' 'AndroidRuntime:E' '*:S' >"$LOGCAT" 2>&1 </dev/null &
launch
snap first-run

# The raw config through the app's importer: every entry, the `· UDP` one among them.
names="$HY_WORK/app-names.txt"
import_sub "$HY_GOOD_URL"
snap imported
names_on_screen "$names"
grep -q '· UDP$' "$names" && ok[rawImport]=true
has_all_names "$names" && ok[import]=true

before=$(carried node)
if start_udp && through_until 45 && carried_more "$before"; then
  ok[connection]=true
  [ "$HY_KIND" = beta ] && dns_on_device && ok[dns]=true
  # UDP to the node dropped: nothing gets through.
  drop_udp
  stop_app
  launch
  start_udp && never && ${ok[connection]} && ok[udp]=true
  allow_udp
fi
stop_app

# Refresh from the app's own menu: entries deleted in the app come back,
# so the update fetched and parsed the raw config, and every entry is there.
launch
if delete_entries; then
  snap deleted
  dump
  if tap_text '^More options$'; then
    sleep 1
    dump
    if tap_text '(?i)update subscription'; then
      sleep 15
      stop_app
      launch
      again="$HY_WORK/app-names-again.txt"
      names_on_screen "$again"
      grep -q '· UDP$' "$again" && has_all_names "$again" && ok[refresh]=true
    fi
  fi
fi
snap refreshed
stop_app

# One character of the pin changed: refused, and the node saw nothing for it.
fresh
launch
import_sub "$HY_WRONGPIN_URL"
before=$(carried node)
start_udp && never && [ "$(carried node)" -eq "$before" ] && ${ok[connection]} && ok[wrongPinRefused]=true
stop_app

# The node's pin at a rogue with another certificate: refused, and it got nothing.
fresh
launch
import_sub "$HY_ROGUE_URL"
refused=false
start_udp && never && [ "$(carried rogue)" -eq 0 ] && ${ok[connection]} && refused=true
stop_app
# The control: with the rogue's own pin the app gets through it, so the
# refusal above was the pin.
if $refused; then
  fresh
  launch
  import_sub "$HY_ROGUE_CONTROL_URL"
  start_udp && rogue_control && ok[rogueRefused]=true
  stop_app
fi
[ "$HY_KIND" = fixture ] && cp "$LOGCAT" "$OUT/logcat.txt"

version=$(adb shell dumpsys package "$PKG" | sed -n 's/.*versionName=\([^ ]*\).*/\1/p' | head -1 | tr -d '\r')
pairs=()
keys=(rawImport import connection udp refresh wrongPinRefused rogueRefused)
# The DNS check needs the open internet beyond the node: beta only.
[ "$HY_KIND" = beta ] && keys+=(dns)
for k in "${keys[@]}"; do pairs+=("$k=${ok[$k]}"); done
write_result "$OUT/result.json" v2rayNG "$version" "${pairs[@]}"

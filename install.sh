#!/bin/zsh
# Puts Swing in Applications. Run it by pasting the line from the download page into Terminal.
set -euo pipefail
[[ "$(uname -s)" == Darwin && "$(sysctl -n hw.optional.arm64 2>/dev/null)" == 1 ]] || { echo "Swing needs a Mac with an Apple chip (M1 or newer)."; exit 1; }
[[ "$(sw_vers -productVersion | cut -d. -f1)" -ge 14 ]] || { echo "Swing needs macOS 14 or newer."; exit 1; }
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
echo "Downloading Swing 1.0.1…"
curl -fL --retry 5 --progress-bar -o "$work/Swing.zip" "https://swing-mac.github.io/swing-app/Swing-1.0.1.zip"
echo "831d6b102778ae1e3f521b83224afb7fa695f0b7a85f8d74bb76701652131d36  $work/Swing.zip" | shasum -a 256 -c - >/dev/null || { echo "The download is damaged. Please run it again."; exit 1; }
ditto -x -k "$work/Swing.zip" "$work"
codesign --verify --deep --strict "$work/Swing.app"
pkill -x Swing || true
rm -rf /Applications/Swing.app
ditto "$work/Swing.app" /Applications/Swing.app
echo "Swing is in your Applications folder. Opening it now."
open /Applications/Swing.app

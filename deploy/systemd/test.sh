#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Installs the .deb on this computer, and tries it as a service of systemd. Only for a test machine:
# it removes everything at the end.
#   sh deploy/systemd/test.sh <folder with the .deb>
set -eu
fail() {
    sudo journalctl --unit rakitra-waf --no-pager --lines 40 >&2
    # Another program may use port 80 or 443.
    sudo ss --listening --tcp --numeric --processes >&2
    echo "FAIL: $1" >&2
    exit 1
}
[ ! -e /etc/rakitra-waf ] || { echo "Rakitra WAF is already installed here" >&2; exit 1; }

deb=$(find "$(cd "$1" && pwd)" -name '*.deb' | head -n 1)
started=$(date +%s)
sudo apt-get install -y -qq "$deb" >/dev/null
sudo systemctl enable --now rakitra-waf
i=0
until sudo rakitra-waf status; do
    i=$((i + 1))
    [ $i -lt 50 ] || fail "it does not start"
    sleep 0.2
done
[ "$(systemctl show --property User --value rakitra-waf)" = rakitra-waf ] || fail "it does not have its own user"

# It protects an application on port 80, without rights of root.
python3 -m http.server 3000 --bind 127.0.0.1 --directory "$(mktemp -d)" >/dev/null 2>&1 &
app=$!
sudo rakitra-waf app add shop --domain localhost --upstream 127.0.0.1:3000 --profile general --yes >/dev/null
sudo rakitra-waf app mode shop block --yes >/dev/null
status() { curl -s -o /dev/null -w '%{http_code}' "http://localhost/?$1"; }
i=0
until [ "$(status 'q=shoes')" = 200 ]; do
    i=$((i + 1))
    [ $i -lt 50 ] || fail "ordinary requests do not reach the application"
    sleep 0.2
done
[ "$(status 'file=../../etc/passwd')" = 403 ] || fail "an attack was not blocked"
echo "From the package to a blocked attack: $(($(date +%s) - started)) seconds"

# A new process after it was killed, and after a restart. Reloading keeps the process.
process() { systemctl show --property MainPID --value rakitra-waf; }
before=$(process)
sudo systemctl reload rakitra-waf
[ "$(process)" = "$before" ] || fail "a reload started a new process"
sudo kill -KILL "$before"
i=0
until sudo rakitra-waf status >/dev/null 2>&1; do
    i=$((i + 1))
    [ $i -lt 100 ] || fail "it does not come back after it was killed"
    sleep 0.2
done
[ "$(process)" != "$before" ] || fail "it was not killed"
[ "$(status 'file=../../etc/passwd')" = 403 ] || fail "an attack was not blocked after the start"

kill "$app"
sudo apt-get purge -y -qq rakitra-waf >/dev/null
[ ! -e /etc/rakitra-waf ] && [ ! -e /var/lib/rakitra-waf ] || fail "purge left data behind"
echo "PASSED"

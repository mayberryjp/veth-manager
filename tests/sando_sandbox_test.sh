#!/usr/bin/env bash
set -euo pipefail

[[ $# == 1 && -f "$1" ]] || { echo "Usage: sudo bash $0 FLOW_TEST_BINARY" >&2; exit 1; }
[[ $EUID == 0 ]] || { echo 'This test requires root and systemd' >&2; exit 1; }

# /run can be mounted noexec; the fixture includes the test executable.
fixture=$(mktemp -d /usr/local/lib/veth-manager-sando-test.XXXXXX)
state=$(mktemp -d /var/lib/veth-manager-sando-test.XXXXXX)
unit=${state##*/}
cleanup() {
    rm -f -- "$fixture/flow.test" "$fixture/firewall.yaml" "$fixture/manual.yaml" "$fixture/sando.yaml" "$state/sando.yaml"
    rmdir -- "$fixture" "$state"
}
trap cleanup EXIT

install -m 0755 "$1" "$fixture/flow.test"
# Substitute only the production state directory, leaving relative paths intact.
sed "s|/var/lib/veth-manager/|$state/|g" deploy/firewall.example.yaml > "$fixture/firewall.yaml"
install -m 0644 deploy/manual.example.yaml "$fixture/manual.yaml"
install -m 0644 deploy/sando.example.yaml "$fixture/sando.yaml"
install -m 0644 deploy/sando.example.yaml "$state/sando.yaml"

systemd-run --quiet --wait --pipe --collect --unit="$unit" \
    --property=ProtectSystem=strict \
    --property=ProtectHome=true \
    --property=PrivateTmp=true \
    --property="ReadOnlyPaths=$fixture" \
    --property="StateDirectory=$unit" \
    --property=StateDirectoryMode=0700 \
    --setenv=FLOW_INTEGRATION=1 \
    --setenv="SANDO_SANDBOX_CONFIG=$fixture/firewall.yaml" \
    "$fixture/flow.test" -test.run '^TestKernelFirewallSandoStateDirectory$' -test.v

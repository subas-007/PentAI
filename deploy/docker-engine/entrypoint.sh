#!/bin/sh
# Entrypoint for the tool engine. It wraps the pinned image's own entrypoint, which
# generates the engine's TLS material into /certs. The upstream script then sets the
# client key to 0644 so that arbitrary client contexts can read it. This project has one
# client, the backend, which runs as uid and gid 65532. So the wrapper gives the key to
# root and group 65532, with mode 0640. The wrapper refuses to start unless the upstream
# line it changes is exactly as expected, so an image change cannot quietly leave the
# key world-readable.
set -eu

upstream=/usr/local/bin/dockerd-entrypoint.sh
patched=/tmp/dockerd-entrypoint.sh
old='chmod 0644 "$dir/client/key.pem"'
new='chown 0:65532 "$dir/client/key.pem" && chmod 0640 "$dir/client/key.pem"'

if ! grep -qF "$old" "$upstream"; then
	echo "pentagi: the upstream client key chmod line changed; refusing to start" >&2
	exit 1
fi
# The chown and chmod are chained with &&, so a failed chown stops the script whether or
# not the upstream script runs with set -e.
sed "s|$(printf '%s' "$old" | sed 's/[][\.*^$|]/\\&/g')|$(printf '%s' "$new" | sed 's/[&|\]/\\&/g')|" "$upstream" > "$patched"
if ! grep -qF "$new" "$patched" || grep -qF "$old" "$patched"; then
	echo "pentagi: could not apply the client key permission change; refusing to start" >&2
	exit 1
fi

# The engine answers its API on every address it has, including the gateway address of each
# flow bridge, and scope may cover those addresses. A tool that could reach them would reach
# the engine. So input from the bridges is dropped here, in the engine's own firewall, which
# a tool cannot touch. The API stays reachable on the pentagi network, where the backend is.
iptables -C INPUT -i docker0 -j DROP 2>/dev/null || iptables -I INPUT 1 -i docker0 -j DROP
iptables -C INPUT -i br+ -j DROP 2>/dev/null || iptables -I INPUT 1 -i br+ -j DROP
if ! iptables -C INPUT -i docker0 -j DROP || ! iptables -C INPUT -i br+ -j DROP; then
	echo "pentagi: could not drop input from the flow bridges; refusing to start" >&2
	exit 1
fi

# No umask here: the certificates are public and must stay readable by the backend, and
# the upstream script already sets every private key to 0600 or the mode above.
exec sh "$patched"

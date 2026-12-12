#!/bin/sh
# Loads one flow's egress rules, then holds the network namespace open for the flow. It
# exits unless every rule loads, so a flow never runs with a half-built firewall.
#
# EGRESS_ALLOW lists the prefixes tools may reach. EGRESS_DENY lists the control plane,
# which is refused even when an allowance overlaps it. Both are comma-separated. The
# backend validates both lists before it starts this container.
set -eu
set -f # the lists are split by word, and a word must never be expanded as a glob

# prefixes NAME LIST FAMILY prints the prefixes of LIST that belong to FAMILY (4 or 6),
# comma-separated. Each prefix must match its family's form exactly: digits, dots and a
# slash for IPv4, and hex digits, colons and dots for IPv6. Anything else is refused, so a
# hostname-shaped word can never reach nft, which would resolve it while parsing.
prefixes() {
	out=""
	for p in $(printf '%s' "$2" | tr ',' ' '); do
		case "$p" in
		*:*) fam=6 ;;
		*) fam=4 ;;
		esac
		if [ "$fam" = 4 ]; then
			re='^[0-9.]+/[0-9]+$'
		else
			re='^[0-9a-fA-F:.]+/[0-9]+$'
		fi
		if ! printf '%s' "$p" | grep -Eq "$re"; then
			echo "egress-gateway: malformed prefix in $1" >&2
			exit 1
		fi
		if [ "$fam" = "$3" ]; then
			out="${out:+$out, }$p"
		fi
	done
	printf '%s' "$out"
}

# set_block NAME TYPE ELEMENTS declares an interval set, with elements when there are any.
# auto-merge lets overlapping or repeated prefixes load, as they do when a pinned address
# sits inside an allowed range. Without it, nft refuses the whole ruleset.
set_block() {
	printf '\tset %s {\n\t\ttype %s\n\t\tflags interval\n\t\tauto-merge\n' "$1" "$2"
	if [ -n "$3" ]; then
		printf '\t\telements = { %s }\n' "$3"
	fi
	printf '\t}\n'
}

deny4=$(prefixes DENY "${EGRESS_DENY:-}" 4)
deny6=$(prefixes DENY "${EGRESS_DENY:-}" 6)
allow4=$(prefixes ALLOW "${EGRESS_ALLOW:-}" 4)
allow6=$(prefixes ALLOW "${EGRESS_ALLOW:-}" 6)

# The ruleset is applied as one transaction. Every chain drops by default. Output may reach
# the control plane never, and the allowed prefixes only. Input accepts replies only. The
# embedded DNS resolver is refused first: tools are given pinned addresses, not names, and
# a resolver reached from a tool would be a way out of the allowlist.
{
	echo 'flush ruleset'
	echo 'table inet egress {'
	set_block deny4 ipv4_addr "$deny4"
	set_block deny6 ipv6_addr "$deny6"
	set_block allow4 ipv4_addr "$allow4"
	set_block allow6 ipv6_addr "$allow6"
	cat <<'RULES'
	chain input {
		type filter hook input priority 0; policy drop;
		iif lo accept
		ct state established,related accept
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
	}
	chain output {
		type filter hook output priority 0; policy drop;
		ip daddr 127.0.0.11 reject
		oif lo accept
		ct state established,related accept
		ip daddr @deny4 drop
		ip6 daddr @deny6 drop
		ip daddr @allow4 accept
		ip6 daddr @allow6 accept
	}
}
RULES
} | nft -f -

# The rules are in place. Hold the namespace open for the flow's tools.
exec sleep infinity

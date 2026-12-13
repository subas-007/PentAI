// Package risk puts a terminal command in a tier (spec §7). Tier 0 is passive, Tier 1 is
// active but non-intrusive, Tier 2 is intrusive or state-changing, and Tier 3 is destructive.
// Only a few plain commands are Tier 1. Anything else is Tier 2, so an unknown command waits
// for a person. Classifying arbitrary shell is not reliable, so the rule is kept narrow.
package risk

import "strings"

// shellControl are the characters that let one word run another command or redirect output.
const shellControl = ";&|<>$()`\n\r"

// Classify returns the tier of one terminal command.
func Classify(command string) int {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return 2
	}
	if fields[0] == "nmap" && !strings.ContainsAny(command, shellControl) && !hasScript(fields) {
		return 1
	}
	return 2
}

// hasScript reports whether an nmap command runs NSE scripts, which can be intrusive.
func hasScript(fields []string) bool {
	for _, f := range fields {
		if f == "--script" || strings.HasPrefix(f, "--script=") || strings.HasPrefix(f, "-sC") {
			return true
		}
	}
	return false
}

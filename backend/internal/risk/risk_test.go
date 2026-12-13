package risk

import "testing"

// Tier 1 is active, non-intrusive scanning. Everything that is not on the allowlist is Tier 2,
// so an unknown command waits for a person.
func TestClassifyPutsOnlyPlainScansInTierOne(t *testing.T) {
	for command, want := range map[string]int{
		"nmap -sT -p 80 10.0.0.5":                    1,
		"nmap -Pn -sT -p 8080 --host-timeout 30s x":  1,
		"nmap -sV --script vulners 10.0.0.5":         2, // NSE scripts can be intrusive
		"nmap 10.0.0.5; rm -rf /":                    2, // a control character ends the command
		"nmap $(id) 10.0.0.5":                        2,
		"nmap `id` 10.0.0.5":                         2,
		"nmap 10.0.0.5 | tee out":                    2,
		"nmap 10.0.0.5 > /etc/passwd":                2,
		"sqlmap --os-shell -u http://10.0.0.5/?id=1": 2,
		"echo hi":                2,
		"  ":                     2,
		"":                       2,
		"/usr/bin/nmap 10.0.0.5": 2, // only the bare name is trusted
	} {
		if got := Classify(command); got != want {
			t.Errorf("Classify(%q) = %d, want %d", command, got, want)
		}
	}
}

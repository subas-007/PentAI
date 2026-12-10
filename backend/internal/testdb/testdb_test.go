package testdb

import "testing"

func TestRequireTestDatabaseAcceptsOnlyTestNamedDatabases(t *testing.T) {
	cases := []struct {
		name string
		url  string
		ok   bool
	}{
		{"test database", "postgres://postgres@127.0.0.1:15432/pentagi_test?sslmode=disable", true},
		{"production name", "postgres://postgres@127.0.0.1:15432/pentagi?sslmode=disable", false},
		{"no database name", "postgres://postgres@127.0.0.1:15432/", false},
		{"not a url", "not a url", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := requireTestDatabase(tc.url)
			if tc.ok && err != nil {
				t.Errorf("requireTestDatabase() = %v, want nil", err)
			}
			if !tc.ok && err == nil {
				t.Error("requireTestDatabase() = nil, want an error")
			}
		})
	}
}

package store

import "testing"

func TestRecordGrantNamesAndActions(t *testing.T) {
	rules, err := NormalizeRecordGrants("example.test", []RecordGrantRule{
		{Name: "DEV.example.test.", Subtree: true, Types: []string{"a"}, Actions: []string{"read", "update"}},
		{Name: "@", Types: []string{"TXT"}, Actions: []string{"read"}},
		{Name: "*.edge", Types: []string{"A"}, Actions: []string{"read"}},
		{Name: "例子", Types: []string{"AAAA"}, Actions: []string{"read"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	a := RecordAccess{Restricted: true, zone: "example.test", rules: rules, read: true, write: true}
	for _, tc := range []struct {
		name, typ, action string
		want              bool
	}{
		{"dev", "A", "read", true}, {"x.dev.example.test", "A", "update", true}, {"notdev.example.test", "A", "read", false}, {"dev.", "A", "read", false},
		{"dev", "AAAA", "update", false}, {"dev", "A", "delete", false}, {"@", "TXT", "read", true}, {"example.test.", "TXT", "read", true},
		{"www", "TXT", "read", false}, {"*.edge", "A", "read", true}, {"www.edge", "A", "read", false}, {"*.dev", "A", "read", true},
		{"xn--fsqu00a", "AAAA", "read", true}, {"例子.example.test.", "AAAA", "read", true}, {"new", "A", "update", false}, {"a..dev", "A", "update", false},
	} {
		if got := a.Allows(tc.name, tc.typ, tc.action); got != tc.want {
			t.Errorf("%+v got %t", tc, got)
		}
	}
	if a.Can("admin") || (RecordAccess{Restricted: true, read: true, write: true}).Can("dns:read") {
		t.Fatal("empty rules allowed access")
	}
	for _, bad := range []RecordGrantRule{{Name: "@"}, {Name: "*.edge", Subtree: true, Types: []string{"A"}, Actions: []string{"read"}}, {Name: "x", Types: []string{"*"}, Actions: []string{"read"}}, {Name: "x", Types: []string{"A"}, Actions: []string{"*"}}, {Name: "x.other.test.", Types: []string{"A"}, Actions: []string{"read"}}} {
		if _, err := NormalizeRecordGrants("example.test", []RecordGrantRule{bad}); err == nil {
			t.Errorf("accepted invalid grant %+v", bad)
		}
	}
}

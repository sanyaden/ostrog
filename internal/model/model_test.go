package model

import (
	"reflect"
	"testing"
)

func TestParseRef(t *testing.T) {
	for in, want := range map[string]Ref{
		"user:alice":         {KindUser, "alice"},
		"user:a.b@corp.test": {KindUser, "a.b@corp.test"},
		"group:staff":        {KindGroup, "staff"},
		"sp:agent-1":         {KindServicePrincipal, "agent-1"},
	} {
		got, err := ParseRef(in)
		if err != nil || got != want {
			t.Errorf("ParseRef(%q) = %v, %v; want %v", in, got, err, want)
		}
		if got.String() != in {
			t.Errorf("round trip of %q gave %q", in, got.String())
		}
	}
	for _, bad := range []string{"", "alice", "user:", "team:x", "user:a b", "user:a'b", "group:x\n", "sp:" + string(make([]byte, 200))} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) accepted", bad)
		}
	}
}

// A group and a user with the same name must never be confused.
func TestMatchesIsTyped(t *testing.T) {
	alice := Principal{ID: "alice", Kind: KindUser, Groups: []string{"staff"}}
	mallory := Principal{ID: "mallory", Kind: KindUser, Groups: []string{"alice"}}
	staffUser := Principal{ID: "staff", Kind: KindUser}
	agent := Principal{ID: "alice", Kind: KindServicePrincipal}

	if !alice.Matches("user:alice") || !alice.Matches("group:staff") {
		t.Fatal("alice should match her own id and her group")
	}
	if mallory.Matches("user:alice") {
		t.Fatal("a member of a group named alice must not match user:alice")
	}
	if staffUser.Matches("group:staff") {
		t.Fatal("a user named staff must not match group:staff")
	}
	if agent.Matches("user:alice") || !agent.Matches("sp:alice") {
		t.Fatal("a service principal must match only sp: references")
	}
	if alice.Matches("alice") || alice.Matches("") {
		t.Fatal("untyped references must match nobody")
	}
	if alice.Ref() != "user:alice" || agent.Ref() != "sp:alice" {
		t.Fatal("Ref() must be typed")
	}
}

func TestValidName(t *testing.T) {
	ok := []string{"main", "main.sales", "main.sales.orders", "a_b.c-d.e1"}
	for _, n := range ok {
		if !ValidName(n, 1, 3) {
			t.Errorf("ValidName(%q) = false", n)
		}
	}
	bad := []string{"", ".", "a..b", "a.b.c.d", "a b.c.d", "a.b.c;drop", "a.b.\"c\"", "a/b", "a.b.c\x00"}
	for _, n := range bad {
		if ValidName(n, 1, 3) {
			t.Errorf("ValidName(%q) = true", n)
		}
	}
	if ValidName("main.sales", 3, 3) {
		t.Error("two parts accepted where three are required")
	}
}

func TestAncestorsAndSplit(t *testing.T) {
	if got := Ancestors("c.s.t"); !reflect.DeepEqual(got, []string{"c.s.t", "c.s", "c"}) {
		t.Fatalf("Ancestors = %v", got)
	}
	if got := Ancestors(""); got != nil {
		t.Fatalf("Ancestors(\"\") = %v", got)
	}
	c, s, o := SplitName("c.s.t")
	if c != "c" || s != "s" || o != "t" {
		t.Fatal("SplitName of three parts")
	}
	c, s, o = SplitName("c.s")
	if c != "c" || s != "s" || o != "" {
		t.Fatal("SplitName of two parts")
	}
	c, s, o = SplitName("c")
	if c != "c" || s != "" || o != "" {
		t.Fatal("SplitName of one part")
	}
}

func TestLadder(t *testing.T) {
	l := DefaultLadder
	if l.Rank("public") != 0 || l.Rank("restricted") != 4 || l.Rank("nope") != -1 {
		t.Fatal("Rank")
	}
	if !l.Valid("personal") || l.Valid("PERSONAL") {
		t.Fatal("Valid")
	}
	if l.Check("nope") == nil || l.Check("internal") != nil {
		t.Fatal("Check")
	}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Ladder{{}, {"a", "a"}, {"a b"}} {
		if bad.Validate() == nil {
			t.Errorf("Validate accepted %v", bad)
		}
	}
}

func TestCloneIsDeep(t *testing.T) {
	r := Resource{Name: "c.s.t", Tags: map[string]string{"k": "v"}, Columns: []Column{{Name: "A", Tags: map[string]string{"pii": "email"}}}}
	cp := r.Clone()
	cp.Tags["k"] = "changed"
	cp.Columns[0].Tags["pii"] = "changed"
	cp.Columns[0].Name = "B"
	if r.Tags["k"] != "v" || r.Columns[0].Tags["pii"] != "email" || r.Columns[0].Name != "A" {
		t.Fatal("Clone shares state with the original")
	}
	if _, ok := r.Column("a"); !ok {
		t.Fatal("Column lookup must ignore case")
	}
	if _, ok := r.Column("missing"); ok {
		t.Fatal("Column found a missing column")
	}
	if (Resource{}).Clone().Tags != nil {
		t.Fatal("Clone of empty resource")
	}
}

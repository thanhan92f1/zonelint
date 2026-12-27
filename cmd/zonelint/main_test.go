package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodZone = `$TTL 3600
@    IN SOA ns1.example.com. hostmaster.example.com. 1 7200 1800 1209600 3600
@    IN NS  ns1.example.com.
@    IN NS  ns2.example.net.
ns1  IN A   192.0.2.53
@    IN MX  10 mail.example.net.
`

func writeZone(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCLI(stdin string, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestGoodZoneGuessedOrigin(t *testing.T) {
	p := writeZone(t, "example.com.zone", goodZone)
	code, out, errOut := runCLI("", p)
	if code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(out, "OK (example.com., 5 records)") {
		t.Fatalf("output: %s", out)
	}
}

func TestErrorsExit1(t *testing.T) {
	p := writeZone(t, "db.example.com", goodZone+"www IN CNAME a.example.net.\nwww IN TXT \"x\"\n")
	code, out, _ := runCLI("", p)
	if code != exitProblems || !strings.Contains(out, "[cname-and-other-data]") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestStrict(t *testing.T) {
	p := writeZone(t, "example.com", goodZone+"a 300 IN A 192.0.2.1\na 600 IN A 192.0.2.2\n")
	if code, out, _ := runCLI("", p); code != exitOK {
		t.Fatalf("warnings alone must exit 0, got %d\n%s", code, out)
	}
	if code, _, _ := runCLI("", "-strict", p); code != exitProblems {
		t.Fatalf("-strict: exit %d", code)
	}
}

func TestStdinAndJSON(t *testing.T) {
	code, out, errOut := runCLI(goodZone+"@ IN MX 20 mx\n", "-origin", "example.com", "-json", "-")
	if code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	var reps []fileReport
	if err := json.Unmarshal([]byte(out), &reps); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, out)
	}
	if len(reps) != 1 || reps[0].Origin != "example.com." || len(reps[0].Findings) != 1 || reps[0].Findings[0].Code != "dangling-target" {
		t.Fatalf("reports = %+v", reps)
	}
}

func TestParseErrorExit2(t *testing.T) {
	p := writeZone(t, "example.com.zone", "@ IN A 999.0.0.1\n")
	code, _, errOut := runCLI("", p)
	if code != exitUsage || errOut == "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestUsage(t *testing.T) {
	cases := [][]string{
		{},
		{"-nope"},
		{"-"},
		{"-origin", "example.com", "a.zone", "b.zone"},
		{filepath.Join(t.TempDir(), "missing.example.com.zone")},
	}
	for _, c := range cases {
		if code, _, _ := runCLI("", c...); code != exitUsage {
			t.Errorf("%q: exit %d, want %d", c, code, exitUsage)
		}
	}
	if code, out, _ := runCLI("", "-version"); code != exitOK || !strings.HasPrefix(out, "zonelint ") {
		t.Errorf("-version: %d %q", code, out)
	}
}

func TestGuessOrigin(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/etc/bind/db.example.com", "example.com"},
		{"zones/example.vn.zone", "example.vn"},
		{"example.org.db", "example.org"},
		{"example.net.", "example.net."},
		{"sub.example.com.signed", "sub.example.com"},
		{"zonefile", ""},
		{"-", ""},
	}
	for _, c := range cases {
		if got := guessOrigin(c.in); got != c.want {
			t.Errorf("guessOrigin(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

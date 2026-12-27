package zonelint

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

const header = `$TTL 3600
@   IN SOA ns1.example.com. hostmaster.example.com. 2026052901 7200 1800 1209600 3600
@   IN NS  ns1.example.com.
@   IN NS  ns2.example.net.
ns1 IN A   192.0.2.53
`

func lint(t *testing.T, body string) []Finding {
	t.Helper()
	z, err := Parse(strings.NewReader(header+body), "example.com", "test.zone")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return Lint(z, Options{Now: now})
}

func find(fs []Finding, code string) *Finding {
	for i := range fs {
		if fs[i].Code == code {
			return &fs[i]
		}
	}
	return nil
}

func want(t *testing.T, fs []Finding, code string, sev Severity) Finding {
	t.Helper()
	f := find(fs, code)
	if f == nil {
		t.Fatalf("expected %s, got %+v", code, fs)
	}
	if f.Severity != sev {
		t.Fatalf("%s has severity %s, want %s", code, f.Severity, sev)
	}
	return *f
}

func none(t *testing.T, fs []Finding, code string) {
	t.Helper()
	if f := find(fs, code); f != nil {
		t.Fatalf("unexpected %s: %s", code, f.Message)
	}
}

func TestCleanZone(t *testing.T) {
	fs := lint(t, `
@        IN A     192.0.2.10
@        IN AAAA  2001:db8::10
@        IN MX    10 mail
@        IN TXT   "v=spf1 mx -all"
_dmarc   IN TXT   "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
@        IN CAA   0 issue "letsencrypt.org"
mail     IN A     192.0.2.25
www      IN CNAME @
shop     IN CNAME shops.example.net.
_sip._tcp IN SRV  10 5 5060 sip
sip      IN AAAA  2001:db8::5060
sub      IN NS    ns1.sub
sub      IN NS    ns.example.org.
ns1.sub  IN A     192.0.2.54
`)
	if len(fs) != 0 {
		t.Fatalf("expected a clean zone, got %+v", fs)
	}
}

func TestParseErrorsAndIncludeRefused(t *testing.T) {
	if _, err := Parse(strings.NewReader("@ IN A not-an-ip\n"), "example.com.", "x"); err == nil {
		t.Fatal("expected a parse error")
	}
	if _, err := Parse(strings.NewReader("$INCLUDE /etc/passwd\n"), "example.com.", "x"); err == nil {
		t.Fatal("$INCLUDE must be refused")
	}
}

func TestOriginIsCanonicalised(t *testing.T) {
	z, err := Parse(strings.NewReader(header), "Example.COM", "x")
	if err != nil {
		t.Fatal(err)
	}
	if z.Origin != "example.com." {
		t.Fatalf("origin = %q", z.Origin)
	}
}

func TestCNAMEProblems(t *testing.T) {
	fs := lint(t, `
www IN CNAME web.example.net.
www IN TXT   "hello"
two IN CNAME a.example.net.
two IN CNAME b.example.net.
`)
	f := want(t, fs, "cname-and-other-data", Error)
	if f.Name != "www.example.com." || !strings.Contains(f.Message, "TXT") {
		t.Fatalf("finding = %+v", f)
	}
	want(t, fs, "multiple-cname", Error)
}

func TestCNAMEAtApex(t *testing.T) {
	z, err := Parse(strings.NewReader("@ 300 IN CNAME other.example.net.\n"), "example.com.", "x")
	if err != nil {
		t.Fatal(err)
	}
	fs := Lint(z, Options{Now: now})
	want(t, fs, "cname-at-apex", Error)
	want(t, fs, "missing-soa", Error)
	want(t, fs, "missing-ns", Error)
}

func TestTargetIsCNAME(t *testing.T) {
	fs := lint(t, `
@    IN MX    10 mail
mail IN CNAME mailhost.example.net.
`)
	f := want(t, fs, "target-is-cname", Error)
	if f.Type != "MX" {
		t.Fatalf("type = %s", f.Type)
	}
}

func TestMissingTrailingDot(t *testing.T) {
	fs := lint(t, `
@   IN MX    10 mail.example.com
www IN CNAME host.example.net
`)
	n := 0
	for _, f := range fs {
		if f.Code == "missing-trailing-dot" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("expected 2 missing-trailing-dot findings, got %+v", fs)
	}
	none(t, fs, "dangling-target")
}

func TestTargetIsAddress(t *testing.T) {
	fs := lint(t, `
@   IN MX 10 192.0.2.25.
sub IN NS 192.0.2.1
`)
	n := 0
	for _, f := range fs {
		if f.Code == "target-is-address" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("expected 2 target-is-address findings, got %+v", fs)
	}
}

func TestDanglingTargets(t *testing.T) {
	fs := lint(t, `
@     IN MX    10 mx
alias IN CNAME nothing
info  IN CNAME txtonly
txtonly IN TXT "x"
`)
	n := 0
	for _, f := range fs {
		if f.Code == "dangling-target" {
			n++
			if f.Severity != Warning {
				t.Fatalf("dangling MX/CNAME should be a warning: %+v", f)
			}
		}
	}
	if n != 2 {
		t.Fatalf("expected MX and CNAME dangling findings, got %+v", fs)
	}
}

func TestApexNSWithoutAddressIsError(t *testing.T) {
	fs := lint(t, "@ IN NS ns3\n")
	f := want(t, fs, "dangling-target", Error)
	if f.Type != "NS" {
		t.Fatalf("finding = %+v", f)
	}
}

func TestSingleNS(t *testing.T) {
	z, err := Parse(strings.NewReader(`$TTL 3600
@ IN SOA ns1.example.net. hostmaster.example.com. 1 7200 1800 1209600 3600
@ IN NS ns1.example.net.
`), "example.com.", "x")
	if err != nil {
		t.Fatal(err)
	}
	want(t, Lint(z, Options{Now: now}), "single-ns", Warning)
}

func TestMissingGlueAndOccluded(t *testing.T) {
	fs := lint(t, `
child     IN NS  ns1.child
child     IN NS  ns2.example.net.
www.child IN A   192.0.2.80
txt.child IN TXT "hidden"
`)
	want(t, fs, "missing-glue", Error)
	f := want(t, fs, "occluded", Warning)
	if f.Name != "txt.child.example.com." {
		t.Fatalf("occluded finding = %+v", f)
	}
}

func TestNullMX(t *testing.T) {
	fs := lint(t, "@ IN MX 0 .\n")
	none(t, fs, "null-mx-with-others")
	none(t, fs, "root-target")
	fs = lint(t, "@ IN MX 0 .\n@ IN MX 10 mail.example.net.\n")
	want(t, fs, "null-mx-with-others", Error)
}

func TestRRsetTTLAndDuplicates(t *testing.T) {
	fs := lint(t, `
www 300 IN A 192.0.2.1
www 600 IN A 192.0.2.2
dup     IN A 192.0.2.3
dup     IN A 192.0.2.3
`)
	f := want(t, fs, "ttl-mismatch", Warning)
	if !strings.Contains(f.Message, "300, 600") {
		t.Fatalf("message = %s", f.Message)
	}
	want(t, fs, "duplicate-record", Warning)
}

func TestSPFAndDMARC(t *testing.T) {
	fs := lint(t, `
@      IN TXT "v=spf1 mx -all"
@      IN TXT "v=spf1 " "include:_spf.example.net ~all"
@      IN SPF "v=spf1 -all"
_dmarc IN TXT "v=dmarc1; p=none"
_dmarc IN TXT "v=DMARC1; p=none"
`)
	want(t, fs, "multiple-spf", Error)
	want(t, fs, "spf-rr-type", Warning)
	want(t, fs, "dmarc-syntax", Error)
	want(t, fs, "multiple-dmarc", Error)
}

func TestSPFOtherTXTIsFine(t *testing.T) {
	fs := lint(t, `
@ IN TXT "v=spf1 -all"
@ IN TXT "google-site-verification=abc"
@ IN TXT "v=spf10 not really"
`)
	none(t, fs, "multiple-spf")
}

func TestCAA(t *testing.T) {
	fs := lint(t, `
@ IN CAA 0 isue "letsencrypt.org"
w IN CAA 128 policy "x"
x IN CAA 5 issue "letsencrypt.org"
`)
	var tagSev []Severity
	for _, f := range fs {
		if f.Code == "caa-tag" {
			tagSev = append(tagSev, f.Severity)
		}
	}
	if len(tagSev) != 2 {
		t.Fatalf("caa-tag findings: %+v", fs)
	}
	want(t, fs, "caa-flag", Warning)
	if find(fs, "caa-tag").Severity != Error {
		t.Fatal("unknown critical CAA tag must sort first as an error")
	}
}

func TestSOATimers(t *testing.T) {
	z, err := Parse(strings.NewReader(`$TTL 3600
@ IN SOA ns1.example.net. hostmaster. 2026023001 600 900 1200 172800
@ IN NS ns1.example.net.
@ IN NS ns2.example.net.
`), "example.com.", "x")
	if err != nil {
		t.Fatal(err)
	}
	fs := Lint(z, Options{Now: now})
	codes := map[string]int{}
	for _, f := range fs {
		codes[f.Code]++
	}
	// refresh too low, retry >= refresh, expire < 1 week and <= refresh+retry,
	// minimum > 1 day, a mailbox without a domain, serial with an invalid date.
	if codes["soa-refresh"] != 1 || codes["soa-retry"] != 1 || codes["soa-expire"] != 2 ||
		codes["soa-minimum"] != 1 || codes["soa-mbox"] != 1 || codes["soa-serial"] != 1 {
		t.Fatalf("SOA findings: %+v", fs)
	}
}

func TestSOASerialInFuture(t *testing.T) {
	z, err := Parse(strings.NewReader(`$TTL 3600
@ IN SOA ns1.example.net. hostmaster.example.com. 2030010101 7200 1800 1209600 3600
@ IN NS ns1.example.net.
@ IN NS ns2.example.net.
`), "example.com.", "x")
	if err != nil {
		t.Fatal(err)
	}
	f := want(t, Lint(z, Options{Now: now}), "soa-serial", Warning)
	if !strings.Contains(f.Message, "future") {
		t.Fatalf("message = %s", f.Message)
	}
}

func TestSOANotAtApexAndOutOfZone(t *testing.T) {
	fs := lint(t, `
sub IN SOA ns1.example.com. hostmaster.example.com. 1 7200 1800 1209600 3600
other.example.org. IN A 192.0.2.1
`)
	want(t, fs, "soa-not-at-apex", Error)
	want(t, fs, "out-of-zone", Error)
}

func TestFindingsSortedBySeverity(t *testing.T) {
	fs := lint(t, `
www 300 IN A 192.0.2.1
www 600 IN A 192.0.2.2
two IN CNAME a.example.net.
two IN TXT "x"
`)
	for i := 1; i < len(fs); i++ {
		if fs[i].Severity > fs[i-1].Severity {
			t.Fatalf("findings not sorted: %+v", fs)
		}
	}
}

func TestSeverityText(t *testing.T) {
	b, _ := Error.MarshalText()
	if string(b) != "error" || Severity(9).String() != "Severity(9)" {
		t.Fatal("unexpected severity text")
	}
	for _, sev := range []Severity{Info, Warning, Error} {
		text, _ := sev.MarshalText()
		var back Severity
		if err := back.UnmarshalText(text); err != nil || back != sev {
			t.Fatalf("round trip of %s: %v, %v", sev, back, err)
		}
	}
	var s Severity
	if err := s.UnmarshalText([]byte("fatal")); err == nil {
		t.Fatal("expected an error for an unknown severity")
	}
}

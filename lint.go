// Package zonelint finds mistakes in DNS master (zone) files before they
// are loaded: CNAMEs next to other data, MX and NS records pointing at
// aliases or addresses, missing trailing dots, missing glue, dangling
// in-zone targets, inconsistent TTLs, duplicate SPF/DMARC records and
// questionable SOA timers.
//
// Parsing is done by github.com/miekg/dns; the checks only look at the
// records, so nothing is resolved over the network.
package zonelint

import (
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Severity of a finding.
type Severity int

// Severity levels.
const (
	Info Severity = iota
	Warning
	Error
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warning:
		return "warning"
	case Error:
		return "error"
	}
	return "Severity(" + strconv.Itoa(int(s)) + ")"
}

// MarshalText renders the severity as its name.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText parses "info", "warning" or "error", so JSON reports can be
// read back.
func (s *Severity) UnmarshalText(b []byte) error {
	switch string(b) {
	case "info":
		*s = Info
	case "warning":
		*s = Warning
	case "error":
		*s = Error
	default:
		return fmt.Errorf("unknown severity %q", b)
	}
	return nil
}

// Finding is one problem in the zone.
type Finding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Name     string   `json:"name,omitempty"`
	Type     string   `json:"type,omitempty"`
	Message  string   `json:"message"`
}

// Zone is a parsed zone file.
type Zone struct {
	Origin  string
	Records []dns.RR
}

// Parse reads a zone in master file format. origin must be the zone apex
// (a trailing dot is added if missing). $INCLUDE is refused so that a zone
// file cannot make the linter read arbitrary files.
func Parse(r io.Reader, origin, filename string) (*Zone, error) {
	origin = dns.CanonicalName(dns.Fqdn(origin))
	zp := dns.NewZoneParser(r, origin, filename)
	zp.SetIncludeAllowed(false)
	z := &Zone{Origin: origin}
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		z.Records = append(z.Records, rr)
	}
	if err := zp.Err(); err != nil {
		return nil, err
	}
	return z, nil
}

// Options tune the checks.
type Options struct {
	// Now is used to judge date-based SOA serials. Zero means time.Now().
	Now time.Time
}

type rrsetKey struct {
	name  string
	rtype uint16
}

type linter struct {
	z           *Zone
	opts        Options
	byName      map[string][]dns.RR
	rrsets      map[rrsetKey][]dns.RR
	delegations []string
	findings    []Finding
}

func (l *linter) add(sev Severity, code, name string, rtype uint16, format string, args ...any) {
	t := ""
	if rtype != 0 {
		t = dns.TypeToString[rtype]
	}
	l.findings = append(l.findings, Finding{Severity: sev, Code: code, Name: name, Type: t, Message: fmt.Sprintf(format, args...)})
}

// Lint runs every check and returns the findings, errors first, then by
// owner name.
func Lint(z *Zone, opts Options) []Finding {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	l := &linter{z: z, opts: opts, byName: map[string][]dns.RR{}, rrsets: map[rrsetKey][]dns.RR{}}
	for _, rr := range z.Records {
		h := rr.Header()
		name := dns.CanonicalName(h.Name)
		l.byName[name] = append(l.byName[name], rr)
		k := rrsetKey{name, h.Rrtype}
		l.rrsets[k] = append(l.rrsets[k], rr)
		if h.Rrtype == dns.TypeNS && name != z.Origin {
			l.delegations = append(l.delegations, name)
		}
	}
	sort.Strings(l.delegations)

	l.checkOutOfZone()
	l.checkApex()
	l.checkCNAMEs()
	l.checkOccluded()
	l.checkTargets()
	l.checkGlue()
	l.checkRRsets()
	l.checkTXT()
	l.checkCAA()

	sort.SliceStable(l.findings, func(i, j int) bool {
		a, b := l.findings[i], l.findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		return a.Name < b.Name
	})
	return l.findings
}

func (l *linter) has(name string, types ...uint16) bool {
	for _, t := range types {
		if len(l.rrsets[rrsetKey{name, t}]) > 0 {
			return true
		}
	}
	return false
}

// delegatedAt returns the delegation point that name is at or below, or "".
func (l *linter) delegatedAt(name string) string {
	for _, d := range l.delegations {
		if dns.IsSubDomain(d, name) {
			return d
		}
	}
	return ""
}

func (l *linter) inZone(name string) bool { return dns.IsSubDomain(l.z.Origin, name) }

func (l *linter) checkOutOfZone() {
	seen := map[string]bool{}
	for _, rr := range l.z.Records {
		name := dns.CanonicalName(rr.Header().Name)
		if !l.inZone(name) && !seen[name] {
			seen[name] = true
			l.add(Error, "out-of-zone", name, 0, "%s is not inside the zone %s", name, l.z.Origin)
		}
	}
}

func (l *linter) checkApex() {
	origin := l.z.Origin
	var soaCount int
	for k, set := range l.rrsets {
		if k.rtype != dns.TypeSOA {
			continue
		}
		if k.name != origin {
			l.add(Error, "soa-not-at-apex", k.name, dns.TypeSOA, "SOA record at %s, but the zone apex is %s", k.name, origin)
		}
		soaCount += len(set)
	}
	apexSOA := l.rrsets[rrsetKey{origin, dns.TypeSOA}]
	switch {
	case soaCount == 0:
		l.add(Error, "missing-soa", origin, dns.TypeSOA, "the zone has no SOA record")
	case len(apexSOA) > 1:
		l.add(Error, "multiple-soa", origin, dns.TypeSOA, "the apex has %d SOA records; exactly one is allowed", len(apexSOA))
	}
	if len(apexSOA) > 0 {
		l.checkSOA(apexSOA[0].(*dns.SOA))
	}
	switch n := len(l.rrsets[rrsetKey{origin, dns.TypeNS}]); n {
	case 0:
		l.add(Error, "missing-ns", origin, dns.TypeNS, "the apex has no NS records")
	case 1:
		l.add(Warning, "single-ns", origin, dns.TypeNS, "only one NS record; RFC 2182 recommends at least two name servers on separate networks")
	}
}

func (l *linter) checkSOA(soa *dns.SOA) {
	name := l.z.Origin
	if soa.Refresh < 1200 || soa.Refresh > 86400 {
		l.add(Warning, "soa-refresh", name, dns.TypeSOA, "refresh %ds is outside the usual 1200-86400s range", soa.Refresh)
	}
	if soa.Retry >= soa.Refresh {
		l.add(Warning, "soa-retry", name, dns.TypeSOA, "retry %ds should be shorter than refresh %ds", soa.Retry, soa.Refresh)
	}
	if soa.Expire < 604800 {
		l.add(Warning, "soa-expire", name, dns.TypeSOA, "expire %ds is under one week; secondaries will drop the zone quickly if the primary is down", soa.Expire)
	}
	if soa.Expire <= soa.Refresh+soa.Retry {
		l.add(Error, "soa-expire", name, dns.TypeSOA, "expire %ds must be larger than refresh + retry (%ds)", soa.Expire, soa.Refresh+soa.Retry)
	}
	if soa.Minttl > 86400 {
		l.add(Warning, "soa-minimum", name, dns.TypeSOA, "negative-caching TTL (SOA minimum) %ds is over one day (RFC 2308 caps it at 86400s)", soa.Minttl)
	}
	if !strings.Contains(strings.TrimSuffix(soa.Mbox, "."), ".") {
		l.add(Warning, "soa-mbox", name, dns.TypeSOA, "responsible mailbox %q does not look like an address (hostmaster.example.com.)", soa.Mbox)
	}
	if strings.Contains(soa.Mbox, "@") {
		l.add(Error, "soa-mbox", name, dns.TypeSOA, "responsible mailbox %q contains '@'; write hostmaster@example.com as hostmaster.example.com.", soa.Mbox)
	}
	s := strconv.FormatUint(uint64(soa.Serial), 10)
	if len(s) == 10 && (strings.HasPrefix(s, "19") || strings.HasPrefix(s, "20")) {
		t, err := time.Parse("20060102", s[:8])
		switch {
		case err != nil:
			l.add(Warning, "soa-serial", name, dns.TypeSOA, "serial %s looks like YYYYMMDDnn but %s is not a valid date", s, s[:8])
		case t.After(l.opts.Now.AddDate(0, 0, 1)):
			l.add(Warning, "soa-serial", name, dns.TypeSOA, "serial %s is dated in the future; once published it cannot easily be lowered again", s)
		}
	}
}

// ignoredWithCNAME lists types that may legally share a name with a CNAME.
var ignoredWithCNAME = map[uint16]bool{dns.TypeCNAME: true, dns.TypeRRSIG: true, dns.TypeNSEC: true, dns.TypeNSEC3: true, dns.TypeKEY: true}

func (l *linter) checkCNAMEs() {
	names := sortedNames(l.byName)
	for _, name := range names {
		cnames := l.rrsets[rrsetKey{name, dns.TypeCNAME}]
		if len(cnames) == 0 {
			continue
		}
		if name == l.z.Origin {
			l.add(Error, "cname-at-apex", name, dns.TypeCNAME, "a CNAME at the zone apex conflicts with the SOA and NS records; use an ALIAS/flattening feature or A/AAAA records")
		}
		if len(cnames) > 1 {
			l.add(Error, "multiple-cname", name, dns.TypeCNAME, "%d CNAME records at the same name; only one is allowed", len(cnames))
		}
		var others []string
		seen := map[uint16]bool{}
		for _, rr := range l.byName[name] {
			t := rr.Header().Rrtype
			if !ignoredWithCNAME[t] && !seen[t] {
				seen[t] = true
				others = append(others, dns.TypeToString[t])
			}
		}
		if len(others) > 0 && name != l.z.Origin {
			l.add(Error, "cname-and-other-data", name, dns.TypeCNAME, "CNAME cannot coexist with other records (%s) at the same name (RFC 1034 section 3.6.2)", strings.Join(others, ", "))
		}
	}
}

func (l *linter) checkOccluded() {
	for _, name := range sortedNames(l.byName) {
		d := l.delegatedAt(name)
		if d == "" {
			continue
		}
		for _, rr := range l.byName[name] {
			t := rr.Header().Rrtype
			if name == d && (t == dns.TypeNS || t == dns.TypeDS) {
				continue
			}
			if t == dns.TypeA || t == dns.TypeAAAA {
				continue // glue, checked separately
			}
			l.add(Warning, "occluded", name, t, "%s record at %s is below the delegation to %s and will not be served", dns.TypeToString[t], name, d)
		}
	}
}

// commonTLDs is used to spot "mail.example.com.example.com." style names.
var commonTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "io": true, "info": true, "biz": true,
	"vn": true, "uk": true, "de": true, "jp": true, "cn": true, "au": true, "fr": true,
	"nl": true, "ru": true, "br": true, "in": true, "eu": true, "us": true, "ca": true,
	"co": true, "me": true, "dev": true, "app": true, "cloud": true, "xyz": true,
}

func ipv4Prefix(name string) bool {
	labels := dns.SplitDomainName(name)
	if len(labels) < 4 {
		return false
	}
	return net.ParseIP(strings.Join(labels[:4], ".")).To4() != nil
}

func (l *linter) target(rr dns.RR) (string, bool) {
	switch v := rr.(type) {
	case *dns.MX:
		return v.Mx, true
	case *dns.NS:
		return v.Ns, true
	case *dns.CNAME:
		return v.Target, true
	case *dns.SRV:
		return v.Target, true
	case *dns.DNAME:
		return v.Target, true
	case *dns.PTR:
		return v.Ptr, true
	}
	return "", false
}

func (l *linter) checkTargets() {
	origin := l.z.Origin
	for _, rr := range l.z.Records {
		target, ok := l.target(rr)
		if !ok {
			continue
		}
		h := rr.Header()
		name := dns.CanonicalName(h.Name)
		t := h.Rrtype
		target = dns.CanonicalName(target)
		tname := dns.TypeToString[t]

		if target == "." {
			switch t {
			case dns.TypeMX:
				if len(l.rrsets[rrsetKey{name, dns.TypeMX}]) > 1 {
					l.add(Error, "null-mx-with-others", name, t, "a null MX (\".\") must be the only MX record at the name (RFC 7505)")
				}
			case dns.TypeSRV:
			default:
				l.add(Error, "root-target", name, t, "%s points at the root name \".\"", tname)
			}
			continue
		}

		if ipv4Prefix(target) && (dns.CountLabel(target) == 4 || l.inZone(target)) {
			l.add(Error, "target-is-address", name, t, "%s target %s looks like an IP address; %s records must point to a host name", tname, target, tname)
			continue
		}

		if l.inZone(target) && target != origin {
			rest := strings.TrimSuffix(target, "."+origin)
			labels := dns.SplitDomainName(rest)
			last := ""
			if len(labels) > 0 {
				last = strings.ToLower(labels[len(labels)-1])
			}
			if dns.IsSubDomain(origin, rest+".") || (len(labels) > 1 && commonTLDs[last]) {
				l.add(Warning, "missing-trailing-dot", name, t, "%s target %s repeats the origin; did you forget the trailing dot after %s?", tname, target, rest)
				continue
			}
		}

		if t == dns.TypePTR || t == dns.TypeDNAME || !l.inZone(target) {
			continue
		}
		if d := l.delegatedAt(target); d != "" {
			continue // resolved by the child zone; glue is checked separately
		}
		if t != dns.TypeCNAME && l.has(target, dns.TypeCNAME) {
			l.add(Error, "target-is-cname", name, t, "%s target %s is a CNAME; %s must point to a name with A/AAAA records (RFC 2181 section 10.3)", tname, target, tname)
			continue
		}
		if !l.has(target, dns.TypeA, dns.TypeAAAA) && !l.has(target, dns.TypeCNAME) {
			sev := Warning
			if t == dns.TypeNS && name == origin {
				sev = Error
			}
			if t == dns.TypeCNAME && len(l.byName[target]) > 0 {
				continue // alias to a name that has other data (TXT, MX...)
			}
			l.add(sev, "dangling-target", name, t, "%s target %s is inside the zone but has no A or AAAA record", tname, target)
		}
	}
}

func (l *linter) checkGlue() {
	for _, d := range l.delegations {
		for _, rr := range l.rrsets[rrsetKey{d, dns.TypeNS}] {
			ns := dns.CanonicalName(rr.(*dns.NS).Ns)
			if dns.IsSubDomain(d, ns) && !l.has(ns, dns.TypeA, dns.TypeAAAA) {
				l.add(Error, "missing-glue", d, dns.TypeNS, "delegation to %s uses in-bailiwick name server %s, which needs an A or AAAA glue record", d, ns)
			}
		}
	}
}

func (l *linter) checkRRsets() {
	keys := make([]rrsetKey, 0, len(l.rrsets))
	for k := range l.rrsets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].name != keys[j].name {
			return keys[i].name < keys[j].name
		}
		return keys[i].rtype < keys[j].rtype
	})
	for _, k := range keys {
		set := l.rrsets[k]
		ttls := map[uint32]bool{}
		for i, rr := range set {
			ttls[rr.Header().Ttl] = true
			for j := 0; j < i; j++ {
				if dns.IsDuplicate(rr, set[j]) {
					l.add(Warning, "duplicate-record", k.name, k.rtype, "duplicate record: %s", rr.String())
					break
				}
			}
		}
		if len(ttls) > 1 {
			var list []string
			for ttl := range ttls {
				list = append(list, strconv.FormatUint(uint64(ttl), 10))
			}
			sort.Strings(list)
			l.add(Warning, "ttl-mismatch", k.name, k.rtype, "records in one RRset have different TTLs (%s); resolvers use the lowest (RFC 2181 section 5.2)", strings.Join(list, ", "))
		}
	}
}

func txtValue(rr dns.RR) (string, bool) {
	switch v := rr.(type) {
	case *dns.TXT:
		return strings.Join(v.Txt, ""), true
	case *dns.SPF:
		return strings.Join(v.Txt, ""), true
	}
	return "", false
}

func (l *linter) checkTXT() {
	for _, name := range sortedNames(l.byName) {
		spf, dmarc := 0, 0
		for _, rr := range l.byName[name] {
			if rr.Header().Rrtype == dns.TypeSPF {
				l.add(Warning, "spf-rr-type", name, dns.TypeSPF, "the SPF record type (99) is obsolete (RFC 7208 section 3.1); publish the policy as TXT only")
				continue
			}
			v, ok := txtValue(rr)
			if !ok {
				continue
			}
			lower := strings.ToLower(v)
			if lower == "v=spf1" || strings.HasPrefix(lower, "v=spf1 ") {
				spf++
			}
			if strings.HasPrefix(name, "_dmarc.") {
				dmarc++
				if !strings.HasPrefix(v, "v=DMARC1") {
					l.add(Error, "dmarc-syntax", name, dns.TypeTXT, "DMARC record must start with \"v=DMARC1\" (exact case), got %q", truncate(v, 40))
				}
			}
		}
		if spf > 1 {
			l.add(Error, "multiple-spf", name, dns.TypeTXT, "%d SPF policies at the same name; receivers treat this as a permanent error (RFC 7208 section 3.2)", spf)
		}
		if dmarc > 1 {
			l.add(Error, "multiple-dmarc", name, dns.TypeTXT, "%d TXT records at a _dmarc name; receivers ignore DMARC when there is more than one", dmarc)
		}
	}
}

var caaTags = map[string]bool{"issue": true, "issuewild": true, "iodef": true, "issuemail": true, "issuevmc": true, "contactemail": true, "contactphone": true}

func (l *linter) checkCAA() {
	for _, rr := range l.z.Records {
		caa, ok := rr.(*dns.CAA)
		if !ok {
			continue
		}
		name := dns.CanonicalName(caa.Hdr.Name)
		if caa.Flag != 0 && caa.Flag != 128 {
			l.add(Warning, "caa-flag", name, dns.TypeCAA, "CAA flag %d is unusual; only 0 and 128 (critical) are defined", caa.Flag)
		}
		if !caaTags[strings.ToLower(caa.Tag)] {
			sev := Warning
			if caa.Flag&128 != 0 {
				sev = Error // an unknown critical tag blocks all issuance
			}
			l.add(sev, "caa-tag", name, dns.TypeCAA, "unknown CAA tag %q", caa.Tag)
		}
	}
}

func sortedNames(m map[string][]dns.RR) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

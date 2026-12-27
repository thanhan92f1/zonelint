// Command zonelint checks DNS zone files for mistakes before they are
// loaded into a name server.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/thanhan92f1/zonelint"
)

var version = "dev"

const (
	exitOK       = 0
	exitProblems = 1
	exitUsage    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type fileReport struct {
	File     string             `json:"file"`
	Origin   string             `json:"origin"`
	Records  int                `json:"records"`
	Error    string             `json:"error,omitempty"`
	Findings []zonelint.Finding `json:"findings"`
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("zonelint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	origin := fs.String("origin", "", "zone apex, e.g. example.com (default: guessed from the file name)")
	asJSON := fs.Bool("json", false, "print findings as JSON")
	strict := fs.Bool("strict", false, "exit 1 on warnings as well as errors")
	quiet := fs.Bool("quiet", false, "hide info findings and files without problems")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: zonelint [flags] zonefile... (- for stdin, requires -origin)")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *showVersion {
		fmt.Fprintln(stdout, "zonelint", version)
		return exitOK
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return exitUsage
	}
	if fs.NArg() > 1 && *origin != "" {
		fmt.Fprintln(stderr, "zonelint: -origin applies to a single file; lint files one at a time or name them after their zone")
		return exitUsage
	}

	status := exitOK
	var reports []fileReport
	for _, file := range fs.Args() {
		rep := lintFile(file, *origin, stdin)
		if rep.Error != "" {
			status = exitUsage
		}
		for _, f := range rep.Findings {
			if f.Severity == zonelint.Error || (*strict && f.Severity == zonelint.Warning) {
				if status == exitOK {
					status = exitProblems
				}
			}
		}
		reports = append(reports, rep)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(reports)
		return status
	}
	for _, rep := range reports {
		if rep.Error != "" {
			fmt.Fprintf(stderr, "%s: %s\n", rep.File, rep.Error)
			continue
		}
		shown := 0
		for _, f := range rep.Findings {
			if *quiet && f.Severity == zonelint.Info {
				continue
			}
			shown++
			where := f.Name
			if f.Type != "" {
				where += " " + f.Type
			}
			fmt.Fprintf(stdout, "%s: %s: %s [%s] %s\n", rep.File, f.Severity, where, f.Code, f.Message)
		}
		if shown == 0 && !*quiet {
			fmt.Fprintf(stdout, "%s: OK (%s, %d records)\n", rep.File, rep.Origin, rep.Records)
		}
	}
	return status
}

func lintFile(file, origin string, stdin io.Reader) fileReport {
	rep := fileReport{File: file, Findings: []zonelint.Finding{}}
	if origin == "" {
		origin = guessOrigin(file)
	}
	if origin == "" {
		rep.Error = "cannot guess the zone origin from the file name; pass -origin"
		return rep
	}
	var r io.Reader
	if file == "-" {
		r = stdin
	} else {
		f, err := os.Open(file)
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		defer f.Close()
		r = f
	}
	z, err := zonelint.Parse(r, origin, file)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Origin = z.Origin
	rep.Records = len(z.Records)
	rep.Findings = zonelint.Lint(z, zonelint.Options{})
	return rep
}

// guessOrigin derives the zone name from common file naming schemes:
// example.com.zone, example.com.db, db.example.com, example.com.
func guessOrigin(file string) string {
	if file == "-" {
		return ""
	}
	base := filepath.Base(file)
	base = strings.TrimPrefix(base, "db.")
	for _, suffix := range []string{".zone", ".db", ".hosts", ".txt", ".signed"} {
		base = strings.TrimSuffix(base, suffix)
	}
	if !strings.Contains(strings.TrimSuffix(base, "."), ".") {
		return ""
	}
	return base
}

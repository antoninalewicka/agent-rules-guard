// Command agent-rules-guard scans AI agent instruction files for hidden payloads.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/antoninalewicka/agent-rules-guard/internal/config"
	"github.com/antoninalewicka/agent-rules-guard/internal/discover"
	"github.com/antoninalewicka/agent-rules-guard/internal/format"
	"github.com/antoninalewicka/agent-rules-guard/internal/rules"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agent-rules-guard", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		formatFlag  = fs.String("format", "text", "output format: text, json, sarif")
		configFlag  = fs.String("config", "", "path to .agent-rules-guard.yaml configuration file")
		failOnFlag  = fs.String("fail-on", "error", "minimum severity that causes exit code 1: error, warning, info, never")
		noColorFlag = fs.Bool("no-color", false, "disable ANSI colors in text output")
		versionFlag = fs.Bool("version", false, "print version and exit")
	)

	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: agent-rules-guard [flags] [file|dir ...]")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	if *versionFlag {
		_, _ = fmt.Fprintf(stdout, "agent-rules-guard %s\n", version)
		return exitOK
	}

	outFormat := strings.ToLower(strings.TrimSpace(*formatFlag))
	switch outFormat {
	case "text", "json", "sarif":
	default:
		_, _ = fmt.Fprintf(stderr, "agent-rules-guard: invalid --format %q (expected text, json, or sarif)\n", *formatFlag)
		return exitError
	}

	threshold, neverFail, err := parseFailOn(*failOnFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-rules-guard: %v\n", err)
		return exitError
	}

	cfg, err := loadConfig(*configFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-rules-guard: %v\n", err)
		return exitError
	}

	files, err := discover.Find(fs.Args(), cfg.ExtraFiles...)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-rules-guard: %v\n", err)
		return exitError
	}

	runner := rules.NewRunner(rules.All()...).WithConfig(cfg)
	findings, err := runner.RunPaths(files)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-rules-guard: %v\n", err)
		return exitError
	}

	if err := writeOutput(stdout, outFormat, findings, runner.Rules(), *noColorFlag); err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-rules-guard: write output: %v\n", err)
		return exitError
	}

	if !neverFail && rules.HasFindingsAtOrAbove(findings, threshold) {
		return exitFindings
	}
	return exitOK
}

func loadConfig(path string) (*config.Config, error) {
	if path != "" {
		return config.LoadFile(path)
	}
	cfg, err := config.LoadFile(config.DefaultFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &config.Config{}, nil
		}
		return nil, err
	}
	return cfg, nil
}

func parseFailOn(raw string) (rules.Severity, bool, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "never" {
		return "", true, nil
	}
	sev, err := rules.ParseSeverity(v)
	if err != nil {
		return "", false, fmt.Errorf("invalid --fail-on %q (expected error, warning, info, or never)", raw)
	}
	return sev, false, nil
}

func writeOutput(w io.Writer, outFormat string, findings []rules.Finding, allRules []rules.Rule, noColor bool) error {
	switch outFormat {
	case "text":
		return format.WriteText(w, findings, useColor(w, noColor))
	case "json":
		return format.WriteJSON(w, findings)
	case "sarif":
		return format.WriteSARIF(w, findings, allRules, version)
	default:
		return fmt.Errorf("unsupported format %q", outFormat)
	}
}

func useColor(w io.Writer, noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

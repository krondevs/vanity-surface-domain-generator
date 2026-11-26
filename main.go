package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func main() {
	var (
		prefix  string
		outDir  string
		count   int
		threads int
		force   bool
		quiet   bool
	)

	fs := flag.NewFlagSet("vanity-gen", flag.ExitOnError)
	fs.StringVar(&prefix, "p", "", "prefix to mine (base32 alphabet: a-z, 2-7)")
	fs.StringVar(&prefix, "prefix", "", "prefix to mine (base32 alphabet: a-z, 2-7)")
	fs.StringVar(&outDir, "o", ".", "output directory")
	fs.StringVar(&outDir, "out", ".", "output directory")
	fs.IntVar(&count, "n", 1, "number of domains to generate")
	fs.IntVar(&count, "count", 1, "number of domains to generate")
	fs.IntVar(&threads, "t", runtime.NumCPU(), "worker threads")
	fs.IntVar(&threads, "threads", runtime.NumCPU(), "worker threads")
	fs.BoolVar(&force, "f", false, "overwrite existing folders")
	fs.BoolVar(&force, "force", false, "overwrite existing folders")
	fs.BoolVar(&quiet, "q", false, "quiet output")
	fs.BoolVar(&quiet, "quiet", false, "quiet output")
	fs.Usage = usage(fs)
	fs.Parse(os.Args[1:])

	if prefix == "" {
		fs.Usage()
		fatal("a prefix is required (-p/--prefix)")
	}
	if count < 1 {
		fatal("-n/--count must be >= 1")
	}
	if threads < 1 {
		threads = runtime.NumCPU()
	}

	norm, changed, err := normalizePrefix(prefix)
	if err != nil {
		fatal(err)
	}
	if norm == "" {
		fatal("empty prefix after normalization")
	}
	if !quiet {
		if changed {
			fmt.Fprintf(os.Stderr, "note: prefix %q normalized to %q\n", prefix, norm)
		}
		if len(norm) >= 6 {
			fmt.Fprintf(os.Stderr, "warning: a %d-character prefix can take a very long time (see README)\n", len(norm))
		}
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var counter = newCounters(threads)
	if !quiet {
		fmt.Fprintf(os.Stderr, "mining %q with %d thread(s)...\n", norm+"*", threads)
		go reportProgress(ctx, counter)
	}

	startAll := time.Now()
	for generated := 1; generated <= count; generated++ {
		start := counter.total()
		m, err := mineOnce(ctx, []byte(norm), threads, counter)
		if err != nil {
			fmt.Fprintln(os.Stderr, "aborted")
			os.Exit(1)
		}
		attempts := counter.total() - start
		dir := filepath.Join(outDir, m.name)
		if err := writeIdentity(dir, m, prefix, norm, attempts, threads, force); err != nil {
			fatal(err)
		}
		fmt.Printf("[%d/%d] found after %s attempts: %s\n", generated, count, humanUint(attempts), m.name)
		if !quiet {
			fmt.Printf("      -> %s/\n", dir)
		}
	}
	if !quiet {
		fmt.Fprintf(os.Stderr, "done in %s (%s total attempts)\n", time.Since(startAll).Round(time.Millisecond), humanUint(counter.total()))
	}
}

func normalizePrefix(p string) (string, bool, error) {
	original := p
	p = strings.ToLower(p)
	var b strings.Builder
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= '2' && r <= '7':
			b.WriteRune(r)
		case r == '0':
			b.WriteByte('o')
		case r == '1':
			b.WriteByte('i')
		case r == '8':
			b.WriteByte('b')
		case r == '9':
			b.WriteByte('g')
		default:
			return "", false, fmt.Errorf("invalid character %q (allowed: a-z 2-7; 0/1/8/9 are mapped to o/i/b/g)", string(r))
		}
	}
	result := b.String()
	return result, result != original, nil
}

func writeIdentity(dir string, m match, rawPrefix, prefix string, attempts uint64, threads int, force bool) error {
	if !force {
		if _, err := os.Stat(dir); err == nil {
			return fmt.Errorf("%s already exists (use -f/--force to overwrite)", dir)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.key"), m.priv, 0o600); err != nil {
		return err
	}
	pub := m.priv.Public().(ed25519.PublicKey)
	pubLine := "ed25519:" + hex.EncodeToString(pub) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "public.key"), []byte(pubLine), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "hostname"), []byte(m.name+"\n"), 0o644); err != nil {
		return err
	}
	info := fmt.Sprintf(
		"name: %s\npublic key: ed25519:%s\nprefix: %s\nnormalized prefix: %s\nattempts: %d\nthreads: %d\ngenerated: %s\n",
		m.name, hex.EncodeToString(pub), rawPrefix, prefix, attempts, threads,
		time.Now().UTC().Format(time.RFC3339),
	)
	return os.WriteFile(filepath.Join(dir, "info.txt"), []byte(info), 0o644)
}

func reportProgress(ctx context.Context, counter *counters) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	last := uint64(0)
	lastTime := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			cur := counter.total()
			elapsed := now.Sub(lastTime).Seconds()
			rate := 0.0
			if elapsed > 0 {
				rate = float64(cur-last) / elapsed
			}
			fmt.Fprintf(os.Stderr, "  attempts %s (%.0f/s)\n", humanUint(cur), rate)
			last = cur
			lastTime = now
		}
	}
}

func humanUint(n uint64) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
		if len(s) > pre {
			b.WriteByte(',')
		}
	}
	for i := pre; i < len(s); i += 3 {
		b.WriteString(s[i : i+3])
		if i+3 < len(s) {
			b.WriteByte(',')
		}
	}
	return b.String()
}

func usage(fs *flag.FlagSet) func() {
	return func() {
		fmt.Fprintf(os.Stderr, "vanity-gen - mine .surface domains with a chosen prefix\n\n")
		fmt.Fprintf(os.Stderr, "usage:\n  vanity-gen -p <prefix> [-n count] [-o dir] [-t threads] [-f] [-q]\n\n")
		fs.PrintDefaults()
	}
}

func fatal(v any) {
	fmt.Fprintf(os.Stderr, "vanity-gen: %v\n", v)
	os.Exit(1)
}

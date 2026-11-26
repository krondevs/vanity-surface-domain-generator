package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

func TestDeriveIDFormat(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	id := deriveID(pub)
	if len(id) != 16 {
		t.Fatalf("expected 16-char id, got %d (%q)", len(id), id)
	}
	for _, r := range id {
		if !strings.ContainsRune(base32Alphabet, r) {
			t.Fatalf("id %q has invalid base32 char %q", id, string(r))
		}
	}
	if name := deriveName(pub); name != id+".surface" {
		t.Fatalf("unexpected name %q", name)
	}
}

func TestDeriveIDMatchesManual(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	want := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:10]))
	if got := deriveID(pub); got != want {
		t.Fatalf("deriveID = %q, want %q", got, want)
	}
}

func TestNormalizePrefix(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		changed bool
		wantErr bool
	}{
		{"blog", "blog", false, false},
		{"Blog", "blog", true, false},
		{"app1", "appi", true, false},
		{"test0", "testo", true, false},
		{"b8", "bb", true, false},
		{"g9", "gg", true, false},
		{"web3", "web3", false, false},
		{"bad-!", "", true, true},
	}
	for _, c := range cases {
		got, changed, err := normalizePrefix(c.in)
		if c.wantErr {
			if err == nil {
				t.Fatalf("normalizePrefix(%q) expected error", c.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("normalizePrefix(%q) error: %v", c.in, err)
		}
		if got != c.want || changed != c.changed {
			t.Fatalf("normalizePrefix(%q) = %q,%v want %q,%v", c.in, got, changed, c.want, c.changed)
		}
	}
}

func TestMineOnceFindsPrefix(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := newCounters(4)
	m, err := mineOnce(ctx, []byte("a"), 4, c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(deriveID(m.priv.Public().(ed25519.PublicKey)), "a") {
		t.Fatalf("mined name %q does not match prefix", m.name)
	}
	if !strings.HasSuffix(m.name, surfaceSuffix) {
		t.Fatalf("name %q missing suffix", m.name)
	}
	if len(m.priv) != ed25519.PrivateKeySize {
		t.Fatalf("unexpected private key size %d", len(m.priv))
	}
	if c.total() == 0 {
		t.Fatal("expected at least one attempt")
	}
}

func TestEncodeIDMatchesStdlib(t *testing.T) {
	for i := 0; i < 512; i++ {
		var sum [32]byte
		rand.Read(sum[:])
		got := encodeID(&sum)
		want := strings.ToLower(base32NoPad.EncodeToString(sum[:10]))
		if string(got[:]) != want {
			t.Fatalf("encodeID(%x) = %q, want %q", sum[:10], got[:], want)
		}
	}
}

func TestFastKeygenMatchesStdlib(t *testing.T) {
	scalar := edwards25519.NewScalar()
	point := edwards25519.NewIdentityPoint()
	for i := 0; i < 64; i++ {
		var seed [32]byte
		rand.Read(seed[:])
		want := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
		h := sha512.Sum512(seed[:])
		if _, err := scalar.SetBytesWithClamping(h[:32]); err != nil {
			t.Fatal(err)
		}
		point.ScalarBaseMult(scalar)
		if got := point.Bytes(); !bytes.Equal(got, want) {
			t.Fatalf("seed %x: got %x, want %x", seed, got, want)
		}
	}
}

func BenchmarkIDFromSeed(b *testing.B) {
	var seed [32]byte
	rand.Read(seed[:])
	scalar := edwards25519.NewScalar()
	point := edwards25519.NewIdentityPoint()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = idFromSeed(&seed, scalar, point)
	}
}

func TestWriteIdentityHonorsForce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "test.surface")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	m := match{priv: priv, name: deriveName(pub)}
	if err := writeIdentity(dir, m, "test", "test", 1, 1, false); err == nil {
		t.Fatal("expected error when the folder already exists without force")
	}
	if err := writeIdentity(dir, m, "test", "test", 1, 1, true); err != nil {
		t.Fatalf("force write failed: %v", err)
	}
	for _, f := range []string{"hostname", "secret.key", "public.key", "info.txt"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}
}

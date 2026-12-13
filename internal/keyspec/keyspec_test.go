// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mattia Cabrini

package keyspec

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseAccepts(t *testing.T) {
	cases := []struct {
		name, keyType, keyBits string
		want                   Spec
	}{
		{"nothing stated", "", "", Spec{}},
		{"ed25519 has one size", "ed25519", "", Spec{Ed25519, 256}},
		{"ed25519 may state it", "ed25519", "256", Spec{Ed25519, 256}},
		{"ec defaults to the floor", "ec", "", Spec{EC, 384}},
		{"the type is case-insensitive", "EC", "384", Spec{EC, 384}},
		{"the other allowed curve", "ec", "521", Spec{EC, 521}},
		{"rsa defaults to the floor", "rsa", "", Spec{RSA, 4096}},
		{"rsa above the floor", "RSA", "8192", Spec{RSA, 8192}},
	}
	for _, c := range cases {
		got, err := Parse(c.keyType, c.keyBits)
		if err != nil {
			t.Errorf("%s: Parse(%q, %q): %v", c.name, c.keyType, c.keyBits, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: Parse(%q, %q) = %v, want %v", c.name, c.keyType, c.keyBits, got, c.want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	cases := []struct {
		name, keyType, keyBits, want string
	}{
		{"ec below the floor", "ec", "256", "never below 384"},
		{"ec off-curve", "ec", "512", "must be 384 or 521"},
		{"rsa below the floor", "rsa", "2048", "never below 4096"},
		{"rsa absurdly large", "rsa", "409600", "between 4096 and 16384"},
		{"unknown type", "dsa", "1024", "'key-type' must be"},
		{"bits without a type", "", "4096", "needs a 'key-type'"},
		{"bits not a number", "rsa", "many", "must be an integer"},
		{"ed25519 with a size", "ed25519", "4096", "does not apply"},
	}
	for _, c := range cases {
		_, err := Parse(c.keyType, c.keyBits)
		if err == nil {
			t.Errorf("%s: Parse(%q, %q) succeeded, want an error", c.name, c.keyType, c.keyBits)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
}

// TestOf checks that the size reported for a key comes from the key itself,
// which is the whole point of the run-time check: an RSA key is sized by its
// modulus, not by what the configuration claims.
func TestOf(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// 2048 bits: deliberately below the floor, and quick to generate.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		key  any
		want Spec
	}{
		{"ed25519", edPub, Spec{Ed25519, 256}},
		{"ecdsa p-384", &ecKey.PublicKey, Spec{EC, 384}},
		{"rsa 2048", &rsaKey.PublicKey, Spec{RSA, 2048}},
	}
	for _, c := range cases {
		pub, err := ssh.NewPublicKey(c.key)
		if err != nil {
			t.Errorf("%s: NewPublicKey: %v", c.name, err)
			continue
		}
		got, err := Of(pub)
		if err != nil {
			t.Errorf("%s: Of: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: Of = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAdvise(t *testing.T) {
	cases := []struct {
		name           string
		stated, actual Spec
		want           string // substring; "" means no advice at all
	}{
		{"agreeing", Spec{EC, 384}, Spec{EC, 384}, ""},
		{"agreeing ed25519", Spec{Ed25519, 256}, Spec{Ed25519, 256}, ""},
		{"nothing stated", Spec{}, Spec{EC, 384}, "add 'key-type: ec' and 'key-bits: 384'"},
		{"nothing stated, ed25519", Spec{}, Spec{Ed25519, 256}, "add 'key-type: ed25519'"},
		{"disagreeing", Spec{RSA, 4096}, Spec{EC, 521}, "states rsa-4096"},
		{"weak rsa", Spec{RSA, 2048}, Spec{RSA, 2048}, "below the 4096-bit floor"},
		{"weak ec, unstated", Spec{}, Spec{EC, 256}, "below the 384-bit floor"},
	}
	for _, c := range cases {
		got := Advise(c.stated, c.actual)
		if c.want == "" {
			if got != "" {
				t.Errorf("%s: Advise = %q, want no advice", c.name, got)
			}
			continue
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: Advise = %q, does not mention %q", c.name, got, c.want)
		}
	}
}

// TestAdviseWeakAndUnstated checks that the two complaints are reported
// together: a weak key whose configuration says nothing needs both the
// regeneration and the missing lines.
func TestAdviseWeakAndUnstated(t *testing.T) {
	got := Advise(Spec{}, Spec{RSA, 1024})
	if !strings.Contains(got, "floor") || !strings.Contains(got, "key-type") {
		t.Errorf("Advise = %q, want both the floor and the missing 'key-type'", got)
	}
}

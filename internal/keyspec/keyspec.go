// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mattia Cabrini

// Package keyspec describes the SSH key a transfer job uses — its type and
// its size in bits — and holds the one strength policy both halves of the
// tool apply: the configuration parser checks what an administrator declares
// in 'key-type:' and 'key-bits:', and the forwarder checks the key it
// actually loaded from disk. The floors are deliberate and not configurable:
// an EC key is never below 384 bits and an RSA key never below 4096.
//
// A declaration is documentation that gets verified, not a generation
// setting — nothing here creates a key. install/keylib.sh repeats the same
// policy for the two scripts that do run ssh-keygen (make config, make
// regen-key); keep the two in sync.
package keyspec

import (
	"crypto/rsa"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// The key types a configuration may name in 'key-type:'.
const (
	Ed25519 = "ed25519" // fixed-size Edwards curve; 'key-bits:' does not apply
	EC      = "ec"      // NIST ECDSA, spelled 'ecdsa' by ssh-keygen
	RSA     = "rsa"
)

// Policy floors, in bits.
const (
	MinECBits  = 384
	MinRSABits = 4096

	// MaxRSABits bounds a typo rather than strength: ssh-keygen would spend
	// hours on an accidental 409600, so a configuration asking for more than
	// this is rejected as the mistake it is.
	MaxRSABits = 16384

	// ec521Bits is the only curve above the floor that ssh-keygen can also
	// produce. P-256 exists but is below the policy, so it is never offered.
	ec521Bits = 521

	// ed25519Bits is the single size an Ed25519 key has; a configuration
	// never needs to state it.
	ed25519Bits = 256
)

// Spec is a key type together with its size in bits. The zero Spec means
// "not stated", which is what a configuration carrying neither 'key-type:'
// nor 'key-bits:' yields.
type Spec struct {
	Type string
	Bits int
}

// Stated reports whether the Spec says anything at all.
func (s Spec) Stated() bool { return s.Type != "" }

// String renders a Spec the way the warnings and the documentation name a
// key: "ec-384", "rsa-4096", "ed25519".
func (s Spec) String() string {
	switch {
	case !s.Stated():
		return "unstated"
	case s.Type == Ed25519:
		return Ed25519
	default:
		return fmt.Sprintf("%s-%d", s.Type, s.Bits)
	}
}

// Parse validates a configuration's 'key-type:' and 'key-bits:' values and
// fills in the size when only the type is given. The type is matched
// case-insensitively, so 'EC' and 'ec' are the same key. Both values empty
// yields the zero Spec: such a job simply does not state which key it uses,
// which the forwarder reports once it has read the key itself.
func Parse(keyType, keyBits string) (Spec, error) {
	spec := Spec{Type: strings.ToLower(keyType)}
	if spec.Type == "" {
		if keyBits != "" {
			return Spec{}, fmt.Errorf("'key-bits' needs a 'key-type' to go with it")
		}
		return Spec{}, nil
	}
	if keyBits != "" {
		n, err := strconv.Atoi(keyBits)
		if err != nil {
			return Spec{}, fmt.Errorf("'key-bits' must be an integer, got '%s'", keyBits)
		}
		spec.Bits = n
	}

	switch spec.Type {
	case Ed25519:
		if spec.Bits != 0 && spec.Bits != ed25519Bits {
			return Spec{}, fmt.Errorf("'key-bits' does not apply to an '%s' key (it is always %d), got %d",
				Ed25519, ed25519Bits, spec.Bits)
		}
		spec.Bits = ed25519Bits
	case EC:
		if spec.Bits == 0 {
			spec.Bits = MinECBits
		}
		if spec.Bits != MinECBits && spec.Bits != ec521Bits {
			return Spec{}, fmt.Errorf("'key-bits' for an '%s' key must be %d or %d (never below %d), got %d",
				EC, MinECBits, ec521Bits, MinECBits, spec.Bits)
		}
	case RSA:
		if spec.Bits == 0 {
			spec.Bits = MinRSABits
		}
		if spec.Bits < MinRSABits || spec.Bits > MaxRSABits {
			return Spec{}, fmt.Errorf("'key-bits' for an '%s' key must be between %d and %d (never below %d), got %d",
				RSA, MinRSABits, MaxRSABits, MinRSABits, spec.Bits)
		}
	default:
		return Spec{}, fmt.Errorf("'key-type' must be '%s', '%s' or '%s', got '%s'", Ed25519, EC, RSA, keyType)
	}
	return spec, nil
}

// Of reports the type and size of the key the forwarder actually loaded,
// read from its public half. An algorithm it cannot size yields an error
// rather than a guess: a warning that misstates the key would be worse than
// no warning at all.
func Of(pub ssh.PublicKey) (Spec, error) {
	switch pub.Type() {
	case ssh.KeyAlgoED25519:
		return Spec{Type: Ed25519, Bits: ed25519Bits}, nil
	case ssh.KeyAlgoECDSA256:
		return Spec{Type: EC, Bits: 256}, nil
	case ssh.KeyAlgoECDSA384:
		return Spec{Type: EC, Bits: MinECBits}, nil
	case ssh.KeyAlgoECDSA521:
		return Spec{Type: EC, Bits: ec521Bits}, nil
	case ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
		// Only the modulus states an RSA key's strength, and it is reachable
		// solely through the crypto key behind the ssh wrapper.
		crypt, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return Spec{}, fmt.Errorf("cannot determine the size of this '%s' key", pub.Type())
		}
		rsaPub, ok := crypt.CryptoPublicKey().(*rsa.PublicKey)
		if !ok {
			return Spec{}, fmt.Errorf("cannot determine the size of this '%s' key", pub.Type())
		}
		return Spec{Type: RSA, Bits: rsaPub.N.BitLen()}, nil
	}
	return Spec{}, fmt.Errorf("unsupported key type '%s'", pub.Type())
}

// Advise compares what a configuration states with the key that was actually
// loaded and returns what the administrator should be told, or "" when there
// is nothing to say. It never blocks a transfer: the key on disk is whatever
// it is, and a job that is moving files keeps moving them while its
// configuration is being put right.
func Advise(stated, actual Spec) string {
	var parts []string
	if weak := weakness(actual); weak != "" {
		parts = append(parts, weak)
	}
	switch {
	case !stated.Stated():
		parts = append(parts, fmt.Sprintf("the configuration does not state it: add 'key-type: %s'%s",
			actual.Type, bitsLine(actual)))
	case stated != actual:
		parts = append(parts, fmt.Sprintf("the configuration states %s instead: correct those lines, or replace the key with 'make regen-key'",
			stated))
	}
	return strings.Join(parts, "; ")
}

// weakness reports how a key falls short of the policy floors, or "" when it
// meets them. An Ed25519 key has no floor to fall short of.
func weakness(s Spec) string {
	switch {
	case s.Type == EC && s.Bits < MinECBits:
		return fmt.Sprintf("below the %d-bit floor for EC keys: replace it with 'make regen-key'", MinECBits)
	case s.Type == RSA && s.Bits < MinRSABits:
		return fmt.Sprintf("below the %d-bit floor for RSA keys: replace it with 'make regen-key'", MinRSABits)
	}
	return ""
}

// bitsLine renders the 'key-bits:' line that belongs next to a Spec's type,
// or "" for a type that has only one size.
func bitsLine(s Spec) string {
	if s.Type == Ed25519 {
		return ""
	}
	return fmt.Sprintf(" and 'key-bits: %d'", s.Bits)
}

#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mattia Cabrini
#
# Shared helpers for the two scripts that create SSH keys — config.sh
# (`make config`) and regen-key.sh (`make regen-key`): the prompts, the
# key-strength policy and the ssh-keygen invocations. This file is sourced,
# never executed on its own.
#
# The policy below is the one internal/keyspec enforces on the Go side; keep
# the two in sync. An EC key is never below 384 bits and an RSA key never
# below 4096.

KEY_MIN_EC_BITS=384
KEY_MAX_EC_BITS=521
KEY_MIN_RSA_BITS=4096
# An upper bound on RSA guards a typo, not strength: ssh-keygen would spend
# hours on an accidental 409600.
KEY_MAX_RSA_BITS=16384
KEY_ED25519_BITS=256

# ask PROMPT DEFAULT -> the reply, or DEFAULT when the reply is empty.
# Prompts on /dev/tty so it works even when stdin is not a terminal.
ask() {
	local reply
	if [ -n "$2" ]; then
		printf '%s [%s]: ' "$1" "$2" >/dev/tty
	else
		printf '%s: ' "$1" >/dev/tty
	fi
	IFS= read -r reply </dev/tty || reply=''
	printf '%s' "${reply:-$2}"
}

# confirm PROMPT -> true only when the user answers yes.
confirm() {
	case $(ask "$1" '') in
	[Yy]*) return 0 ;;
	*) return 1 ;;
	esac
}

# key_default_bits TYPE -> the size to use when none is stated.
key_default_bits() {
	case $1 in
	ed25519) printf '%s' "$KEY_ED25519_BITS" ;;
	ec) printf '%s' "$KEY_MIN_EC_BITS" ;;
	rsa) printf '%s' "$KEY_MIN_RSA_BITS" ;;
	esac
}

# key_algo TYPE -> the name ssh-keygen knows TYPE by, which serves both as its
# -t argument and as the suffix of a default key filename. Callers vet the
# type with key_check_type first.
key_algo() {
	case $1 in
	ed25519) printf 'ed25519' ;;
	ec) printf 'ecdsa' ;;
	rsa) printf 'rsa' ;;
	esac
}

# key_check_type TYPE -> true for a type this tool knows; otherwise prints
# why not and returns false.
key_check_type() {
	case $1 in
	ed25519 | ec | rsa) return 0 ;;
	esac
	echo "Key type must be ed25519, ec or rsa (got '$1')." >&2
	return 1
}

# key_check TYPE BITS -> true when the pair satisfies the policy; otherwise
# prints why not and returns false.
key_check() {
	key_check_type "$1" || return 1
	case ${2:-} in
	'' | *[!0-9]*)
		echo "Key size must be a whole number of bits (got '${2:-}')." >&2
		return 1
		;;
	esac
	case $1 in
	ed25519)
		if [ "$2" -ne "$KEY_ED25519_BITS" ]; then
			echo "An ed25519 key is always $KEY_ED25519_BITS bits; its size cannot be chosen." >&2
			return 1
		fi
		;;
	ec)
		# ssh-keygen's ECDSA curves are 256, 384 and 521 bits; only the two
		# at or above the floor may be used here.
		case $2 in
		"$KEY_MIN_EC_BITS" | "$KEY_MAX_EC_BITS") ;;
		*)
			echo "An ec key must be $KEY_MIN_EC_BITS or $KEY_MAX_EC_BITS bits (never below $KEY_MIN_EC_BITS)." >&2
			return 1
			;;
		esac
		;;
	rsa)
		if [ "$2" -lt "$KEY_MIN_RSA_BITS" ]; then
			echo "An rsa key must be at least $KEY_MIN_RSA_BITS bits (never below)." >&2
			return 1
		fi
		if [ "$2" -gt "$KEY_MAX_RSA_BITS" ]; then
			echo "An rsa key of more than $KEY_MAX_RSA_BITS bits is a typo, not a policy; refusing." >&2
			return 1
		fi
		;;
	esac
	return 0
}

# key_ask TYPE_DEFAULT BITS_DEFAULT: asks for a type and a size until the
# pair satisfies the policy, then leaves them in KEY_TYPE and KEY_BITS.
# BITS_DEFAULT is only suggested while the chosen type is TYPE_DEFAULT; for
# any other type the policy's own default is offered instead.
key_ask() {
	_key_type_default=${1:-ed25519}
	_key_bits_default=${2:-}
	while :; do
		KEY_TYPE=$(ask 'Key type (ed25519, ec, rsa)' "$_key_type_default")
		# The Go side lowercases 'key-type:' too, so 'EC' and 'ec' are one
		# and the same key here as well.
		KEY_TYPE=$(printf '%s' "$KEY_TYPE" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')
		# Reject an unknown type before asking for a size that could not
		# apply to it anyway.
		key_check_type "$KEY_TYPE" || continue
		if [ "$KEY_TYPE" = "$_key_type_default" ] && [ -n "$_key_bits_default" ]; then
			_key_bits_suggest=$_key_bits_default
		else
			_key_bits_suggest=$(key_default_bits "$KEY_TYPE")
		fi
		if [ "$KEY_TYPE" = ed25519 ]; then
			KEY_BITS=$KEY_ED25519_BITS
		else
			KEY_BITS=$(ask "Key size in bits (ec: $KEY_MIN_EC_BITS or $KEY_MAX_EC_BITS; rsa: $KEY_MIN_RSA_BITS or more)" "$_key_bits_suggest")
		fi
		key_check "$KEY_TYPE" "$KEY_BITS" && break
	done
}

# key_conf_lines TYPE BITS: prints the 'key-type:'/'key-bits:' lines that
# describe such a key in a service configuration. An ed25519 key has a single
# size, so stating it would say nothing and the line is left out.
key_conf_lines() {
	printf 'key-type: %s\n' "$1"
	if [ "$1" != ed25519 ]; then
		printf 'key-bits: %s\n' "$2"
	fi
}

# key_generate TYPE BITS PATH COMMENT: writes a fresh key pair at PATH,
# creating its directory 0700 and leaving the private half 0600. The
# passphrase is empty on purpose: the key is used unattended from cron.
key_generate() {
	key_check_type "$1" || return 1
	install -d -m 0700 "$(dirname "$3")"
	# An ed25519 key has a single size, so -b would mean nothing to it.
	if [ "$1" = ed25519 ]; then
		ssh-keygen -t "$(key_algo "$1")" -N '' -C "$4" -f "$3"
	else
		ssh-keygen -t "$(key_algo "$1")" -b "$2" -N '' -C "$4" -f "$3"
	fi
	chmod 0600 "$3"
}

# key_restrict_line PATH: the line to put in the destination account's
# ~/.ssh/authorized_keys — the public key under OpenSSH's 'restrict', which
# denies every forwarding and tty feature the key has no use for.
key_restrict_line() {
	printf 'restrict %s\n' "$(cat "$1.pub")"
}

# key_print_public PATH: prints the public key and the hardened
# authorized_keys line for the destination account. A key that has lost its
# .pub gets it rederived from the private half, so the printout still works.
key_print_public() {
	if [ ! -f "$1.pub" ]; then
		ssh-keygen -y -f "$1" >"$1.pub" || rm -f "$1.pub"
	fi
	if [ ! -f "$1.pub" ]; then
		echo "Warning: $1.pub is missing and could not be derived;" >&2
		echo "print it later with: ssh-keygen -y -f $1" >&2
		return 0
	fi
	echo ''
	echo 'Public key:'
	cat "$1.pub"
	echo ''
	echo 'Hardened line for the destination account ~/.ssh/authorized_keys'
	echo '(a from="<source-address>" prefix tightens it further):'
	key_restrict_line "$1"
	echo ''
}

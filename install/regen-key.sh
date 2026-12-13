#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mattia Cabrini
#
# Replaces a job's SSH key with a freshly generated one (`sudo make
# regen-key`), then records the new type and size in that job's
# configuration so the forwarder stops warning about it.
#
# Plain `make regen-key` lists the jobs and asks which one to do; answering 0
# rotates every one of them, each with its own prompts and its own
# confirmation. JOB=<name> names one outright, for an unattended rotation.
#
# The old private key is REPLACED, not archived: nothing is left behind to
# leak, and nothing is left behind to roll back to either. Between the
# replacement and the installation of the new public key on the destination,
# every run of that job fails authentication — the script says so and asks
# before it touches anything (pass FORCE=yes to answer in advance).
#
# Like config.sh, this is one of the two places that run the OpenSSH client
# tools; the forwarder itself never needs them.

set -eu

NET_SFTP_FORWARDER_CONFDIR=${NET_SFTP_FORWARDER_CONFDIR:-/usr/local/etc/net-sftp-forwarder/conf.d}

. "$(dirname "$0")/keylib.sh"

if [ "$(id -u)" -ne 0 ]; then
	echo 'regen-key.sh: must be run as root (try: sudo make regen-key)' >&2
	exit 1
fi

# list_jobs: the name of every job in the configuration directory, one per
# line, in the order the forwarder itself walks them. The *.conf glob leaves
# out service.conf.sample, and a dotfile — which the forwarder ignores too —
# is never matched by a leading wildcard in the first place.
list_jobs() {
	for _conf in "$NET_SFTP_FORWARDER_CONFDIR"/*.conf; do
		[ -f "$_conf" ] || continue # an unmatched glob is the pattern itself
		basename "$_conf" .conf
	done
}

# conf_get FILE KEY -> the value KEY has in FILE, or empty when it has none.
# Comments and surrounding whitespace are stripped and the last occurrence
# wins, exactly as internal/config reads the same file.
conf_get() {
	awk -v want="$2" '
		{
			sub(/#.*/, "")
			i = index($0, ":")
			if (i == 0) next
			k = substr($0, 1, i - 1)
			v = substr($0, i + 1)
			gsub(/^[ \t]+|[ \t]+$/, "", k)
			gsub(/^[ \t]+|[ \t]+$/, "", v)
			if (k == want) out = v
		}
		END { print out }
	' "$1"
}

# regen_one NAME: one job, end to end — report, ask, warn, replace, record,
# hand over the public key. It returns non-zero instead of exiting when the
# job is left untouched, so rotating every job carries on past one that was
# skipped or could not be read.
regen_one() {
	_name=$1
	_conf="$NET_SFTP_FORWARDER_CONFDIR/$_name.conf"

	_key=$(conf_get "$_conf" key)
	if [ -z "$_key" ]; then
		echo "$_conf has no 'key:' line; fix the configuration first" >&2
		return 1
	fi
	# The forwarder insists on an absolute 'key:' as well; refusing here keeps
	# a relative one from dropping a private key into the current directory.
	case $_key in
	/*) ;;
	*)
		echo "$_conf: 'key:' must be an absolute path, got '$_key'" >&2
		return 1
		;;
	esac
	_type_now=$(conf_get "$_conf" key-type)
	_bits_now=$(conf_get "$_conf" key-bits)
	_dst=$(conf_get "$_conf" dst)

	echo ''
	echo "Job:          $_name ($_conf)"
	echo "Private key:  $_key"
	if [ -n "$_type_now" ]; then
		echo "Configured:   $_type_now${_bits_now:+ ($_bits_now bits)}"
	else
		echo 'Configured:   nothing (the forwarder warns until key-type: is set)'
	fi
	if [ -f "$_key" ]; then
		echo "On disk:      $(ssh-keygen -l -f "$_key" 2>/dev/null || echo 'unreadable')"
	else
		echo 'On disk:      missing'
	fi

	# The job's current setting seeds the prompts, so a plain rotation of the
	# same kind of key is a matter of pressing enter twice.
	key_ask "${_type_now:-ed25519}" "$_bits_now"

	if [ -f "$_key" ]; then
		cat >&2 <<WARNING

WARNING: this replaces the private key
    $_key
with a new $KEY_TYPE key of $KEY_BITS bits. No copy of the old key is kept.
Until the new public key (printed below) is installed in the destination
account's ~/.ssh/authorized_keys, every run of job '$_name' fails to
authenticate and its files stay in the source directory.
WARNING
	else
		printf '\nThe key does not exist yet; a new %s key of %s bits will be created.\n' "$KEY_TYPE" "$KEY_BITS" >&2
	fi

	if [ "${FORCE:-}" != yes ] && ! confirm 'Proceed? [y/N]'; then
		echo "Job '$_name': aborted; its key and configuration are untouched."
		return 1
	fi

	# Everything that changes something, in a subshell with a 'set -e' of its
	# own: a function called from an 'if' runs with the caller's errexit
	# suspended, and a conf must never come to state a key that could not be
	# written.
	#
	# The key is generated beside its target first, so an ssh-keygen that
	# fails or is interrupted leaves the working key in place. The conf then
	# loses whatever it said about the key and states the new truth at the
	# end — the parser does not care where in the file a setting sits, the
	# pattern matches only a line that *is* such a setting, and a
	# commented-out one survives like every other line. Both files are
	# replaced by rename, so neither is ever read half-written.
	_tmp="$(dirname "$_key")/.$(basename "$_key").new"
	_conf_tmp="$NET_SFTP_FORWARDER_CONFDIR/.$_name.conf.regen.$$"
	if ! (
		set -e
		rm -f "$_tmp" "$_tmp.pub"
		key_generate "$KEY_TYPE" "$KEY_BITS" "$_tmp" "net-sftp-forwarder $_name@$(hostname)"
		mv "$_tmp" "$_key"
		mv "$_tmp.pub" "$_key.pub"
		chmod 0600 "$_key"
		chmod 0644 "$_key.pub"
		{
			grep -E -v '^[[:space:]]*key-(type|bits)[[:space:]]*:' "$_conf"
			key_conf_lines "$KEY_TYPE" "$KEY_BITS"
		} >"$_conf_tmp"
		chmod 0640 "$_conf_tmp"
		mv "$_conf_tmp" "$_conf"
	); then
		rm -f "$_tmp" "$_tmp.pub" "$_conf_tmp"
		echo "Job '$_name': failed while replacing the key; check $_key and $_conf." >&2
		return 1
	fi

	echo ''
	echo "Replaced $_key with a new $KEY_TYPE key of $KEY_BITS bits."
	echo "Updated  $_conf with the matching key-type:/key-bits:."
	key_print_public "$_key"
	echo "Install the line above on the destination account, and job"
	echo "'$_name' forwards again from the next minute on."

	# Keep the line for the end-of-run recap, so rotating several jobs does
	# not leave their keys scattered between one another's prompts. The '#'
	# header is a comment in authorized_keys too, so a block can be pasted
	# there as it stands.
	if [ -f "$_key.pub" ]; then
		summary="$summary
# $_name -> $_dst
$(key_restrict_line "$_key")
"
	fi
}

# --- 1. Choose the job, or all of them ---------------------------------------

jobs=$(list_jobs)
if [ -z "$jobs" ]; then
	echo "regen-key.sh: no *.conf jobs in $NET_SFTP_FORWARDER_CONFDIR" >&2
	exit 1
fi

selected=${1:-}
if [ -n "$selected" ]; then
	selected=$(basename "$selected" .conf)
	if ! printf '%s\n' "$jobs" | grep -qxF -- "$selected"; then
		echo "regen-key.sh: no such job: $selected" >&2
		echo 'Existing jobs:' >&2
		printf '%s\n' "$jobs" >&2
		exit 1
	fi
else
	echo "Jobs in $NET_SFTP_FORWARDER_CONFDIR:"
	printf '%s\n' "$jobs" | awk '{ printf "  %d. %s\n", NR, $0 }'
	count=$(printf '%s\n' "$jobs" | awk 'END { print NR }')
	echo ''
	# Deliberately without a default: pressing enter must not start replacing
	# a key, least of all every key at once.
	while :; do
		reply=$(ask "Which job? (1-$count, or 0 for all)" '')
		case $reply in
		'' | *[!0-9]*)
			echo 'Answer with a number.' >&2
			continue
			;;
		esac
		if [ "$reply" -eq 0 ]; then
			selected=$jobs # every job, in the order listed above
			break
		fi
		if [ "$reply" -le "$count" ]; then
			selected=$(printf '%s\n' "$jobs" | sed -n "${reply}p")
			break
		fi
		echo "Pick a number between 0 and $count." >&2
	done
fi

# --- 2. Work through the selection -------------------------------------------

# Fed by here-document rather than by pipe, so the loop runs in this shell —
# regen_one's summary has to survive the iteration — and reading a name never
# splits it on whitespace.
rotated=0
skipped=0
summary=''
while IFS= read -r job; do
	[ -n "$job" ] || continue
	if regen_one "$job"; then
		rotated=$((rotated + 1))
	else
		skipped=$((skipped + 1))
	fi
done <<JOBS
$selected
JOBS

# Worth a recap only when more than one key was replaced: for a single job the
# block above is still on screen, right where it was printed.
if [ "$rotated" -gt 1 ]; then
	echo ''
	echo '=== New public keys to install ==='
	printf '%s' "$summary"
fi

if [ "$skipped" -ne 0 ]; then
	echo ''
	echo "$skipped job(s) left untouched; see the reasons above." >&2
	exit 1
fi

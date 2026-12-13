// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mattia Cabrini

package main

import (
	"fmt"
	"log/syslog"
	"os"
	"strings"
)

// sink delivers one-line outcome messages to syslog under the configured
// tag, falling back to stderr when syslog is unreachable — cron then mails
// the lines to root, which is the right failure mode for a broken syslog.
//
// A few messages are not outcomes but standing complaints about a
// configuration; those go through Advisef, which also keeps them for the
// end-of-run recap that Flush prints (see there).
type sink struct {
	w      *syslog.Writer // nil when syslog could not be reached
	advice []string       // configuration complaints, recapped by Flush
}

func newSink(tag string) *sink {
	w, err := syslog.New(syslog.LOG_NOTICE|syslog.LOG_USER, tag)
	if err != nil {
		return &sink{}
	}
	return &sink{w: w}
}

func (s *sink) Close() {
	if s.w != nil {
		s.w.Close()
	}
}

// Noticef logs at NOTICE, not INFO: a successful forward is a normal but
// significant event that must survive the default BSD /var/log/messages
// filter (*.notice and above), where an INFO line would be dropped.
func (s *sink) Noticef(format string, a ...any)  { s.emit((*syslog.Writer).Notice, format, a...) }
func (s *sink) Warningf(format string, a ...any) { s.emit((*syslog.Writer).Warning, format, a...) }
func (s *sink) Errf(format string, a ...any)     { s.emit((*syslog.Writer).Err, format, a...) }

// Advisef logs a warning and also keeps it for the end-of-run recap: a
// configuration that needs an administrator's attention must reach a person,
// and syslog alone is read only by someone already looking.
func (s *sink) Advisef(format string, a ...any) {
	m := fmt.Sprintf(format, a...)
	s.Warningf("%s", m)
	s.advice = append(s.advice, m)
}

// Flush prints the collected advice as the last thing the run writes. cron
// mails whatever a job writes, so on a healthy system this block is the whole
// mail — and a run with nothing to advise stays silent and mails nothing.
// When syslog is unreachable the same lines already appeared above as the
// stderr fallback; the recap is printed anyway, so the mail always ends with
// the full list.
func (s *sink) Flush() {
	if len(s.advice) == 0 {
		return
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "net-sftp-forwarder: configuration needs attention")
	for _, m := range s.advice {
		fmt.Fprintf(os.Stderr, "  - %s\n", m)
	}
}

// emit formats the message, collapses line breaks so a multi-line error
// cannot split a log entry, and delivers it at the severity selected by
// send.
func (s *sink) emit(send func(*syslog.Writer, string) error, format string, a ...any) {
	m := fmt.Sprintf(format, a...)
	m = strings.ReplaceAll(m, "\n", " ")
	m = strings.ReplaceAll(m, "\r", " ")
	if s.w == nil || send(s.w, m) != nil {
		fmt.Fprintln(os.Stderr, m)
	}
}

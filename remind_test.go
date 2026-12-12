package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The day to renew a site, as a calendar file: 30 days before its certificate ends (today,
// if that has passed), in lines of 75 bytes at most that end in CR LF; and what the terminal
// says of the sites that are due
func TestReminder(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)
	p := &Published{Name: "example.org", Until: now.AddDate(0, 0, 80)}
	ics := string(reminder(p, now))
	for _, want := range []string{
		"BEGIN:VCALENDAR\r\n", "DTSTART;VALUE=DATE:20270131\r\n", "DTEND;VALUE=DATE:20270201\r\n",
		"SUMMARY:Renew the certificate of example.org\r\n", "UID:renew-example.org-", "TRIGGER:PT9H\r\n", "END:VCALENDAR\r\n",
	} {
		if !strings.Contains(ics, want) {
			t.Errorf("the reminder lacks %q:\n%s", want, ics)
		}
	}
	for _, l := range strings.Split(strings.TrimSuffix(ics, "\r\n"), "\r\n") {
		if len(l) > 75 || strings.ContainsAny(l, "\r\n") {
			t.Errorf("a line of %d bytes: %q", len(l), l)
		}
	}
	// (unfolded, the text is whole, with its commas as a calendar wants them)
	if whole := strings.ReplaceAll(ics, "\r\n ", ""); !strings.Contains(whole, `and nothing renews it by itself. Start k15-studio\, and press Renew beside example.org.`) {
		t.Errorf("the description: %s", whole)
	}
	p.Until = now.AddDate(0, 0, 10)
	if ics := string(reminder(p, now)); !strings.Contains(ics, "DTSTART;VALUE=DATE:20261212\r\n") {
		t.Errorf("a site that is due is to be renewed today:\n%s", ics)
	}

	st, _ := testStudio(t)
	st.keepPublished("late.example.org", &Published{Name: "late.example.org", Until: now.AddDate(0, 0, -1)})
	st.keepPublished("due.example.org", &Published{Name: "due.example.org", Until: now.AddDate(0, 0, 29)})
	st.keepPublished("good.example.org", &Published{Name: "good.example.org", Until: now.AddDate(0, 0, 31)})
	due := strings.Join(st.dueSites(now), "\n")
	if !strings.Contains(due, "late.example.org: its certificate ended") || !strings.Contains(due, "due.example.org: its certificate ends") || strings.Contains(due, "good") {
		t.Errorf("the sites that are due: %s", due)
	}
}

// The page asks for a site's reminder: the file is made in the data folder, for its owner's
// eyes, and opened; a site that was not published has none
func TestRemindAPI(t *testing.T) {
	st, _ := testStudio(t)
	var opened string
	openWith = func(p string) error { opened = p; return nil }
	t.Cleanup(func() { openWith = openInSystem })
	st.keepPublished("example.org", &Published{Name: "example.org", Until: time.Now().AddDate(0, 0, 90)})

	code, r := call(t, st, "POST", "/api/published/remind", map[string]string{"name": "example.org"})
	path, _ := r["path"].(string)
	if code != 200 || r["opened"] != true || path != filepath.Join(st.data, "reminders", "renew-example.org.ics") || opened != path {
		t.Fatalf("remind: %d %v (opened %q)", code, r, opened)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "SUMMARY:Renew the certificate of example.org") {
		t.Errorf("the file: %v\n%s", err, b)
	}
	if fi, _ := os.Stat(path); fi != nil && fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the file is readable by others: %v", fi.Mode())
	}
	if code, _ := call(t, st, "POST", "/api/published/remind", map[string]string{"name": "other.example.org"}); code != 404 {
		t.Errorf("a site that was not published: %d", code)
	}
}

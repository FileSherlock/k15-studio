package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A certificate from Let's Encrypt lasts 90 days, and nothing renews it by itself: the list
// of published sites says when, but only to who opens k15-studio. So a site can be put into
// the user's calendar: a file (iCalendar) with the day from which Renew is to be pressed,
// opened with whatever this system keeps calendars in.

const renewDays = 30 // a site is renewed in the days before its certificate ends: these many

// renewFrom: the day from which a site is to be renewed (today, if that has passed)
func renewFrom(p *Published, now time.Time) time.Time {
	d := p.Until.AddDate(0, 0, -renewDays)
	if d.Before(now) {
		d = now
	}
	return d
}

// reminder: the calendar file for a site: one whole day, with an alarm at nine
func reminder(p *Published, now time.Time) []byte {
	from := renewFrom(p, now).Local()
	what := "Renew the certificate of " + p.Name
	lines := []string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//k15-studio//renew//EN",
		"BEGIN:VEVENT",
		// (the same for a site and a certificate: put in twice, it is there once)
		"UID:renew-" + slug(p.Name) + "-" + p.Until.UTC().Format("20060102") + "@k15-studio",
		"DTSTAMP:" + now.UTC().Format("20060102T150405Z"),
		"DTSTART;VALUE=DATE:" + from.Format("20060102"),
		"DTEND;VALUE=DATE:" + from.AddDate(0, 0, 1).Format("20060102"),
		"SUMMARY:" + icsText(what),
		"DESCRIPTION:" + icsText(fmt.Sprintf("The certificate of https://%s/ ends on %s, and nothing renews it by itself. Start k15-studio, and press Renew beside %s.",
			urlHost(p.Name), day(p.Until), p.Name)),
		"BEGIN:VALARM",
		"ACTION:DISPLAY",
		"DESCRIPTION:" + icsText(what),
		"TRIGGER:PT9H",
		"END:VALARM",
		"END:VEVENT",
		"END:VCALENDAR",
	}
	var b strings.Builder
	for _, l := range lines {
		// (a line holds 75 bytes: what is more goes on, behind a blank)
		for len(l) > 75 {
			n := 75
			for n > 0 && l[n]&0xC0 == 0x80 { // (not in the middle of a letter)
				n--
			}
			b.WriteString(l[:n] + "\r\n")
			l = " " + l[n:]
		}
		b.WriteString(l + "\r\n")
	}
	return []byte(b.String())
}

// icsText: a text as a calendar file holds it
func icsText(s string) string {
	return strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\n", `\n`).Replace(s)
}

// dueSites: of the sites published, those to renew now, as lines for the terminal
func (st *Studio) dueSites(now time.Time) []string {
	var l []string
	for _, p := range st.loadPublished() {
		switch {
		case p.Until.Before(now):
			l = append(l, fmt.Sprintf("%s: its certificate ended on %s. Press Renew beside it in the page.", p.Name, day(p.Until)))
		case p.Until.Before(now.AddDate(0, 0, renewDays)):
			l = append(l, fmt.Sprintf("%s: its certificate ends on %s. Press Renew beside it in the page.", p.Name, day(p.Until)))
		}
	}
	return l
}

var openWith = openInSystem // (a test sets it)

// apiRemind: a published site's day to renew, as a calendar file, opened in this system's
// calendar. The answer says where the file is, should nothing have opened
func (st *Studio) apiRemind(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	p := st.publishedSite(in.Name)
	if p == nil || !validName(p.Name) || p.Until.IsZero() {
		fail(w, http.StatusNotFound, "That site is not in the list of your published sites.")
		return
	}
	now := time.Now()
	dir := filepath.Join(st.data, "reminders")
	path := filepath.Join(dir, "renew-"+slug(p.Name)+".ics")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := os.WriteFile(path, reminder(p, now), 0o600); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	opened := openWith(path) == nil
	writeJSON(w, http.StatusOK, map[string]any{"path": path, "opened": opened, "day": day(renewFrom(p, now))})
}

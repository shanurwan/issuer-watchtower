// Package calendar answers one question for NAV staleness paging: which
// trading-day close should the latest NAV push already reflect?
//
// A daily-NAV feed is legitimately "old" every weekend and holiday, so an
// age threshold either pages every Monday morning or hides a missed Friday.
// The rule here pages on a missed trading-day push and on nothing else.
package calendar

import (
	"fmt"
	"os"
	"time"
	_ "time/tzdata" // America/New_York without relying on the host's zoneinfo

	"gopkg.in/yaml.v3"
)

type Calendar struct {
	Name   string `yaml:"name"`
	Source string `yaml:"source"`
	Zone   string `yaml:"zone"`
	Close  string `yaml:"cutoff"` // NAV cut-off on a regular day, "17:00"
	From   string `yaml:"from"`   // first date the holiday list is known for
	Until  string `yaml:"until"`  // last date the holiday list is known for
	Full   []Day  `yaml:"full_close"`
	Early  []Day  `yaml:"early_close"`

	loc       *time.Location
	from, til time.Time
	full      map[string]bool
	early     map[string]string
	regClose  string
}

type Day struct {
	Date  string `yaml:"date"`
	Name  string `yaml:"name"`
	Close string `yaml:"close,omitempty"`
}

func Load(path string) (*Calendar, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Calendar
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, c.init()
}

func (c *Calendar) init() error {
	var err error
	if c.loc, err = time.LoadLocation(c.Zone); err != nil {
		return err
	}
	if c.from, err = time.ParseInLocation("2006-01-02", c.From, c.loc); err != nil {
		return fmt.Errorf("from: %w", err)
	}
	if c.til, err = time.ParseInLocation("2006-01-02", c.Until, c.loc); err != nil {
		return fmt.Errorf("until: %w", err)
	}
	c.full, c.early, c.regClose = map[string]bool{}, map[string]string{}, c.Close
	for _, d := range c.Full {
		c.full[d.Date] = true
	}
	for _, d := range c.Early {
		c.early[d.Date] = d.Close
	}
	return nil
}

// ErrNotCovered means the holiday list does not reach the date asked about.
// The caller must treat it as a page: guessing a holiday list is how a
// staleness monitor goes quiet without anyone noticing.
type ErrNotCovered struct{ Date string }

func (e ErrNotCovered) Error() string {
	return "calendar does not cover " + e.Date + "; load the next published holiday list"
}

// IsTradingDay reports whether the market opens on the given local date.
func (c *Calendar) IsTradingDay(day time.Time) (bool, error) {
	d := day.In(c.loc)
	key := d.Format("2006-01-02")
	if d.Before(c.from) || d.After(c.til.Add(24*time.Hour-time.Nanosecond)) {
		return false, ErrNotCovered{key}
	}
	if wd := d.Weekday(); wd == time.Saturday || wd == time.Sunday {
		return false, nil
	}
	return !c.full[key], nil
}

// CloseOf returns the close time of a trading day.
func (c *Calendar) CloseOf(day time.Time) time.Time {
	d := day.In(c.loc)
	hm := c.regClose
	if e, ok := c.early[d.Format("2006-01-02")]; ok {
		hm = e
	}
	t, _ := time.ParseInLocation("2006-01-02 15:04", d.Format("2006-01-02")+" "+hm, c.loc)
	return t
}

// LastDueClose returns the most recent trading-day close whose push deadline
// (close + grace) is at or before now. A healthy feed has updatedAt at or
// after that close.
func (c *Calendar) LastDueClose(now time.Time, grace time.Duration) (time.Time, error) {
	d := now.In(c.loc)
	for i := 0; i < 15; i++ {
		day := time.Date(d.Year(), d.Month(), d.Day()-i, 12, 0, 0, 0, c.loc)
		ok, err := c.IsTradingDay(day)
		if err != nil {
			return time.Time{}, err
		}
		if !ok {
			continue
		}
		cl := c.CloseOf(day)
		if !cl.Add(grace).After(now) {
			return cl, nil
		}
	}
	return time.Time{}, fmt.Errorf("no trading day in the 15 days before %s", now)
}

// LastDueCloseWeekdays is the fallback past the end of the holiday list:
// every weekday that is not a listed full close counts as a trading day,
// with any listed early close.
func (c *Calendar) LastDueCloseWeekdays(now time.Time, grace time.Duration) (time.Time, error) {
	d := now.In(c.loc)
	for i := 0; i < 15; i++ {
		day := time.Date(d.Year(), d.Month(), d.Day()-i, 12, 0, 0, 0, c.loc)
		if wd := day.Weekday(); wd == time.Saturday || wd == time.Sunday || c.full[day.Format("2006-01-02")] {
			continue
		}
		cl := c.CloseOf(day)
		if !cl.Add(grace).After(now) {
			return cl, nil
		}
	}
	return time.Time{}, fmt.Errorf("no weekday in the 15 days before %s", now)
}

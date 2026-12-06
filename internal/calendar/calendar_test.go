package calendar

import (
	"errors"
	"testing"
	"time"
)

func load(t *testing.T) *Calendar {
	c, err := Load("../../config/sifma-us.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLastDueClose(t *testing.T) {
	c := load(t)
	ny, _ := time.LoadLocation("America/New_York")
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, ny)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cases := []struct{ now, want string }{
		{"2026-12-04 19:59", "2026-12-03 17:00"}, // Fri before grace ends: Thursday is due
		{"2026-12-04 20:00", "2026-12-04 17:00"}, // Fri at close+3h: Friday is due
		{"2026-12-06 12:00", "2026-12-04 17:00"}, // Sunday: still Friday
		{"2026-12-07 19:00", "2026-12-04 17:00"}, // Monday before Monday's deadline
		{"2026-12-24 17:30", "2026-12-24 14:00"}, // early close 14:00, deadline 17:00
		{"2026-12-25 23:00", "2026-12-24 14:00"}, // Christmas full close
		{"2026-11-27 18:00", "2026-11-27 14:00"}, // day after Thanksgiving, early close
		{"2026-11-26 23:00", "2026-11-25 17:00"}, // Thanksgiving
	}
	for _, tc := range cases {
		got, err := c.LastDueClose(at(tc.now), 3*time.Hour)
		if err != nil {
			t.Fatalf("%s: %v", tc.now, err)
		}
		if !got.Equal(at(tc.want)) {
			t.Errorf("now %s: due %s, want %s", tc.now, got.In(ny).Format("2006-01-02 15:04"), tc.want)
		}
	}
}

func TestNotCoveredFailsLoud(t *testing.T) {
	c := load(t)
	ny, _ := time.LoadLocation("America/New_York")
	_, err := c.LastDueClose(time.Date(2027, 1, 2, 12, 0, 0, 0, ny), 3*time.Hour)
	var nc ErrNotCovered
	if !errors.As(err, &nc) {
		t.Fatalf("want ErrNotCovered past the published list, got %v", err)
	}
}

func TestWeekdayFallback(t *testing.T) {
	c := load(t)
	ny, _ := time.LoadLocation("America/New_York")
	got, err := c.LastDueCloseWeekdays(time.Date(2027, 1, 4, 21, 0, 0, 0, ny), 3*time.Hour) // Monday
	if err != nil || !got.Equal(time.Date(2027, 1, 4, 17, 0, 0, 0, ny)) {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestWeekdayFallbackSkipsListedHolidays(t *testing.T) {
	c := load(t)
	ny, _ := time.LoadLocation("America/New_York")
	// Sat 2 Jan 2027: Fri 1 Jan is a listed full close, Thu 31 Dec an early close.
	got, err := c.LastDueCloseWeekdays(time.Date(2027, 1, 2, 12, 0, 0, 0, ny), 3*time.Hour)
	if err != nil || !got.Equal(time.Date(2026, 12, 31, 14, 0, 0, 0, ny)) {
		t.Fatalf("got %v %v", got, err)
	}
}

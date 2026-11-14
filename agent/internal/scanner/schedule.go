package scanner

import (
	"time"
	_ "time/tzdata" // time zones even where the system has no zoneinfo

	"github.com/xmarthost/xmartguard/agent/internal/settings"
)

// DefaultScheduleTZ is the time zone of the nightly scans unless set.
const DefaultScheduleTZ = "Asia/Karachi"

// ScheduleZone is the time zone the daily and weekly scans are planned in.
func ScheduleZone(name string) *time.Location {
	if name == "" {
		name = DefaultScheduleTZ
	}
	if loc, err := time.LoadLocation(name); err == nil {
		return loc
	}
	loc, _ := time.LoadLocation(DefaultScheduleTZ)
	return loc
}

// scheduleWindow: how long after its time a scheduled scan may still start
// (the server was busy with another scan, or the agent restarted).
const scheduleWindow = 6 * time.Hour

// ScheduleDue reports whether the chosen full scan should start now: on
// its day (weekly: the weekday; monthly: the day of the month), from its
// time for scheduleWindow, and not started since that time (last is the
// last start, Unix seconds). now is in the schedule's time zone.
func ScheduleDue(fs settings.ScanSchedule, now time.Time, last int64) bool {
	if !fs.Enabled {
		return false
	}
	hm, err := time.Parse("15:04", fs.Time)
	if err != nil {
		return false
	}
	at := time.Date(now.Year(), now.Month(), now.Day(), hm.Hour(), hm.Minute(), 0, 0, now.Location())
	switch fs.Every {
	case "monthly":
		if now.Day() != fs.MonthDay {
			return false
		}
	default:
		if int(now.Weekday()) != fs.Weekday {
			return false
		}
	}
	return !now.Before(at) && now.Sub(at) < scheduleWindow && last < at.Unix()
}

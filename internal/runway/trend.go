package runway

import (
	"math"
)

// ComputeForecast fits an ordinary least-squares line to s.Points and returns a
// confidence-gated time-to-exhaustion estimate.
func ComputeForecast(s *Series, minPoints int, minWindowMin, warnHours float64) Forecast {
	f := Forecast{
		Key:         s.Key,
		Kind:        s.Kind,
		Target:      s.Target,
		Capacity:    s.Capacity,
		RunwayHours: -1,
		Points:      len(s.Points),
	}
	if len(s.Points) == 0 {
		return f
	}
	last := s.Points[len(s.Points)-1]
	f.Current = last.Value
	if s.Capacity > 0 && last.Value >= s.Capacity {
		f.RunwayHours = 0
		f.Confident = true
		f.Warning = true
		return f
	}
	if len(s.Points) < minPoints || len(s.Points) < 2 {
		return f
	}

	t0 := s.Points[0].At
	windowSec := last.At - t0
	f.WindowMinutes = float64(windowSec) / 60.0
	if f.WindowMinutes < minWindowMin || windowSec <= 0 {
		return f
	}

	var sumX, sumY float64
	n := float64(len(s.Points))
	for _, p := range s.Points {
		x := float64(p.At-t0) / 3600.0 // hours since first checkpoint
		sumX += x
		sumY += p.Value
	}
	meanX := sumX / n
	meanY := sumY / n

	var sxx, sxy, syy float64
	for _, p := range s.Points {
		x := float64(p.At-t0) / 3600.0
		dx := x - meanX
		dy := p.Value - meanY
		sxx += dx * dx
		sxy += dx * dy
		syy += dy * dy
	}
	if sxx == 0 {
		return f
	}
	slope := sxy / sxx
	f.SlopePerHour = slope

	if syy > 0 {
		r := sxy / math.Sqrt(sxx*syy)
		f.R2 = r * r
	} else {
		f.R2 = 0
	}

	if slope <= 0 || f.R2 < 0.5 || s.Capacity <= 0 {
		return f
	}
	remaining := s.Capacity - last.Value
	hours := remaining / slope
	if math.IsNaN(hours) || math.IsInf(hours, 0) || hours < 0 {
		return f
	}
	f.RunwayHours = hours
	f.Confident = true
	f.Warning = hours <= warnHours
	return f
}

// QuietWindow returns the lowest-load contiguous 2-hour window (startHour, endHour mod 24)
// across local hours that have at least one sample.
func QuietWindow(hours [24]HourBucket) (startHour, endHour int, ok bool) {
	bestLoad := math.MaxFloat64
	bestStart := -1
	for h := 0; h < 24; h++ {
		next := (h + 1) % 24
		if hours[h].Samples == 0 || hours[next].Samples == 0 {
			continue
		}
		avg := (hours[h].LoadMean + hours[next].LoadMean) / 2.0
		if avg < bestLoad {
			bestLoad = avg
			bestStart = h
		}
	}
	if bestStart < 0 {
		return 0, 0, false
	}
	return bestStart, (bestStart + 2) % 24, true
}

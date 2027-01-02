// Package baseline maintains tiny-footprint, O(1)-memory longitudinal per-unit statistics
// and a local reflex efficacy ledger. Learned adaptations run in shadow mode by default
// and remain clamped inside operator-configured hard bounds.
package baseline

import (
	"math"
	"time"
)

// Stat tracks streaming mean/variance (Welford's algorithm) and EWMA in constant memory.
type Stat struct {
	Count     int       `json:"count"`
	Mean      float64   `json:"mean"`
	M2        float64   `json:"m2"`
	EWMA      float64   `json:"ewma"`
	Min       float64   `json:"min"`
	Max       float64   `json:"max"`
	Last      float64   `json:"last"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

const defaultEWMAAlpha = 0.2

// Observe folds a single sample x into the running Welford and EWMA statistics.
func (s *Stat) Observe(x float64, now time.Time) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return
	}
	s.Count++
	s.Last = x
	if s.Count == 1 {
		s.Mean = x
		s.M2 = 0
		s.EWMA = x
		s.Min = x
		s.Max = x
	} else {
		delta := x - s.Mean
		s.Mean += delta / float64(s.Count)
		delta2 := x - s.Mean
		s.M2 += delta * delta2
		s.EWMA = defaultEWMAAlpha*x + (1-defaultEWMAAlpha)*s.EWMA
		if x < s.Min {
			s.Min = x
		}
		if x > s.Max {
			s.Max = x
		}
	}
	if !now.IsZero() {
		s.UpdatedAt = now.UTC()
	}
}

// Variance returns the sample variance (0 when fewer than 2 samples exist).
func (s Stat) Variance() float64 {
	if s.Count < 2 {
		return 0
	}
	v := s.M2 / float64(s.Count-1)
	if v < 0 {
		return 0
	}
	return v
}

// StdDev returns the sample standard deviation.
func (s Stat) StdDev() float64 {
	return math.Sqrt(s.Variance())
}

// ZScore returns how many standard deviations x sits from the running mean.
// Returns 0 when insufficient samples exist or variance is zero.
func (s Stat) ZScore(x float64) float64 {
	if s.Count < 5 {
		return 0
	}
	sd := s.StdDev()
	if sd == 0 {
		return 0
	}
	return (x - s.Mean) / sd
}

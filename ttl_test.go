package splitroute

import (
	"testing"
	"time"
)

// A35: answers carrying an upstream ttl keep it within [5 s, 300 s].
func TestClampTTL(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		0: minTTL, time.Second: minTTL, 30 * time.Second: 30 * time.Second,
		maxTTL: maxTTL, 24 * time.Hour: maxTTL,
	} {
		if got := clampTTL(in); got != want {
			t.Errorf("clampTTL(%v) = %v, want %v", in, got, want)
		}
	}
}

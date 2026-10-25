package gateway

import (
	"testing"
	"time"

	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
)

func TestReservationNeedsRefresh(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tests := []struct {
		name string
		res  *circuit.Reservation
		want bool
	}{
		{name: "missing", res: nil, want: true},
		{name: "zero expiry", res: &circuit.Reservation{}, want: true},
		{name: "well before expiry", res: &circuit.Reservation{Expiration: now.Add(6 * time.Minute)}, want: false},
		{name: "inside refresh window", res: &circuit.Reservation{Expiration: now.Add(4 * time.Minute)}, want: true},
		{name: "at refresh boundary", res: &circuit.Reservation{Expiration: now.Add(reservationRefreshBefore)}, want: true},
		{name: "expired", res: &circuit.Reservation{Expiration: now.Add(-time.Second)}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := reservationNeedsRefresh(tt.res, now); got != tt.want {
				t.Fatalf("reservationNeedsRefresh() = %v, want %v", got, tt.want)
			}
		})
	}
}

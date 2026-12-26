package tls_client

import (
	"slices"
	"testing"

	"github.com/bogdanfinn/quic-go-utls/http3"
)

func TestHTTP3SettingsOrderIsComplete(t *testing.T) {
	for _, tc := range []struct {
		name     string
		order    []uint64
		settings map[uint64]uint64
		want     []uint64
	}{
		{"no settings", nil, nil, []uint64{0x6, 0x33}},
		{"settings without an order", nil, map[uint64]uint64{0x7: 100, 0x1: 65536}, []uint64{0x1, 0x6, 0x7, 0x33}},
		{"full order is kept", []uint64{0x33, 0x1, 0x6}, map[uint64]uint64{0x1: 65536}, []uint64{0x33, 0x1, 0x6}},
		{"missing ones go last", []uint64{0x7}, map[uint64]uint64{0x7: 100, 0x1: 65536}, []uint64{0x7, 0x1, 0x6, 0x33}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport, err := buildHTTP3Transport(&http3Config{http3Settings: tc.settings, http3SettingsOrder: tc.order})
			if err != nil {
				t.Fatal(err)
			}
			t3 := transport.(*http3.Transport)
			defer t3.Close()
			if !slices.Equal(t3.AdditionalSettingsOrder, tc.want) {
				t.Fatalf("order = %v, want %v", t3.AdditionalSettingsOrder, tc.want)
			}
		})
	}
}

// Chrome's random GREASE setting stays at the end when a profile has no order.
func TestHTTP3SettingsOrderKeepsGreaseLast(t *testing.T) {
	transport, err := buildHTTP3Transport(&http3Config{http3PriorityParam: 984832})
	if err != nil {
		t.Fatal(err)
	}
	t3 := transport.(*http3.Transport)
	defer t3.Close()
	order := t3.AdditionalSettingsOrder
	if len(order) != 3 || order[0] != 0x6 || order[1] != 0x33 {
		t.Fatalf("order = %v", order)
	}
	if _, ok := t3.AdditionalSettings[order[2]]; !ok {
		t.Fatalf("last setting %d is not the GREASE one", order[2])
	}
}

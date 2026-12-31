//go:build windows

package main

import (
	"encoding/binary"
	"testing"
)

func TestWifiQualityUsesBoundedAnonymousRecords(t *testing.T) {
	var sampler diagnosticSampler
	wait := make(chan struct{})
	first := sampler.wirelessSnapshot(func() *wifiReading { <-wait; return &wifiReading{Quality: 40} })
	next := sampler.wirelessSnapshot(func() *wifiReading { return nil })
	close(wait)
	if next != nil || (<-first).Quality != 40 {
		t.Fatal("overlapping wireless query")
	}
	a := tunAdapter{up: true, kind: 71, gateway: true, luid: 7}
	if wifiUplink([]tunAdapter{a}) != 7 || wifiUplink([]tunAdapter{a, a}) != 0 ||
		wifiUplink([]tunAdapter{a, {kind: 6, gateway: true, up: true}}) != 0 {
		t.Fatal("ambiguous uplink")
	}
	buf := make([]byte, 24+272*2)
	put := func(i int, v int32) { binary.LittleEndian.PutUint32(buf[i:], uint32(v)) }
	put(0, 10)
	put(4, 82)
	put(8, 1201000)
	put(20, 2)
	put(28, 2412000)
	put(32, 20)
	put(36, -76)
	put(300, 5180)
	put(304, 80000)
	put(308, -55)
	q := decodeQuality(buf)
	if q == nil || q.Band != "5" || q.Width != 80 || q.RSSI != -55 || q.Quality != 82 || q.Rx != 1201000 {
		t.Fatal(q)
	}
	for n := 0; n < len(buf); n++ {
		if decodeQuality(buf[:n]) != nil {
			t.Fatalf("truncated at %d", n)
		}
	}
	put(4, 101)
	if decodeQuality(buf) != nil {
		t.Fatal("corrupt quality")
	}
}

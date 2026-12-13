package broker

import "testing"

// Le plafond global (-max-mbps) doit réellement s'appliquer : il n'était jamais créé.
func TestPlafondGlobalApplique(t *testing.T) {
	b := New(Config{GlobalBytesPerSec: 1000}, NewMeshOrigin()) // rafale = 2 × débit = 2000 octets
	if b.global == nil {
		t.Fatal("plafond global non créé alors que GlobalBytesPerSec > 0")
	}
	if !b.takeGlobal(1500) {
		t.Fatal("1500 octets refusés alors que la rafale en permet 2000")
	}
	if b.takeGlobal(1000) {
		t.Fatal("plafond dépassé accepté (1500 + 1000 > 2000)")
	}
	if got := b.stats.RelayedBytes.Load(); got != 2500 {
		t.Fatalf("octets comptés = %d, attendu 2500", got)
	}
}

func TestSansPlafondIllimite(t *testing.T) {
	b := New(Config{}, NewMeshOrigin())
	if b.global != nil {
		t.Fatal("plafond créé alors que GlobalBytesPerSec = 0 (illimité)")
	}
	if !b.takeGlobal(1 << 30) {
		t.Fatal("trafic refusé sans plafond")
	}
}

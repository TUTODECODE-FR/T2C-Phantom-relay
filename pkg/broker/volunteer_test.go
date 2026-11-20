package broker

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"t2c/pkg/trust"
)

func testMesh(t *testing.T, minAge time.Duration) *mesh {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(nil)
	b := New(Config{}, NewMeshOrigin())
	if err := b.EnableMesh(MeshConfig{Key: k, HasOrigin: true, AcceptVolunteers: true, MinVolunteerAge: minAge}); err != nil {
		t.Fatal(err)
	}
	return b.mesh
}

func TestFamilies(t *testing.T) {
	m := testMesh(t, -1)
	a, b := m.familyOf("203.0.113.7:4000", ""), m.familyOf("203.0.113.200:5000", "")
	c := m.familyOf("198.51.100.7:4000", "")
	v6a, v6b := m.familyOf("[2001:db8:1:2::1]:1", ""), m.familyOf("[2001:db8:1:ffff::9]:1", "")
	if a != b || v6a != v6b {
		t.Fatal("même /24 ou /48 : même famille attendue")
	}
	if a == c || a == v6a {
		t.Fatal("réseaux différents : familles différentes attendues")
	}
	if len(a) != 12 || a == "203.0.113.0" {
		t.Fatal("la famille ne doit pas révéler l'adresse")
	}
}

func TestVolunteerListAgeAndSignature(t *testing.T) {
	m := testMesh(t, time.Hour)
	kOld, _, _ := ed25519.GenerateKey(nil)
	kNew, _, _ := ed25519.GenerateKey(nil)
	hexOf := func(k ed25519.PublicKey) string { return hex.EncodeToString(k) }
	m.links[hexOf(kOld)] = &link{key: hexOf(kOld), volunteer: true, exit: true, family: "f1"}
	m.links[hexOf(kNew)] = &link{key: hexOf(kNew), volunteer: true, family: "f2"}
	m.sen.set(hexOf(kOld), time.Now().Add(-2*time.Hour))
	m.sen.set(hexOf(kNew), time.Now())
	raw, err := m.volunteerList()
	if err != nil {
		t.Fatal(err)
	}
	var v trust.VolunteerList
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(m.cfg.Key.Public().(ed25519.PublicKey), time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(v.Volunteers) != 1 || v.Volunteers[0].Key != hexOf(kOld) || !v.Volunteers[0].Exit {
		t.Fatalf("seul le relais ancien doit être proposé : %+v", v.Volunteers)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if v.Verify(other, time.Now()) == nil {
		t.Fatal("signature d'un autre relais acceptée")
	}
}

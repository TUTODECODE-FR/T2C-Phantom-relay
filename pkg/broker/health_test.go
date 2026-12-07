package broker

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	// relais seul (sans fédération) : signalé
	solo := New(Config{}, NewMeshOrigin())
	if h := solo.Health(time.Now()); h.Healthy || h.Mesh {
		t.Fatalf("relais seul jugé sain : %+v", h)
	}

	m := testMesh(t, -1)
	b := m.b
	now := time.Now()
	h := b.Health(now)
	if h.Healthy || h.OfficialLinks != 0 || h.LastCircuitAgo != -1 {
		t.Fatalf("sans autre officiel, jugé sain : %+v", h)
	}
	if !strings.Contains(strings.Join(h.Problems, ";"), "anonymes impossibles") {
		t.Fatalf("problème non expliqué : %v", h.Problems)
	}

	// un autre officiel et un bénévole reliés, un circuit créé
	m.mu.Lock()
	m.links["off"] = &link{m: m, key: "off"}
	m.links["vol"] = &link{m: m, key: "vol", volunteer: true}
	m.mu.Unlock()
	b.stats.Circuits.Add(1)
	b.stats.LastCircuit.Store(now.Add(-5 * time.Second).Unix())
	h = b.Health(now)
	if !h.Healthy || h.OfficialLinks != 1 || h.VolunteerLinks != 1 || h.CircuitsCreated != 1 || h.LastCircuitAgo != 5 {
		t.Fatalf("état inattendu : %+v", h)
	}

	// aucune clé ni adresse dans la sortie JSON
	raw, _ := json.Marshal(h)
	for _, k := range []string{"off", "vol", m.self} {
		if strings.Contains(string(raw), `"`+k+`"`) {
			t.Fatalf("identifiant %q exposé : %s", k, raw)
		}
	}
}

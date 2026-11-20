package broker

import (
	"crypto/ed25519"
	"testing"
	"time"

	"t2c/pkg/trust"
)

// Ancienneté : enregistrée (survit au redémarrage de l'officiel), remise à
// zéro après 48 h d'absence, jamais gagnée par de brèves apparitions.
func TestSeniorityPersisted(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Now().Add(-40 * 24 * time.Hour)
	s := newSeniority(dir)
	for at := t0; at.Before(time.Now()); at = at.Add(5 * time.Minute) { // présent sans interruption
		s.touch("fidele", at)
	}
	for at := t0; at.Before(time.Now()); at = at.Add(47 * time.Hour) { // passe 1 instant tous les 2 jours
		s.touch("furtif", at)
		s.touch("furtif", at.Add(5*time.Minute))
	}
	s.touch("revenant", t0)
	s.touch("revenant", time.Now().Add(-time.Hour)) // 40 jours d'absence puis retour
	s.save(time.Now(), true)

	r := newSeniority(dir) // officiel redémarré
	now := time.Now()
	if age := now.Sub(r.since("fidele", now)); age < 39*24*time.Hour {
		t.Fatalf("ancienneté perdue au redémarrage : %v", age)
	}
	if age := now.Sub(r.since("furtif", now)); age > 24*time.Hour {
		t.Fatalf("brèves apparitions comptées comme ancienneté : %v", age)
	}
	if age := now.Sub(r.since("revenant", now)); age > 2*time.Hour {
		t.Fatalf("absence de plus de 48 h non remise à zéro : %v", age)
	}
	if !r.since("inconnu", now).Equal(now) {
		t.Fatal("bénévole inconnu : ancienneté nulle attendue")
	}
}

// Consignes côté relais : urgence et exclusions appliquées, et gardées après
// expiration de la consigne ou si le catalogue n'en porte plus (échec fermé).
func TestRelayPolicyFailClosed(t *testing.T) {
	off := officialMesh(t, true)
	_, pk, _ := ed25519.GenerateKey(nil)
	pub, _, _ := publicVolunteer(t, pk.Public().(ed25519.PublicKey))
	now := time.Now()
	vl := &link{key: "aa", volunteer: true}
	if off.volunteerRefused(vl) || !pub.mesh.entryOpen() {
		t.Fatal("sans consigne : rien de refusé")
	}
	expired := &trust.NetworkPolicy{Version: 1, Issued: now.Add(-2 * time.Hour).Unix(), Expires: now.Add(-time.Hour).Unix(),
		Emergency: true, VolunteerPercent: 5}
	off.b.policy.Keep(expired)
	pub.policy.Keep(expired)
	if p := off.b.Policy(); p == nil || !p.Urgent() || p.VolunteerShare() != 0 {
		t.Fatal("consigne expirée perdue : urgence non gardée")
	}
	if !off.volunteerRefused(vl) || off.volunteerRefused(&link{key: "bb"}) {
		t.Fatal("urgence : liaison de bénévole non écartée (ou officiel écarté)")
	}
	if pub.mesh.entryOpen() {
		t.Fatal("urgence : relais d'entrée bénévole encore ouvert aux membres")
	}
	ban := &trust.NetworkPolicy{Version: 2, Issued: now.Unix(), Expires: now.Add(-time.Second).Unix(), BannedRelays: []string{pub.mesh.self}}
	pub.policy.Keep(ban)
	if pub.mesh.entryOpen() || !pub.Policy().Banned(pub.mesh.self) || pub.Policy().Urgent() {
		t.Fatal("exclusion expirée non gardée")
	}
	older := *expired
	older.Issued -= 10
	if pub.policy.Keep(&older) != ban {
		t.Fatal("consigne plus ancienne rejouée acceptée")
	}
}

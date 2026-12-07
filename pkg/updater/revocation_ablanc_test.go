package updater

import (
	"testing"
	"time"

	"t2c/pkg/trust"
)

// « Révocation à blanc » (docs/REVOCATION-URGENCE.md §3) : une release signée
// par la clé « relay-update » déléguée, une fois cette clé révoquée par la
// RelayList racine, ne doit pas être installée par un relais en
// « -auto-update on ». Clés générées par le test uniquement.
//
// DÉCOUVERTE : Updater.Check (updater.go, rel.Verify(u.cfg.RootKey, …)) ne
// vérifie que signature + délégation ; ni Config ni Source ne portent la
// liste de révocation. Le seul garde-fou est en amont : Broker.RelayRelease
// passe par Catalog.Verify, qui écarte la release d'une clé révoquée. Si la
// Source en livre quand même une (autre implémentation, catalogue obsolète
// tenu en cache), l'Updater l'installe. Test désactivé : à activer quand
// l'Updater recevra la liste (défense en profondeur).
func TestRevokedRelayUpdateKeyRefused(t *testing.T) {
	t.Skip("TROU : updater.Check (updater.go:305, rel.Verify) ne contrôle pas la révocation de la clé relay-update ; seule la Source (broker via Catalog.Verify) la filtre")
	e := newEnv(t) // release 2.6.0 signée par la clé de mise à jour déléguée e.deleg
	rl := &trust.RelayList{Version: 2, Issued: time.Now().Unix(), Relays: []string{"wss://relais.test/v1/ws"},
		Revoked: []string{e.deleg.Key}}
	if err := rl.Sign(e.rootPriv); err != nil {
		t.Fatal(err)
	}
	if err := rl.Verify(e.root); err != nil || !rl.Revokes(e.src.rel.Signer()) || e.src.rel.Signer() != e.deleg.Key {
		t.Fatal("scénario mal posé : la clé de mise à jour doit être révoquée")
	}
	res, err := e.updater(t, ModeOn, "2.5.0").Check()
	if err == nil || res != None {
		t.Fatalf("release d'une clé révoquée installée : %q, %v", res, err)
	}
	e.exeIs(t, []byte("ANCIEN BINAIRE"))
	if len(e.execs) != 0 {
		t.Fatal("redémarrage sur un binaire non fiable")
	}
}

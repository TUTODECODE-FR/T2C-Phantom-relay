package updater

import (
	"errors"
	"testing"
	"time"

	"t2c/pkg/trust"
)

// « Révocation à blanc » (docs/REVOCATION-URGENCE.md §3) : une release signée
// par la clé « relay-update » déléguée, une fois cette clé révoquée par la
// liste racine, n'est pas installée par un relais en « -auto-update on »,
// même si la Source (catalogue obsolète en cache) ne la filtre pas et même
// si une liste plus ancienne, sans la révocation, revient ensuite.
// Clés générées par le test uniquement.

func revokeList(t *testing.T, e *env, version uint64, revoked ...string) *trust.RelayList {
	t.Helper()
	rl := &trust.RelayList{Version: version, Issued: time.Now().Unix(), Relays: []string{"wss://relais.test/v1/ws"}, Revoked: revoked}
	if err := rl.Sign(e.rootPriv); err != nil {
		t.Fatal(err)
	}
	return rl
}

func TestRevokedRelayUpdateKeyRefused(t *testing.T) {
	e := newEnv(t) // release signée par la clé de mise à jour déléguée e.deleg
	if e.src.rel.Signer() != e.deleg.Key {
		t.Fatal("scénario mal posé : la release doit être signée par la clé déléguée")
	}
	e.src.revs = revokeList(t, e, 2, e.deleg.Key)
	u := e.updater(t, ModeOn, "2.5.0")
	res, err := u.Check()
	if !errors.Is(err, ErrRevoked) || res != None {
		t.Fatalf("release d'une clé révoquée : %q, %v", res, err)
	}
	e.exeIs(t, []byte("ANCIEN BINAIRE"))
	if len(e.execs) != 0 {
		t.Fatal("redémarrage sur un binaire non fiable")
	}

	// Catalogue obsolète : plus de liste, puis une liste sans la révocation.
	// La révocation déjà vue reste en vigueur (update-state.json).
	for _, revs := range []*trust.RelayList{nil, revokeList(t, e, 1)} {
		e.src.revs = revs
		if res, err := e.updater(t, ModeOn, "2.5.0").Check(); !errors.Is(err, ErrRevoked) || res != None {
			t.Fatalf("révocation oubliée : %q, %v", res, err)
		}
	}
	e.exeIs(t, []byte("ANCIEN BINAIRE"))
}

func TestRevocationListForgedIgnored(t *testing.T) {
	e := newEnv(t)
	rl := revokeList(t, e, 2, e.deleg.Key)
	rl.Version++ // signature racine cassée : liste ignorée
	e.src.revs = rl
	if _, err := e.updater(t, ModeNotify, "2.5.0").Check(); errors.Is(err, ErrRevoked) {
		t.Fatal("liste non signée prise en compte")
	}
}

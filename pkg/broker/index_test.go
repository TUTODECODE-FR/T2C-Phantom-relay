package broker

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"t2c/pkg/peerid"
	"t2c/pkg/wire"
)

// hôte bénévole correctement signé (même domaine que peerid.VerifyNoise)
func hoteValide(t testing.TB) wire.HostInfo {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 32)
	noise[0] = 7
	sig := ed25519.Sign(priv, append([]byte("t2c/noise-key/v1\n"), noise...))
	return wire.HostInfo{Peer: peerid.IDFromPub(pub), Pub: pub, NoisePub: noise, NoiseSig: sig, Score: 99}
}

// L'annuaire d'un voisin n'est jamais cru sur parole : seules les entrées
// signées restent, et le score annoncé par le voisin est remis à zéro.
func TestSetIndexFiltre(t *testing.T) {
	ok := hoteValide(t)
	usurpe := hoteValide(t)
	usurpe.Peer = ok.Peer // identité d'un autre
	falsifie := hoteValide(t)
	falsifie.NoisePub = make([]byte, 32) // clé de chiffrement changée après signature
	racine := strings.Repeat("a", 64)
	data, _ := json.Marshal(map[string][]wire.HostInfo{
		racine:  {ok, usurpe, falsifie},
		"court": {hoteValide(t)}, // racine invalide
	})
	l := &link{}
	l.setIndex(data)
	if len(l.index) != 1 || len(l.index[racine]) != 1 {
		t.Fatalf("annuaire gardé : %+v", l.index)
	}
	if h := l.index[racine][0]; h.Peer != ok.Peer || h.Score != 0 {
		t.Fatalf("entrée gardée : peer=%s score=%d", h.Peer, h.Score)
	}
	if len(l.peers) != 1 || !l.peers[ok.Peer] {
		t.Fatalf("pairs : %v", l.peers)
	}
	l.setIndex([]byte("pas du json")) // illisible : l'ancien annuaire reste
	if len(l.index[racine]) != 1 {
		t.Fatal("annuaire effacé par un message illisible")
	}
}

// Annuaire envoyé par un voisin (réseau) : jamais de panique, et rien de
// non vérifié n'est gardé.
func FuzzSetIndex(f *testing.F) {
	h := hoteValide(f)
	bon, _ := json.Marshal(map[string][]wire.HostInfo{strings.Repeat("b", 64): {h}})
	f.Add(bon)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"x":[{"pub":"AA=="}]}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, data []byte) {
		l := &link{}
		l.setIndex(data)
		for root, hosts := range l.index {
			if len(root) != 64 {
				t.Fatalf("racine gardée : %q", root)
			}
			for _, h := range hosts {
				if h.Score != 0 || len(h.Pub) != ed25519.PublicKeySize ||
					peerid.IDFromPub(h.Pub) != h.Peer || !peerid.VerifyNoise(h.Pub, h.NoisePub, h.NoiseSig) || !l.peers[h.Peer] {
					t.Fatalf("hôte non vérifié gardé : %+v", h)
				}
			}
		}
	})
}

// Pseudonyme de sortie (venu d'une cellule chiffrée) : 32 caractères base32 minuscules.
func FuzzValidPseudo(f *testing.F) {
	f.Add(strings.Repeat("a", 32))
	f.Add(strings.Repeat("A", 32))
	f.Add("é" + strings.Repeat("a", 30))
	f.Fuzz(func(t *testing.T, s string) {
		if !validPseudo(s) {
			return
		}
		if len(s) != 32 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz234567") != "" {
			t.Fatalf("pseudo accepté : %q", s)
		}
	})
}

package broker

import "testing"

// Entrées de la liste des relais (venues du catalogue) : jamais de panique,
// une entrée acceptée a toujours une clé de la bonne taille.
func FuzzParseRelayEntry(f *testing.F) {
	f.Add("wss://relais.example/v1/ws#k=" + "00000000000000000000000000000000000000000000000000000000000000aa")
	f.Add("hidden:x#k=zz")
	f.Add("ws://127.0.0.1:1/v1/ws#k=")
	f.Fuzz(func(t *testing.T, s string) {
		e, ok := parseRelayEntry(s)
		if ok && (e == nil || len(e.key) != 32) {
			t.Fatal("entrée acceptée sans clé valide")
		}
	})
}

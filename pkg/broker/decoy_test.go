package broker

import (
	"testing"

	"t2c/pkg/onion"
)

// Une cellule leurre a toujours la taille de cellule de la vraie commande.
func TestDecoyLikeSameCell(t *testing.T) {
	for _, n := range []int{1, 500, 1019, 1020, 4000, 8187, 8188, 30000, 66555} {
		real, ok := onion.Pad(make([]byte, n))
		if !ok {
			t.Fatalf("n=%d : trop grand", n)
		}
		for range 200 {
			d := decoyLike(n)
			if d[0] != onion.CmdDrop {
				t.Fatalf("n=%d : pas un leurre", n)
			}
			p, ok := onion.Pad(d)
			if !ok || len(p) != len(real) {
				t.Fatalf("n=%d : leurre %d o, vraie cellule %d o", n, len(p), len(real))
			}
		}
	}
}

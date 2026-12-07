package broker

import (
	crand "crypto/rand"
	"encoding/binary"
	// nosemgrep: math-random-used -- alimenté par crypto/rand (cryptoSource)
	mrand "math/rand/v2"
)

// cryptoSource : source math/rand/v2 alimentée par crypto/rand. Les audits
// d'hébergeurs, les choix de relais et le bruit temporel ne doivent pas être
// prévisibles (un hébergeur tricheur pourrait sinon deviner quel morceau
// sera vérifié).
type cryptoSource struct{}

func (cryptoSource) Uint64() uint64 {
	var b [8]byte
	_, _ = crand.Read(b[:]) // ne renvoie jamais d'erreur (Go ≥ 1.24)
	return binary.LittleEndian.Uint64(b[:])
}

var srand = mrand.New(cryptoSource{})

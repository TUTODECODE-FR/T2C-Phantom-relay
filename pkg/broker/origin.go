package broker

import "t2c/pkg/trust"

// Origin : ce que le VPS demande au serveur origine. En production c'est un
// client HTTP vers t2c-serv via Tailscale (OriginHTTP) ; en test, une origine en mémoire.
type Origin interface {
	Catalog() ([]byte, error)
	Hosts() ([]byte, error)
	Manifest(root string) ([]byte, error)
	Chunk(root string, index int) ([]byte, error)
	Volunteer(peerID, site string) (*trust.Ticket, error)
	AuditExpect(root string, index int, nonce []byte) ([]byte, error)
	AuditResult(peerID, root string, ok bool) error
	Report(reporter, peerID, root string, index int) error
}

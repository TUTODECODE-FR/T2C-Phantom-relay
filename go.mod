module t2c-relay

go 1.26.11

require (
	github.com/gorilla/websocket v1.5.3
	t2c v0.0.0
)

require golang.org/x/crypto v0.59.0 // indirect

// protocole partagé (trust, wire, peerid) : dépôt client public cloné à côté
replace t2c => ../T2C-Phantom

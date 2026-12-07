module t2c-relay

go 1.26.11

require (
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4
	t2c v0.0.0
)

require (
	filippo.io/mldsa v1.0.0 // indirect
	github.com/flynn/noise v1.1.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

// protocole partagé (trust, wire, peerid) : dépôt client public cloné à côté
replace t2c => ../T2C-Phantom

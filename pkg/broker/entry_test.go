package broker

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"t2c/pkg/onion"
	"t2c/pkg/trust"
	"t2c/pkg/wire"
)

// publicVolunteer : relais bénévole public servi sur 127.0.0.1, qui accepte les
// sondes de la clé officielle off.
func publicVolunteer(t *testing.T, off ed25519.PublicKey) (*Broker, string, *httptest.Server) {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(nil)
	b := New(Config{}, NewMeshOrigin())
	mux := http.NewServeMux()
	mux.Handle("GET /v1/ws", b)
	mux.Handle("GET /v1/mesh", b.MeshHandler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"
	if err := b.EnableMesh(MeshConfig{Key: k, Volunteer: true, PublicURL: u, Allow: []ed25519.PublicKey{off},
		AllowPrivateProbe: true}); err != nil {
		t.Fatal(err)
	}
	return b, u, srv
}

func officialMesh(t *testing.T, allowPrivate bool) *mesh {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(nil)
	b := New(Config{}, NewMeshOrigin())
	if err := b.EnableMesh(MeshConfig{Key: k, HasOrigin: true, AcceptVolunteers: true, MinVolunteerAge: -1,
		AllowPrivateProbe: allowPrivate, ProbeEvery: 50 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	return b.mesh
}

func TestProbe(t *testing.T) {
	off := officialMesh(t, true)
	v, u, _ := publicVolunteer(t, off.cfg.Key.Public().(ed25519.PublicKey))
	if !off.probeOnce1(u, v.mesh.self) {
		t.Fatal("sonde d'un bénévole honnête refusée")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if off.probeOnce1(u, hex.EncodeToString(other)) {
		t.Fatal("adresse qui répond avec une autre clé acceptée")
	}
	if v.MeshLinks() != 0 {
		t.Fatal("une sonde ne doit créer aucune liaison")
	}
	// sans autorisation explicite (tests), jamais d'adresse locale ni privée
	strict := officialMesh(t, false)
	if strict.probeOnce1(u, v.mesh.self) {
		t.Fatal("sonde vers 127.0.0.1 acceptée")
	}
	// une clé qui n'est pas celle d'un relais officiel ne peut pas sonder
	stranger := officialMesh(t, true)
	if stranger.probeOnce1(u, v.mesh.self) {
		t.Fatal("sonde d'un relais inconnu servie")
	}
}

func TestPublicAddressChecks(t *testing.T) {
	for _, a := range []string{"", "http://x/v1/ws", "ws:///v1/ws", "ws://u:p@x/v1/ws", "ws://x/v1/ws?a=1", // nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket -- adresses à REFUSER (test)
		"ws://x/autre", "ws://x/v1/ws#k=1", "wss://" + strings.Repeat("a", 250) + "/v1/ws", "hidden:x"} { // nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket -- adresses à REFUSER (test)
		if _, _, ok := publicMeshURL(a); ok {
			t.Fatalf("adresse acceptée à tort : %q", a)
		}
	}
	if w, m, ok := publicMeshURL("wss://relais.example:8443"); !ok || w != "wss://relais.example:8443/v1/ws" || m != "wss://relais.example:8443/v1/mesh" {
		t.Fatalf("normalisation : %q %q", w, m)
	}
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.102.42.17", "169.254.1.1",
		"0.0.0.0", "::1", "fe80::1", "fd00::1", "::", "224.0.0.1", "64:ff9b::a00:1"} {
		if publicIP(net.ParseIP(ip)) {
			t.Fatalf("adresse non publique acceptée : %s", ip)
		}
	}
	for _, ip := range []string{"185.233.100.85", "8.8.8.8", "2001:4860::8888"} {
		if !publicIP(net.ParseIP(ip)) {
			t.Fatalf("adresse publique refusée : %s", ip)
		}
	}
	// le contrôle a lieu à la connexion (après résolution) : « localhost » aussi
	if officialMesh(t, false).probeOnce1("ws://localhost:1/v1/ws", hex.EncodeToString(make([]byte, 32))) {
		t.Fatal("nom local accepté")
	}
}

// L'adresse n'est publiée qu'après une sonde réussie, et retirée dès qu'une
// nouvelle sonde échoue.
func TestURLPublishedOnlyWhenVerified(t *testing.T) {
	off := officialMesh(t, true)
	v, u, srv := publicVolunteer(t, off.cfg.Key.Public().(ed25519.PublicKey))
	l := &link{key: v.mesh.self, volunteer: true, family: "f", addr: u}
	off.links[l.key] = l
	off.sen.set(l.key, time.Now().Add(-time.Hour))
	entry := func() trust.VolunteerEntry {
		off.listMu.Lock()
		off.listRaw = nil // pas de cache entre deux lectures
		off.listMu.Unlock()
		raw, err := off.volunteerList()
		if err != nil {
			t.Fatal(err)
		}
		var vl trust.VolunteerList
		if err := json.Unmarshal(raw, &vl); err != nil || vl.Verify(off.cfg.Key.Public().(ed25519.PublicKey), time.Now()) != nil {
			t.Fatalf("liste invalide: %v", err)
		}
		if len(vl.Volunteers) != 1 {
			t.Fatalf("liste: %+v", vl.Volunteers)
		}
		return vl.Volunteers[0]
	}
	if e := entry(); e.URL != "" {
		t.Fatal("adresse publiée avant vérification")
	}
	wait := func(want bool) {
		for i := 0; i < 100; i++ {
			if l.probedAt.Load() > 0 && l.verified.Load() == want && !l.probing.Load() {
				return
			}
			off.reprobe()
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("vérification attendue : %v (vérifié=%v sonde=%v)", want, l.verified.Load(), l.probing.Load())
	}
	wait(true)
	if e := entry(); e.URL != u {
		t.Fatalf("adresse vérifiée non publiée : %q", e.URL)
	}
	srv.Close() // le bénévole n'est plus joignable : retiré à la sonde suivante
	wait(false)
	if e := entry(); e.URL != "" {
		t.Fatal("adresse injoignable encore publiée")
	}
}

// Liaisons entre bénévoles : un bénévole PUBLIC joint à la demande un bénévole
// public de l'annuaire ; celui-ci n'accepte que les bénévoles listés. Un relais
// caché (sans adresse publique) n'ouvre jamais de liaison vers un bénévole.
func TestPeerLinks(t *testing.T) {
	_, offPriv, _ := ed25519.GenerateKey(nil)
	off := offPriv.Public().(ed25519.PublicKey)
	v2, u2, _ := publicVolunteer(t, off)
	pub1, _, _ := publicVolunteer(t, off)
	pub3, _, _ := publicVolunteer(t, off)
	v1, v3 := pub1.mesh, pub3.mesh
	v1.cfg.AllowPrivateProbe, v3.cfg.AllowPrivateProbe = true, true
	_, hk, _ := ed25519.GenerateKey(nil)
	hb := New(Config{}, NewMeshOrigin())
	if err := hb.EnableMesh(MeshConfig{Key: hk, Volunteer: true, AllowPrivateProbe: true}); err != nil {
		t.Fatal(err)
	}
	hidden := hb.mesh
	setDir := func(m *mesh, es ...trust.VolunteerEntry) {
		m.dir.mu.Lock()
		m.dir.list = trust.VolunteerList{Volunteers: es}
		m.dir.at, m.dir.tried = time.Now(), time.Now()
		m.dir.mu.Unlock()
	}
	setDir(v2.mesh, trust.VolunteerEntry{Key: v1.self}, trust.VolunteerEntry{Key: hidden.self})
	setDir(v1, trust.VolunteerEntry{Key: v2.mesh.self, URL: u2})
	setDir(v3, trust.VolunteerEntry{Key: v2.mesh.self, URL: u2})
	setDir(hidden, trust.VolunteerEntry{Key: v2.mesh.self, URL: u2})
	if _, err := hidden.dialPeer(v2.mesh.self); err == nil {
		t.Fatal("un relais caché a ouvert une liaison vers un bénévole public")
	}
	time.Sleep(50 * time.Millisecond)
	if v2.MeshLinks() != 0 {
		t.Fatal("le bénévole public a reçu une connexion d'un relais caché")
	}
	l, err := v1.dialPeer(v2.mesh.self)
	if err != nil || !l.peer || !l.volunteer {
		t.Fatalf("liaison à la demande refusée : %v", err)
	}
	for i := 0; i < 50 && v2.MeshLinks() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if r := v2.mesh.linkByKey(v1.self); r == nil || !r.peer || !r.volunteer {
		t.Fatal("liaison entrante d'un bénévole listé absente ou sans droits réduits")
	}
	if _, err := v3.dialPeer(v2.mesh.self); err == nil {
		t.Fatal("bénévole non listé accepté")
	}
	if _, err := v1.dialPeer(v3.self); err == nil {
		t.Fatal("liaison vers un bénévole sans adresse publique")
	}
}

// fakeEnd : extrémité de circuit de test (trames reçues comptées).
type fakeEnd struct {
	key string
	got chan *wire.Frame
}

func (f *fakeEnd) sendFrame(fr *wire.Frame) error {
	select {
	case f.got <- fr:
	default:
	}
	return nil
}
func (f *fakeEnd) endpointKey() string { return f.key }

// Faille corrigée : un relais CACHÉ (app d'un membre) au milieu d'un circuit
// recevait CmdExtend vers la clé d'un bénévole public et s'y connectait de
// lui-même, révélant l'adresse IP du membre et la clé stable de son relais.
// Désormais le circuit est détruit et aucune connexion n'est tentée.
func TestHiddenRelayNeverDialsPeers(t *testing.T) {
	_, offPriv, _ := ed25519.GenerateKey(nil)
	spy, spyURL, _ := publicVolunteer(t, offPriv.Public().(ed25519.PublicKey))
	_, hk, _ := ed25519.GenerateKey(nil)
	hb := New(Config{}, NewMeshOrigin())
	if err := hb.EnableMesh(MeshConfig{Key: hk, Volunteer: true, AllowPrivateProbe: true}); err != nil {
		t.Fatal(err)
	}
	hidden := hb.mesh
	hidden.dir.mu.Lock()
	hidden.dir.list = trust.VolunteerList{Volunteers: []trust.VolunteerEntry{{Key: spy.mesh.self, URL: spyURL}}}
	hidden.dir.at, hidden.dir.tried = time.Now(), time.Now()
	hidden.dir.mu.Unlock()
	spy.mesh.dir.mu.Lock() // l'espion accepterait volontiers la liaison
	spy.mesh.dir.list = trust.VolunteerList{Volunteers: []trust.VolunteerEntry{{Key: hidden.self}}}
	spy.mesh.dir.at, spy.mesh.dir.tried = time.Now(), time.Now()
	spy.mesh.dir.mu.Unlock()

	prev := &fakeEnd{key: "l:officiel", got: make(chan *wire.Frame, 4)}
	c := &circuit{b: hb, prev: prev, prevID: 7, msgs: newBucket(50, 200), bytes: newBucket(1<<20, 1<<20), last: time.Now()}
	hb.circs.mu.Lock()
	hb.circs.byPrev[ckey(prev.key, 7)] = c
	hb.circs.mu.Unlock()
	spyKey, _ := hex.DecodeString(spy.mesh.self)
	cmd := append(append([]byte{onion.CmdExtend}, spyKey...), make([]byte, 32)...)
	c.process(cmd)
	select {
	case f := <-prev.got:
		if f.T != wire.TCircDestroy {
			t.Fatalf("trame inattendue : %v", f.T)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("circuit non détruit")
	}
	time.Sleep(300 * time.Millisecond)
	if spy.MeshLinks() != 0 || hb.MeshLinks() != 0 {
		t.Fatal("le relais caché s'est connecté au bénévole public (adresse du membre révélée)")
	}
}

func (m *mesh) probeOnce1(addr, key string) bool { ok, _ := m.probeOnce(addr, key); return ok }

// Famille d'un relais d'ENTRÉE : celle de l'adresse annoncée (résolue à la
// sonde), pas celle de sa liaison avec l'officiel. Deux entrées annoncées sur
// un même réseau mais reliées depuis deux réseaux différents comptent pour une
// même famille (plafond MaxPerFamily appliqué aux entrées publiées).
func TestPublicEntryFamilyFromAddr(t *testing.T) {
	off := officialMesh(t, true)
	off.cfg.MaxPerFamily = 1
	offPub := off.cfg.Key.Public().(ed25519.PublicKey)
	v1, u1, _ := publicVolunteer(t, offPub)
	v2, u2, _ := publicVolunteer(t, offPub)
	l1 := &link{m: off, key: v1.mesh.self, volunteer: true, family: "reseau-A", addr: u1}
	l2 := &link{m: off, key: v2.mesh.self, volunteer: true, family: "reseau-B", addr: u2}
	off.links[l1.key], off.links[l2.key] = l1, l2
	off.sen.set(l1.key, time.Now().Add(-time.Hour))
	off.sen.set(l2.key, time.Now().Add(-time.Hour))
	probe := func(l *link) {
		off.probe(l)
		for i := 0; i < 200 && (l.probing.Load() || l.probedAt.Load() == 0); i++ {
			time.Sleep(10 * time.Millisecond)
		}
	}
	probe(l1)
	probe(l2)
	want := off.familyOf("127.0.0.1", "")
	if l1.pubFamily != want || l2.pubFamily != want {
		t.Fatalf("famille d'entrée calculée hors de l'adresse annoncée : %q %q (attendu %q)", l1.pubFamily, l2.pubFamily, want)
	}
	if l1.verified.Load() == l2.verified.Load() {
		t.Fatalf("plafond par famille des entrées non appliqué : %v %v", l1.verified.Load(), l2.verified.Load())
	}
	off.listMu.Lock()
	off.listRaw = nil
	off.listMu.Unlock()
	raw, _ := off.volunteerList()
	var vl trust.VolunteerList
	_ = json.Unmarshal(raw, &vl)
	for _, e := range vl.Volunteers {
		if e.URL != "" && e.Family != want {
			t.Fatalf("entrée publiée avec la famille de sa liaison : %+v", e)
		}
	}
	// réseau de test : le crochet TestFamilyOf garde la main
	off.cfg.TestFamilyOf = func(k string) string { return "fam-" + k[:4] }
	l1.probedAt.Store(0)
	probe(l1)
	if l1.pubFamily != off.familyOf("", l1.key) {
		t.Fatal("TestFamilyOf ignoré pour la famille d'entrée")
	}
}

// Production : forme stricte de l'adresse annoncée (wss, nom, port 443/8443).
func TestStrictPublicURL(t *testing.T) {
	for _, a := range []string{"ws://relais.example/v1/ws", "wss://185.233.100.85/v1/ws", "wss://[2001:db8::1]/v1/ws", // nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket -- adresses à REFUSER (test)
		"wss://relais.example:22/v1/ws", "wss://relais.example:80/v1/ws", "wss://localhost/v1/ws", "wss://intranet/v1/ws"} {
		if _, ok := strictPublicURL(a); ok {
			t.Fatalf("adresse acceptée à tort en production : %q", a)
		}
	}
	for a, want := range map[string]string{"wss://Relais.Example/v1/ws": "relais.example:443", "wss://relais.example:8443/v1/ws": "relais.example:8443",
		"wss://relais.example:443/v1/ws": "relais.example:443"} {
		if got, ok := strictPublicURL(a); !ok || got != want {
			t.Fatalf("%q : %q %v, attendu %q", a, got, ok, want)
		}
	}
}

// Production : sans TXT « k=<clé> » sur le nom annoncé, aucune connexion.
func TestProbeNeedsTXT(t *testing.T) {
	key := hex.EncodeToString(make([]byte, 32))
	asked := ""
	old := lookupTXT
	t.Cleanup(func() { lookupTXT = old })
	lookupTXT = func(_ context.Context, name string) ([]string, error) {
		asked = name
		return []string{"v=autre", "k=" + strings.Repeat("ab", 32)}, nil
	}
	strict := officialMesh(t, false)
	if strict.probeOnce1("wss://relais.example/v1/ws", key) {
		t.Fatal("sonde acceptée sans TXT portant la clé")
	}
	if asked != "_t2c-relay.relais.example" {
		t.Fatalf("TXT demandé : %q", asked)
	}
	ctx := context.Background()
	if !probeTXTOK(ctx, "relais.example", strings.Repeat("ab", 32)) || !probeTXTOK(ctx, "relais.example", strings.Repeat("AB", 32)) {
		t.Fatal("TXT portant la clé refusé")
	}
	asked = ""
	if strict.probeOnce1("wss://185.233.100.85/v1/ws", key) || asked != "" {
		t.Fatal("adresse IP : aucune résolution ni connexion attendue")
	}
}

// Limitation : une cible une fois par cinquième de période, quelle que soit
// la clé ; une clé en échec attend de plus en plus, même reconnectée.
func TestProbeGate(t *testing.T) {
	m := officialMesh(t, false)
	m.cfg.ProbeEvery = 10 * time.Minute
	now := time.Now()
	if !m.probeGate("k1", "relais.example:443", now) {
		t.Fatal("première sonde refusée")
	}
	if m.probeGate("k2", "relais.example:443", now.Add(time.Minute)) {
		t.Fatal("même cible sondée deux fois en rafale (autre clé)")
	}
	if !m.probeGate("k2", "relais.example:443", now.Add(2*time.Minute+time.Second)) {
		t.Fatal("cible bloquée au-delà de la limite")
	}
	m.probeResult("k3", false, now)
	m.probeResult("k3", false, now)
	m.probeResult("k3", false, now)
	if m.probeGate("k3", "autre.example:443", now.Add(7*time.Minute)) {
		t.Fatal("clé en échec (3 fois) sondée avant 8 min")
	}
	if !m.probeGate("k3", "autre.example:443", now.Add(8*time.Minute+time.Second)) {
		t.Fatal("clé en échec jamais resondée")
	}
	for i := 0; i < 20; i++ {
		m.probeResult("k4", false, now)
	}
	if m.probeGate("k4", "x.example:443", now.Add(probeBackoffMax-time.Second)) || !m.probeGate("k4", "x.example:443", now.Add(probeBackoffMax+time.Second)) {
		t.Fatal("attente maximale de 6 h non respectée")
	}
	m.probeResult("k4", true, now)
	if !m.probeGate("k4", "y.example:443", now) {
		t.Fatal("réussite : compteur d'échecs non remis à zéro")
	}
}

// Limitation par IP résolue : plusieurs noms vers la même IP = une sonde.
func TestIPGate(t *testing.T) {
	m := officialMesh(t, false)
	m.cfg.ProbeEvery = 10 * time.Minute
	now, ip := time.Now(), net.ParseIP("203.0.113.7")
	if !m.ipGate(ip, now) {
		t.Fatal("première sonde refusée")
	}
	if m.ipGate(ip, now.Add(time.Minute)) {
		t.Fatal("même IP sondée deux fois en rafale")
	}
	if !m.ipGate(net.ParseIP("203.0.113.8"), now.Add(time.Minute)) {
		t.Fatal("autre IP bloquée")
	}
	if !m.ipGate(ip, now.Add(2*time.Minute+time.Second)) {
		t.Fatal("IP bloquée au-delà de la limite")
	}
}

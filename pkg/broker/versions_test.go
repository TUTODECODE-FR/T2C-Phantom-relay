package broker

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"t2c/pkg/peerid"
	"t2c/pkg/trust"
	"t2c/pkg/wire"
)

// catalogOrigin : origine en mémoire qui ne sert qu'un catalogue signé.
type catalogOrigin struct{ raw []byte }

func (o catalogOrigin) Catalog() ([]byte, error)               { return o.raw, nil }
func (catalogOrigin) Hosts() ([]byte, error)                   { return nil, errors.New("absent") }
func (catalogOrigin) Manifest(string) ([]byte, error)          { return nil, errors.New("absent") }
func (catalogOrigin) Chunk(string, int) ([]byte, error)        { return nil, errors.New("absent") }
func (catalogOrigin) AuditResult(string, string, bool) error   { return nil }
func (catalogOrigin) Report(string, string, string, int) error { return nil }
func (catalogOrigin) Volunteer(string, string) (*trust.Ticket, error) {
	return nil, errors.New("absent")
}
func (catalogOrigin) AuditExpect(string, int, []byte) ([]byte, error) {
	return nil, errors.New("absent")
}

// versionNet : relais officiel dont le catalogue porte un avis de version
// (minimum 2.5.0) signé par la racine.
func versionNet(t *testing.T, allowDev bool, allow ...ed25519.PublicKey) (*Broker, ed25519.PublicKey, string, *trust.VersionNotice) {
	t.Helper()
	root, rootPriv, _ := ed25519.GenerateKey(nil)
	cat := &trust.Catalog{Version: 1, Issued: time.Now().Unix()}
	if err := cat.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	vn := &trust.VersionNotice{Version: 1, Issued: time.Now().Unix(), Latest: "2.6.0", Minimum: "2.5.0", URL: "https://example.org/release"}
	if err := vn.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	cat.Versions = vn
	raw, _ := json.Marshal(cat)
	_, k, _ := ed25519.GenerateKey(nil)
	b := New(Config{RootKey: root, MintBits: 8, AllowDevVersions: allowDev}, catalogOrigin{raw})
	if err := b.EnableMesh(MeshConfig{Key: k, HasOrigin: true, AcceptVolunteers: true, VolunteerBits: 8,
		MinVolunteerAge: -1, Allow: allow}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /v1/ws", b)
	mux.Handle("GET /v1/mesh", b.MeshHandler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return b, root, "ws" + strings.TrimPrefix(srv.URL, "http"), vn
}

// memberHello : poignée de main d'un membre annonçant version (omit = champ
// absent, comme les applications d'avant l'avis). Renvoie la réponse du relais.
func memberHello(t *testing.T, base, version string) *wire.Frame {
	t.Helper()
	id, err := peerid.New(8)
	if err != nil {
		t.Fatal(err)
	}
	ws, _, err := (&websocket.Dialer{Subprotocols: []string{wire.Subprotocol}}).Dial(base+"/v1/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := wire.NewConn(ws)
	defer c.Close()
	f, err := c.Recv()
	if err != nil || f.T != wire.TChallenge {
		t.Fatal("défi attendu")
	}
	_ = c.Send(&wire.Frame{T: wire.THello, H: wire.Header{Pub: id.Pub, Mint: id.MintNonce, MintBits: id.MintBits,
		NoisePub: id.Noise.PublicKey().Bytes(), NoiseSig: id.NoiseSig, Sig: ed25519.Sign(id.Priv, wire.HelloPayload(f.H.Nonce)),
		Version: version}})
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err = c.Recv()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func refusedObsolete(t *testing.T, f *wire.Frame, root ed25519.PublicKey, vn *trust.VersionNotice) bool {
	t.Helper()
	if f.T != wire.TError || f.H.Err != wire.ErrObsolete {
		return false
	}
	// l'avis signé est joint au refus : adresse de mise à jour vérifiable
	var got trust.VersionNotice
	if json.Unmarshal(f.Data, &got) != nil || got.Verify(root) != nil || got.URL != vn.URL {
		t.Fatal("avis joint au refus absent ou invalide")
	}
	return true
}

func TestHelloVersionMinimum(t *testing.T) {
	_, root, base, vn := versionNet(t, false)
	// "" = ancienne application sans champ version : refusée dès qu'un minimum est fixé
	for _, v := range []string{"2.4.9", "v1.0.0", "dev", "", "2.5.0-rc1", "n'importe"} {
		if !refusedObsolete(t, memberHello(t, base, v), root, vn) {
			t.Fatalf("version %q : refus « %s » attendu", v, wire.ErrObsolete)
		}
	}
	for _, v := range []string{"2.5.0", "v2.6.0", "3.0.0"} {
		if f := memberHello(t, base, v); f.T != wire.TWelcome {
			t.Fatalf("version %q refusée : %+v", v, f.H)
		}
	}
}

func TestHelloDevVersions(t *testing.T) {
	_, root, base, vn := versionNet(t, true)
	if f := memberHello(t, base, "dev"); f.T != wire.TWelcome {
		t.Fatalf("« dev » refusée avec AllowDevVersions : %+v", f.H)
	}
	if !refusedObsolete(t, memberHello(t, base, "2.4.0"), root, vn) {
		t.Fatal("AllowDevVersions ne doit pas laisser passer une vieille version")
	}
}

// meshHello : poignée de main mesh d'un relais (kind = volunteer ou relay).
func meshHello(t *testing.T, base string, priv ed25519.PrivateKey, kind string, mint uint64, bits int, version string) bool {
	t.Helper()
	ws, _, err := (&websocket.Dialer{Subprotocols: []string{wire.MeshSubprotocol}}).Dial(base+"/v1/mesh", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := wire.NewConn(ws)
	defer c.Close()
	f, err := c.Recv()
	if err != nil || f.T != wire.TMeshHello {
		t.Fatal("défi mesh attendu")
	}
	_ = c.Send(&wire.Frame{T: wire.TMeshHello, H: wire.Header{
		Pub: priv.Public().(ed25519.PublicKey), Sig: ed25519.Sign(priv, wire.HandshakePayload(wire.HSMesh, f.H.Nonce)),
		Nonce: make([]byte, 32), Kind: kind, Mint: mint, MintBits: bits, Version: version,
	}})
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	r, err := c.Recv()
	return err == nil && r.T == wire.TMeshHello
}

func TestMeshVersionMinimum(t *testing.T) {
	_, offPriv, _ := ed25519.GenerateKey(nil)
	b, _, base, _ := versionNet(t, false, offPriv.Public().(ed25519.PublicKey))
	vol, err := peerid.New(8)
	if err != nil {
		t.Fatal(err)
	}
	if meshHello(t, base, vol.Priv, kindVolunteer, vol.MintNonce, vol.MintBits, "2.4.0") {
		t.Fatal("bénévole sous le minimum admis")
	}
	if meshHello(t, base, vol.Priv, kindVolunteer, vol.MintNonce, vol.MintBits, "") {
		t.Fatal("bénévole sans version admis")
	}
	if !meshHello(t, base, vol.Priv, kindVolunteer, vol.MintNonce, vol.MintBits, "2.5.0") {
		t.Fatal("bénévole à jour refusé")
	}
	// relais officiel (liste racine / -mesh-allow) sous le minimum : signalé, jamais refusé
	if !meshHello(t, base, offPriv, "relay", 0, 0, "1.0.0") {
		t.Fatal("relais officiel refusé pour sa version")
	}
	if b.Versions() == nil {
		t.Fatal("avis de version absent")
	}
}

package banc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"t2c-relay/pkg/broker"

	"t2c/pkg/peerclient"
	"t2c/pkg/peerid"
	"t2c/pkg/relayauth"
	"t2c/pkg/trust"
)

// testBits : proof of work of test identities (kept low, the bench must be fast).
const testBits = 8

const siteID = "banc"

// trackListener remembers every accepted connection, so that stopping a relay
// can cut its WebSockets the way a killed process would (httptest.Server.Close
// does not close hijacked connections and would wait for their handlers).
type trackListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *trackListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *trackListener) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
	l.conns = nil
}

type relay struct {
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
	b      *broker.Broker
	ln     *trackListener
	srv    *httptest.Server
	cancel context.CancelFunc
	wsURL  string
	once   sync.Once
	down   atomic.Bool
}

// stop : the relay disappears (mesh links, member sessions, listener).
func (r *relay) stop() {
	r.once.Do(func() {
		r.down.Store(true)
		r.cancel()
		r.ln.closeAll()
		r.srv.Close()
	})
}

type bench struct {
	t        *testing.T
	rootPub  ed25519.PublicKey
	site     []byte
	manifest *trust.Manifest
	list     *trust.RelayList
	relays   []*relay
	chunks   atomic.Int64 // chunks served by the origin
	// attaques simulées côté origine (compromise ou chemin relais → origine piégé)
	corruptChunks atomic.Bool // morceaux falsifiés
	forgeManifest atomic.Bool // manifeste signé par une autre clé que la racine
	forgedRaw     []byte
}

// newBench : test root key, signed catalog with one tiny site, n official
// relays listed in a root-signed relay list, all federated over the mesh.
func newBench(t *testing.T, n int) *bench {
	t.Helper()
	t.Setenv("T2C_NO_BROWSER_SETUP", "1")
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	bn := &bench{t: t, rootPub: rootPub}

	// listeners first: the signed relay list needs their addresses
	var entries []string
	var keys []ed25519.PublicKey
	for range n {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		r := &relay{priv: priv, pub: pub, ln: &trackListener{Listener: ln}}
		// nosemgrep: detect-insecure-websocket -- banc local sur 127.0.0.1, jamais sur le réseau
		r.wsURL = "ws://" + ln.Addr().String() + "/v1/ws"
		bn.relays = append(bn.relays, r)
		entries = append(entries, r.wsURL+"#k="+hex.EncodeToString(pub))
		keys = append(keys, pub)
	}
	now := time.Now().Unix()
	bn.list = &trust.RelayList{Version: 1, Issued: now, Relays: entries}
	if err := bn.list.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}

	// tiny site: one page, one chunk
	var page strings.Builder
	page.WriteString("<!doctype html><html lang=\"fr\"><title>Banc de test</title><body>\n")
	for i := range 64 {
		fmt.Fprintf(&page, "<p>ligne %d du banc de test réseau</p>\n", i)
	}
	page.WriteString("</body></html>\n")
	bn.site = []byte(page.String())
	bn.manifest, err = trust.BuildManifest(siteID, bytes.NewReader(bn.site))
	if err != nil {
		t.Fatal(err)
	}
	if err := bn.manifest.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	manRaw, _ := json.Marshal(bn.manifest)
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	forged := *bn.manifest
	if err := forged.Sign(otherPriv); err != nil {
		t.Fatal(err)
	}
	bn.forgedRaw, _ = json.Marshal(&forged)
	cat := &trust.Catalog{Version: 1, Issued: now, Sites: []trust.SiteEntry{{
		ID: siteID, Alias: siteID, Title: "Banc de test", Root: bn.manifest.Root, Size: bn.manifest.Size,
	}}}
	if err := cat.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	cat.Relays = bn.list
	catRaw, _ := json.Marshal(cat)

	// origin: only the relays' keys are accepted (signed requests, as t2c-serv)
	ver := &relayauth.Verifier{Keys: keys}
	om := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if ver.Verify(r.Header.Get(relayauth.Header), r.Method, r.URL.Path, nil, time.Now()) != nil {
				http.Error(w, "refusé", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}
	om.HandleFunc("GET /v1/catalog", auth(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(catRaw) }))
	om.HandleFunc("GET /v1/manifest/{root}", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("root") != bn.manifest.Root {
			http.NotFound(w, r)
			return
		}
		if bn.forgeManifest.Load() {
			_, _ = w.Write(bn.forgedRaw)
			return
		}
		_, _ = w.Write(manRaw)
	}))
	om.HandleFunc("GET /v1/chunk/{root}/{i}", auth(func(w http.ResponseWriter, r *http.Request) {
		i, err := strconv.Atoi(r.PathValue("i"))
		if r.PathValue("root") != bn.manifest.Root || err != nil || i < 0 || i >= len(bn.manifest.Chunks) {
			http.NotFound(w, r)
			return
		}
		bn.chunks.Add(1)
		end := min(len(bn.site), (i+1)*trust.ChunkSize)
		chunk := bytes.Clone(bn.site[i*trust.ChunkSize : end])
		if bn.corruptChunks.Load() {
			chunk[len(chunk)/2] ^= 0xff
		}
		_, _ = w.Write(chunk)
	}))
	origin := httptest.NewServer(om)
	t.Cleanup(origin.Close)

	quiet := log.New(io.Discard, "", 0)
	for _, r := range bn.relays {
		r.b = broker.New(broker.Config{RootKey: rootPub, MintBits: testBits, Logger: quiet},
			broker.NewOriginHTTP(origin.URL, r.priv))
		if err := r.b.EnableMesh(broker.MeshConfig{Key: r.priv, HasOrigin: true,
			Every: 100 * time.Millisecond, LoadEvery: -1}); err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.Handle("GET /v1/ws", r.b)
		mux.Handle("GET /v1/mesh", r.b.MeshHandler())
		r.srv = httptest.NewUnstartedServer(mux)
		_ = r.srv.Listener.Close()
		r.srv.Listener = r.ln
		r.srv.Start()
		ctx, cancel := context.WithCancel(context.Background())
		r.cancel = cancel
		go r.b.RunMesh(ctx)
		t.Cleanup(r.stop)
	}
	bn.waitFederated()
	return bn
}

// waitFederated : every running relay is linked to every other running relay.
func (bn *bench) waitFederated() {
	bn.t.Helper()
	var live []*relay
	for _, r := range bn.relays {
		if !r.down.Load() {
			live = append(live, r)
		}
	}
	eventually(bn.t, 10*time.Second, "fédération incomplète", func() bool {
		for _, r := range live {
			if r.b.MeshLinks() != len(live)-1 {
				return false
			}
		}
		return true
	})
}

// relayKeys : official relays as a client learns them, from the root-signed list.
func (bn *bench) relayKeys() []peerclient.RelayKey {
	bn.t.Helper()
	if err := bn.list.Verify(bn.rootPub); err != nil {
		bn.t.Fatal(err)
	}
	var out []peerclient.RelayKey
	for _, e := range bn.list.Relays {
		k, ok := trust.RelayEntryKey(e)
		if !ok {
			bn.t.Fatalf("entrée sans clé : %s", e)
		}
		u, _, _ := strings.Cut(e, "#")
		out = append(out, peerclient.RelayKey{URL: u, Key: k})
	}
	return out
}

func (bn *bench) relayByKey(k ed25519.PublicKey) *relay {
	for _, r := range bn.relays {
		if r.pub.Equal(k) {
			return r
		}
	}
	return nil
}

// dial : anonymous member connected to relay entry.
func (bn *bench) dial(entry int) (*peerclient.Client, error) {
	bn.t.Helper()
	id, err := peerid.New(testBits)
	if err != nil {
		bn.t.Fatal(err)
	}
	r := bn.relays[entry]
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := peerclient.Dial(ctx, r.wsURL, id, peerclient.Options{
		RootKey: bn.rootPub, Anonymous: true, EntryKey: r.pub, Relays: bn.relayKeys(),
	})
	if err == nil {
		bn.t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

// checkCircuit : active circuit, entered through relay entry, 2 or 3 distinct
// official relays, none of them stopped, every hop keyed by the hybrid
// post-quantum handshake (X25519 + ML-KEM-1024).
func (bn *bench) checkCircuit(c *peerclient.Client, entry int) {
	bn.t.Helper()
	keys := c.CircuitKeys()
	if !c.Anonymous() || len(keys) < 2 || len(keys) > 3 || c.CircuitHops() != len(keys) {
		bn.t.Fatalf("circuit anonyme attendu : %d sauts, actif=%v", len(keys), c.Anonymous())
	}
	if n := c.CircuitPostQuantumHops(); n != len(keys) {
		bn.t.Fatalf("circuit non post-quantique : %d sauts hybrides sur %d", n, len(keys))
	}
	if !keys[0].Equal(bn.relays[entry].pub) {
		bn.t.Fatal("le circuit n'entre pas par le relais de connexion")
	}
	for i, k := range keys {
		r := bn.relayByKey(k)
		if r == nil {
			bn.t.Fatal("relais hors de la liste signée dans le circuit")
		}
		if r.down.Load() {
			bn.t.Fatal("relais arrêté dans le circuit")
		}
		if hasKey(keys[:i], k) {
			bn.t.Fatal("relais en double dans le circuit")
		}
	}
}

// fetchSite : signed catalog, then the site's page through the circuit,
// checked against the root-signed manifest.
func (bn *bench) fetchSite(c *peerclient.Client) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cat, err := c.Catalog(ctx)
	if err != nil {
		return fmt.Errorf("catalogue : %w", err)
	}
	if cat.Relays == nil || len(cat.Relays.Relays) != len(bn.relays) {
		return errors.New("liste de relais signée absente du catalogue")
	}
	s, ok := cat.Find(siteID)
	if !ok || s.Root != bn.manifest.Root {
		return errors.New("site absent du catalogue")
	}
	data, m, st, err := c.Fetch(ctx, s.Root)
	if err != nil {
		return fmt.Errorf("site : %w", err)
	}
	if m.Root != bn.manifest.Root || !bytes.Equal(data, bn.site) {
		return errors.New("contenu reçu différent du site publié")
	}
	for i := range m.Chunks {
		if !m.VerifyChunk(i, data[i*m.ChunkSize:min(len(data), (i+1)*m.ChunkSize)]) {
			return fmt.Errorf("morceau %d non conforme au manifeste", i)
		}
	}
	if st.FromOrigin.Load() != int64(len(m.Chunks)) || st.BadChunks.Load() != 0 {
		return fmt.Errorf("provenance inattendue : origine=%d invalides=%d", st.FromOrigin.Load(), st.BadChunks.Load())
	}
	return nil
}

func eventually(t *testing.T, d time.Duration, msg string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Scenario 1-2: federation of 3 official relays, anonymous members entering
// through different relays build a circuit and fetch the signed site.
func TestBancCircuitAndFetch(t *testing.T) {
	bn := newBench(t, 3)
	for entry := range bn.relays {
		c, err := bn.dial(entry)
		if err != nil {
			t.Fatalf("connexion anonyme par le relais %d : %v", entry, err)
		}
		bn.checkCircuit(c, entry)
		if err := bn.fetchSite(c); err != nil {
			t.Fatalf("membre entré par le relais %d : %v", entry, err)
		}
		// a fresh circuit (new pseudonym) works too
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err = c.RenewCircuit(ctx)
		cancel()
		if err != nil {
			t.Fatalf("renouvellement du circuit : %v", err)
		}
		bn.checkCircuit(c, entry)
		if err := bn.fetchSite(c); err != nil {
			t.Fatalf("après renouvellement : %v", err)
		}
	}
	if bn.chunks.Load() == 0 {
		t.Fatal("aucun morceau demandé à l'origine")
	}
}

// Scenario 3: an official relay of the member's circuit stops; the member
// renews its circuit through the remaining relays, and new members still get in.
func TestBancRelayDown(t *testing.T) {
	bn := newBench(t, 3)
	c, err := bn.dial(0)
	if err != nil {
		t.Fatal(err)
	}
	bn.checkCircuit(c, 0)
	if err := bn.fetchSite(c); err != nil {
		t.Fatal(err)
	}
	keys := c.CircuitKeys()
	victim := bn.relayByKey(keys[len(keys)-1]) // exit of the current circuit (never the entry)
	victim.stop()
	bn.waitFederated()
	// the dead circuit is torn down (destroy propagated by the relays)
	eventually(t, 10*time.Second, "circuit par le relais arrêté toujours actif", func() bool {
		return !hasKey(c.CircuitKeys(), victim.pub)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err = c.RenewCircuit(ctx)
	cancel()
	if err != nil {
		t.Fatalf("circuit sans le relais arrêté : %v", err)
	}
	bn.checkCircuit(c, 0)
	if err := bn.fetchSite(c); err != nil {
		t.Fatalf("après l'arrêt d'un relais : %v", err)
	}
	// new members, through each remaining relay, several times (random paths
	// that start through the stopped relay must fall back to the others)
	for entry, r := range bn.relays {
		if r == victim {
			continue
		}
		for range 4 {
			nc, err := bn.dial(entry)
			if err != nil {
				t.Fatalf("nouveau membre par le relais %d : %v", entry, err)
			}
			bn.checkCircuit(nc, entry)
			if err := bn.fetchSite(nc); err != nil {
				t.Fatal(err)
			}
			_ = nc.Close()
		}
	}
	// the stopped relay itself refuses everyone
	if _, err := bn.dial(slices.Index(bn.relays, victim)); err == nil {
		t.Fatal("connexion à un relais arrêté acceptée")
	}
}

// Scenario 4: fail-closed. With a single reachable relay and no volunteers,
// anonymous mode never falls back to a direct (non-anonymous) connection.
func TestBancFailClosed(t *testing.T) {
	t.Run("liste à un seul relais", func(t *testing.T) {
		bn := newBench(t, 1)
		c, err := bn.dial(0)
		if !errors.Is(err, peerclient.ErrNoCircuit) || c != nil {
			t.Fatalf("ErrNoCircuit attendu, obtenu %v", err)
		}
	})

	t.Run("autres relais arrêtés", func(t *testing.T) {
		bn := newBench(t, 3)
		// a member connected before the outage
		c, err := bn.dial(0)
		if err != nil {
			t.Fatal(err)
		}
		if err := bn.fetchSite(c); err != nil {
			t.Fatal(err)
		}
		bn.relays[1].stop()
		bn.relays[2].stop()
		bn.waitFederated()

		start := time.Now()
		nc, err := bn.dial(0)
		if !errors.Is(err, peerclient.ErrNoCircuit) || nc != nil {
			t.Fatalf("ErrNoCircuit attendu, obtenu %v", err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("échec trop lent (%v) : les refus de circuit doivent être immédiats", d)
		}

		// the member already connected loses its circuit and its requests are
		// refused instead of being sent in clear to the entry relay
		eventually(t, 10*time.Second, "circuit toujours actif sans relais de sortie", func() bool { return !c.Anonymous() })
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := c.Catalog(ctx); !errors.Is(err, peerclient.ErrNoCircuit) {
			t.Fatalf("demande sans circuit : ErrNoCircuit attendu, obtenu %v", err)
		}
		if _, err := c.Manifest(ctx, bn.manifest.Root); !errors.Is(err, peerclient.ErrNoCircuit) {
			t.Fatalf("manifeste sans circuit : ErrNoCircuit attendu, obtenu %v", err)
		}
		if err := c.RenewCircuit(ctx); !errors.Is(err, peerclient.ErrNoCircuit) {
			t.Fatalf("renouvellement : ErrNoCircuit attendu, obtenu %v", err)
		}
	})
}

func hasKey(keys []ed25519.PublicKey, k ed25519.PublicKey) bool {
	return slices.ContainsFunc(keys, func(x ed25519.PublicKey) bool { return x.Equal(k) })
}

// Scénario 5 (attaque) : l'adresse d'un relais est détournée (DNS piraté,
// Wi-Fi piégé) vers un autre relais. Le membre attend la clé du relais
// annoncé : la connexion est refusée au lieu de passer par l'imposteur.
func TestBancFauxRelaisEntree(t *testing.T) {
	bn := newBench(t, 3)
	id, err := peerid.New(testBits)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := peerclient.Dial(ctx, bn.relays[1].wsURL, id, peerclient.Options{
		RootKey: bn.rootPub, Anonymous: true, EntryKey: bn.relays[0].pub, Relays: bn.relayKeys(),
	})
	if err == nil {
		_ = c.Close()
		t.Fatal("connexion acceptée par un relais qui n'a pas la clé attendue")
	}
}

// Scénarios 6-7 (attaque) : origine compromise ou chemin relais → origine
// piégé. Un morceau falsifié ou un manifeste qui n'est pas signé par la
// racine n'arrive jamais au membre : la demande échoue.
func TestBancOrigineCompromise(t *testing.T) {
	for nom, piege := range map[string]func(*bench){
		"morceau falsifié": func(bn *bench) { bn.corruptChunks.Store(true) },
		"manifeste forgé":  func(bn *bench) { bn.forgeManifest.Store(true) },
	} {
		t.Run(nom, func(t *testing.T) {
			bn := newBench(t, 3)
			piege(bn)
			c, err := bn.dial(0)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			data, _, _, err := c.Fetch(ctx, bn.manifest.Root)
			if err == nil {
				t.Fatalf("site livré malgré l'attaque (%d octets)", len(data))
			}
			// l'attaque cesse : le site redevient accessible (pas de blocage durable)
			bn.corruptChunks.Store(false)
			bn.forgeManifest.Store(false)
			eventually(t, 10*time.Second, "site inaccessible après la fin de l'attaque", func() bool {
				return bn.fetchSite(c) == nil
			})
		})
	}
}

// Scénario 8 (attaque) : un relais pirate, absent de la liste signée par la
// racine, tente de se fédérer. Aucun relais officiel ne le relie et il
// n'apparaît dans aucun circuit.
func TestBancRelaisPirate(t *testing.T) {
	bn := newBench(t, 3)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	quiet := log.New(io.Discard, "", 0)
	pirate := broker.New(broker.Config{RootKey: bn.rootPub, MintBits: testBits, Logger: quiet}, broker.NewMeshOrigin()) // comme un vrai relais caché d'app
	// il se présente comme relais caché d'une app, la seule porte d'entrée
	// pour une clé hors liste ; les relais officiels du banc n'en acceptent pas
	if err := pirate.EnableMesh(broker.MeshConfig{Key: priv, Every: 100 * time.Millisecond, LoadEvery: -1,
		Volunteer: true, Official: bn.list.Relays}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go pirate.RunMesh(ctx)
	time.Sleep(time.Second) // plusieurs tentatives de fédération
	if n := pirate.MeshLinks(); n != 0 {
		t.Fatalf("le pirate a obtenu %d liaison(s)", n)
	}
	for i, r := range bn.relays {
		if n := r.b.MeshLinks(); n != len(bn.relays)-1 {
			t.Fatalf("relais %d : %d liaisons (le pirate a été accepté ?)", i, n)
		}
	}
	for range 5 {
		c, err := bn.dial(0)
		if err != nil {
			t.Fatal(err)
		}
		if hasKey(c.CircuitKeys(), pub) {
			t.Fatal("relais pirate dans un circuit")
		}
		bn.checkCircuit(c, 0)
		_ = c.Close()
	}
}

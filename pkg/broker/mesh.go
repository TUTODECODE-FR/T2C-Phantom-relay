package broker

// Fédération de relais.
//
// Plusieurs relais, chacun listé avec sa clé dans la liste signée hosts.json
// (entrée bootstrap « wss://hôte/v1/ws#k=<clé hex> »), se relient entre eux :
//   - liaison authentifiée des deux côtés (chaque relais signe le nonce de l'autre ;
//     seules les clés de la liste signée, ou explicitement autorisées, sont acceptées) ;
//   - chaque relais publie à ses voisins l'annuaire de SES bénévoles ;
//   - un pair connecté au relais B peut joindre un bénévole connecté au relais A :
//     B transmet la trame chiffrée à A (un seul saut, jamais plus) ;
//   - un relais sans accès à l'origine passe par un relais « amont » qui en a un.
//
// Les relais ne voient toujours que des clés pseudonymes et des données chiffrées
// de bout en bout ; chacun ne connaît que l'IP des pairs qui se connectent à lui.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"t2c/pkg/peerid"
	"t2c/pkg/trust"
	"t2c/pkg/wire"
)

// MeshConfig : identité du relais dans la fédération.
type MeshConfig struct {
	Key       ed25519.PrivateKey
	HasOrigin bool                // ce relais joint l'origine directement
	Upstream  string              // relais amont « wss://…/v1/ws#k=hex » (obligatoire sans origine)
	Allow     []ed25519.PublicKey // clés acceptées en plus de la liste signée
	Every     time.Duration       // période de (re)connexion et de publication (défaut 15 s)

	// Relais officiel : accepte les relais bénévoles cachés (apps), dont la
	// clé a coûté une preuve de travail d'au moins VolunteerBits bits.
	AcceptVolunteers bool
	VolunteerBits    int
	MaxVolunteers    int // défaut 5000

	// Relais bénévole caché (intégré à l'app) : se connecte lui-même à tous les
	// relais officiels (Official, fournis depuis le catalogue vérifié), n'écoute
	// rien, et ne sert QUE de relais du milieu (ni entrée, ni sortie).
	Volunteer bool
	Mint      uint64 // preuve de travail de Key
	MintBits  int
	Official  []string
	// VolunteerExit : ce relais bénévole accepte aussi d'être la SORTIE de
	// circuits (il lit alors les demandes, sous pseudonyme jetable, jamais
	// l'adresse du membre ; tout ce qu'il transmet est signé et vérifié).
	VolunteerExit bool
	// MinVolunteerAge : ancienneté avant qu'un relais bénévole soit proposé
	// aux membres (défaut 24 h : une armée de relais créés d'un coup est inutile).
	MinVolunteerAge time.Duration
	// MaxCircuits : circuits portés en même temps (relais caché d'une app : 64).
	MaxCircuits int
	// MaxPerFamily : relais bénévoles d'un même réseau acceptés (défaut 8) :
	// lancer des milliers de relais depuis une poignée de machines ne sert à rien.
	MaxPerFamily int
	// LoadEvery : rapport de charge au serveur maison (défaut 1 min ; <0 = jamais).
	// Les relais bénévoles n'en envoient jamais.
	LoadEvery time.Duration
}

// RampVolunteer : ancienneté au bout de laquelle un relais bénévole est choisi
// à plein régime (avant, il l'est proportionnellement moins).
const RampVolunteer = 14 * 24 * time.Hour

// DefaultVolunteerBits : preuve de travail exigée d'un relais bénévole
// (24 bits : quelques secondes une seule fois pour une app, très coûteux pour
// qui voudrait en créer des milliers).
const DefaultVolunteerBits = 24

const (
	meshRPCTimeout = 25 * time.Second
	routeTTL       = 5 * time.Minute
	maxRoutes      = 50_000
)

type mesh struct {
	b      *Broker
	cfg    MeshConfig
	self   string // clé publique hex de ce relais
	up     *relayEntry
	upgr   websocket.Upgrader
	nextQ  atomic.Uint64
	mu     sync.RWMutex
	links  map[string]*link     // clé hex → liaison
	seen   map[string]time.Time // relais bénévole → première connexion
	salt   []byte               // sel des familles (renouvelé chaque jour)
	saltAt time.Time
	routes map[string]route // pair distant → liaison par laquelle il a écrit
	load   loadState
}

type route struct {
	link string
	exp  time.Time
}

type link struct {
	m         *mesh
	key       string
	origin    bool
	volunteer bool   // relais bénévole caché : droits réduits
	exit      bool   // bénévole qui accepte d'être sortie de circuit
	family    string // réseau d'origine (/24 ou /48), haché avec un sel du jour : jamais l'adresse
	rpc       *bucket
	conn      *wire.Conn
	mu        sync.Mutex
	index     map[string][]wire.HostInfo // racine → bénévoles du relais voisin
	peers     map[string]bool
	wait      map[uint64]chan *wire.Frame
	closed    bool
	strikes   atomic.Int32 // fautes d'un bénévole depuis le dernier rapport de charge
}

// relayEntry : une entrée « wss://hôte/v1/ws#k=hex » de la liste signée, ou
// « hidden:nom#k=hex » pour un relais caché (jamais joint : c'est lui qui se
// connecte, son adresse n'est publiée nulle part).
type relayEntry struct {
	meshURL string // vide pour un relais caché
	key     ed25519.PublicKey
}

func parseRelayEntry(s string) (*relayEntry, bool) {
	u, err := url.Parse(s)
	if err != nil || !strings.HasPrefix(u.Fragment, "k=") {
		return nil, false
	}
	k, err := trust.ParsePublicKey(strings.TrimPrefix(u.Fragment, "k="))
	if err != nil {
		return nil, false
	}
	switch {
	case u.Scheme == "hidden" && u.Opaque != "":
		return &relayEntry{key: k}, true
	case (u.Scheme == "wss" || u.Scheme == "ws") && u.Host != "":
		return &relayEntry{meshURL: u.Scheme + "://" + u.Host + "/v1/mesh", key: k}, true
	}
	return nil, false
}

// EnableMesh active la fédération. À appeler avant de servir.
func (b *Broker) EnableMesh(cfg MeshConfig) error {
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return errors.New("mesh: clé de relais manquante")
	}
	if cfg.Every == 0 {
		cfg.Every = 15 * time.Second
	}
	m := &mesh{
		b: b, cfg: cfg,
		self:   hex.EncodeToString(cfg.Key.Public().(ed25519.PublicKey)),
		links:  map[string]*link{},
		routes: map[string]route{},
		seen:   map[string]time.Time{},
		upgr: websocket.Upgrader{
			ReadBufferSize: 32 << 10, WriteBufferSize: 32 << 10, HandshakeTimeout: 5 * time.Second,
			Subprotocols: []string{wire.MeshSubprotocol},
			CheckOrigin:  func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
		},
	}
	if cfg.Upstream != "" {
		e, ok := parseRelayEntry(cfg.Upstream)
		if !ok {
			return errors.New("mesh: -upstream doit être de la forme wss://hôte/v1/ws#k=<clé hex>")
		}
		m.up = e
	}
	if cfg.VolunteerBits == 0 {
		cfg.VolunteerBits = DefaultVolunteerBits
		m.cfg.VolunteerBits = cfg.VolunteerBits
	}
	if cfg.MaxVolunteers == 0 {
		m.cfg.MaxVolunteers = 5000
	}
	if cfg.MaxPerFamily == 0 {
		m.cfg.MaxPerFamily = 8
	}
	if cfg.LoadEvery == 0 {
		m.cfg.LoadEvery = time.Minute
	}
	if cfg.MinVolunteerAge == 0 {
		m.cfg.MinVolunteerAge = 24 * time.Hour
	} else if cfg.MinVolunteerAge < 0 {
		m.cfg.MinVolunteerAge = 0
	}
	if !cfg.HasOrigin && m.up == nil && !cfg.Volunteer {
		return errors.New("mesh: un relais sans origine a besoin d'un relais amont")
	}
	b.mesh = m
	b.circs = newCircuits()
	return nil
}

// MeshHandler : point d'entrée /v1/mesh (liaisons entrantes d'autres relais).
func (b *Broker) MeshHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := b.mesh
		if m == nil || r.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(r) ||
			!slices.Contains(websocket.Subprotocols(r), wire.MeshSubprotocol) {
			http.NotFound(w, r)
			return
		}
		ws, err := m.upgr.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c := wire.NewConn(ws)
		l, err := m.accept(c, r.RemoteAddr)
		if err != nil {
			_ = c.Close()
			return
		}
		m.run(l)
	})
}

// RunMesh maintient les liaisons sortantes et publie l'annuaire local.
func (b *Broker) RunMesh(ctx context.Context) {
	m := b.mesh
	if m == nil {
		return
	}
	t := time.NewTicker(m.cfg.Every)
	defer t.Stop()
	for {
		m.connectMissing(ctx)
		m.applyPolicy()
		m.maybeReportLoad()
		m.publishIndex()
		b.expireCircuits()
		select {
		case <-ctx.Done():
			m.mu.Lock()
			for _, l := range m.links {
				_ = l.conn.Close()
			}
			m.mu.Unlock()
			return
		case <-t.C:
		}
	}
}

// --- poignée de main ------------------------------------------------------

const (
	kindVolunteer     = "volunteer"
	kindVolunteerExit = "volunteer-exit"
)

func (m *mesh) kind() string {
	switch {
	case m.cfg.Volunteer && m.cfg.VolunteerExit:
		return kindVolunteerExit
	case m.cfg.Volunteer:
		return kindVolunteer
	case m.cfg.HasOrigin:
		return "origin"
	}
	return ""
}

func (m *mesh) familyCount(fam string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, l := range m.links {
		if l.volunteer && l.family == fam {
			n++
		}
	}
	return n
}

func (m *mesh) volunteerCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, l := range m.links {
		if l.volunteer {
			n++
		}
	}
	return n
}

func nonce32() []byte {
	n := make([]byte, 32)
	_, _ = rand.Read(n)
	return n
}

// allowed : clé de la liste signée par la racine (ou autorisée explicitement).
func (m *mesh) allowed(pub ed25519.PublicKey) bool {
	for _, k := range m.cfg.Allow {
		if k.Equal(pub) {
			return true
		}
	}
	if m.up != nil && m.up.key.Equal(pub) {
		return true
	}
	for _, s := range m.b.officialRelays() {
		if e, ok := parseRelayEntry(s); ok && e.key.Equal(pub) {
			return true
		}
	}
	return false
}

// officialRelays : relais de la liste signée par la clé racine (catalogue).
// La liste du serveur (hosts.json) n'est plus prise en compte : un serveur
// piraté ne peut pas faire entrer un relais espion dans la fédération.
func (b *Broker) officialRelays() []string {
	_, cat, err := b.catalogDoc()
	if err != nil || cat == nil || cat.Relays == nil {
		return nil
	}
	return cat.Relays.Relays
}

// Policy : consignes réseau en cours (nil si aucune ou expirées).
func (b *Broker) Policy() *trust.NetworkPolicy {
	_, cat, err := b.catalogDoc()
	if err != nil || cat == nil {
		return nil
	}
	return cat.Policy
}

// applyPolicy : coupe les liaisons des bénévoles exclus par les consignes.
// Les relais officiels ne sont jamais concernés (seule la racine les gère).
func (m *mesh) applyPolicy() {
	pol := m.b.Policy()
	if pol == nil {
		return
	}
	m.mu.RLock()
	var out []*link
	for k, l := range m.links {
		if l.volunteer && pol.Banned(k) {
			out = append(out, l)
		}
	}
	m.mu.RUnlock()
	for _, l := range out {
		_ = l.conn.Close() // run() termine la liaison
	}
}

func (m *mesh) accept(c *wire.Conn, remote string) (*link, error) {
	nA := nonce32()
	if err := c.Send(&wire.Frame{T: wire.TMeshHello, H: wire.Header{Nonce: nA, Kind: m.kind()}}); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	f, err := c.Recv()
	if err != nil || f.T != wire.TMeshHello || len(f.H.Pub) != ed25519.PublicKeySize || len(f.H.Nonce) != 32 {
		return nil, errors.New("mesh: hello attendu")
	}
	pub := ed25519.PublicKey(f.H.Pub)
	if !ed25519.Verify(pub, wire.MeshPayload(nA), f.H.Sig) || hex.EncodeToString(pub) == m.self {
		return nil, errors.New("mesh: relais non autorisé")
	}
	volunteer := false
	if !m.allowed(pub) {
		// relais bénévole caché : admis automatiquement si sa clé a coûté une
		// preuve de travail, avec des droits réduits (circuits seulement)
		// les consignes réseau ne peuvent que resserrer ces conditions
		pol := m.b.Policy()
		if m.cfg.Volunteer || !m.cfg.AcceptVolunteers || (f.H.Kind != kindVolunteer && f.H.Kind != kindVolunteerExit) ||
			pol.Banned(hex.EncodeToString(pub)) ||
			f.H.MintBits < pol.MinBits(m.cfg.VolunteerBits) || !peerid.CheckMint(pub, f.H.Mint, f.H.MintBits) ||
			m.volunteerCount() >= m.cfg.MaxVolunteers || m.familyCount(m.familyOf(remote)) >= pol.FamilyCap(m.cfg.MaxPerFamily) {
			return nil, errors.New("mesh: relais non autorisé")
		}
		volunteer = true
	} else if m.cfg.Volunteer {
		return nil, errors.New("mesh: un relais bénévole n'accepte aucune liaison")
	}
	if err := c.Send(&wire.Frame{T: wire.TMeshHello, H: wire.Header{
		Pub: m.cfg.Key.Public().(ed25519.PublicKey), Sig: ed25519.Sign(m.cfg.Key, wire.MeshPayload(f.H.Nonce)), Kind: m.kind(),
	}}); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(wire.PongWait))
	l := m.newLink(hex.EncodeToString(pub), f.H.Kind == "origin" && !volunteer, volunteer, c)
	if volunteer {
		l.exit = f.H.Kind == kindVolunteerExit
		l.family = m.familyOf(remote)
		l.rpc = newBucket(10, 40) // documents signés et morceaux : 10 demandes/s
		m.mu.Lock()
		if _, ok := m.seen[l.key]; !ok {
			m.seen[l.key] = time.Now()
		}
		m.mu.Unlock()
		m.load.newVolunteers.Add(1)
	}
	return l, nil
}

// familyOf : même réseau (/24 IPv4, /48 IPv6) = même famille. Seule une
// empreinte salée (sel aléatoire renouvelé chaque jour) est publiée : elle
// permet aux membres d'éviter deux relais d'un même opérateur sans jamais
// révéler d'adresse.
func (m *mesh) familyOf(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	var prefix string
	switch {
	case ip == nil:
		prefix = "?"
	case ip.To4() != nil:
		prefix = ip.Mask(net.CIDRMask(24, 32)).String()
	default:
		prefix = ip.Mask(net.CIDRMask(48, 128)).String()
	}
	m.mu.Lock()
	if m.salt == nil || time.Since(m.saltAt) > 24*time.Hour {
		m.salt, m.saltAt = nonce32(), time.Now()
	}
	salt := m.salt
	m.mu.Unlock()
	h := sha256.Sum256(append(append([]byte{}, salt...), prefix...))
	return hex.EncodeToString(h[:6])
}

func (m *mesh) dial(ctx context.Context, e *relayEntry) (*link, error) {
	d := websocket.Dialer{HandshakeTimeout: 10 * time.Second, Subprotocols: []string{wire.MeshSubprotocol}}
	ws, _, err := d.DialContext(ctx, e.meshURL, nil)
	if err != nil {
		return nil, err
	}
	c := wire.NewConn(ws)
	fail := func(err error) (*link, error) { _ = c.Close(); return nil, err }
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	f, err := c.Recv()
	if err != nil || f.T != wire.TMeshHello || len(f.H.Nonce) != 32 {
		return fail(errors.New("mesh: défi attendu"))
	}
	nB := nonce32()
	if err := c.Send(&wire.Frame{T: wire.TMeshHello, H: wire.Header{
		Pub: m.cfg.Key.Public().(ed25519.PublicKey), Sig: ed25519.Sign(m.cfg.Key, wire.MeshPayload(f.H.Nonce)),
		Nonce: nB, Kind: m.kind(), Mint: m.cfg.Mint, MintBits: m.cfg.MintBits,
	}}); err != nil {
		return fail(err)
	}
	r, err := c.Recv()
	if err != nil || r.T != wire.TMeshHello || !e.key.Equal(ed25519.PublicKey(r.H.Pub)) ||
		!ed25519.Verify(e.key, wire.MeshPayload(nB), r.H.Sig) {
		return fail(errors.New("mesh: le relais distant n'a pas prouvé sa clé"))
	}
	_ = c.SetReadDeadline(time.Now().Add(wire.PongWait))
	return m.newLink(hex.EncodeToString(e.key), r.H.Kind == "origin", false, c), nil
}

func (m *mesh) newLink(key string, origin, volunteer bool, c *wire.Conn) *link {
	l := &link{m: m, key: key, origin: origin, volunteer: volunteer, conn: c, index: map[string][]wire.HostInfo{}, peers: map[string]bool{}, wait: map[uint64]chan *wire.Frame{}}
	m.mu.Lock()
	if old := m.links[key]; old != nil {
		_ = old.conn.Close()
	}
	m.links[key] = l
	m.mu.Unlock()
	return l
}

// connectMissing : relais amont, puis relais de la liste racine dont la clé est
// plus grande que la nôtre (une seule liaison par paire de relais).
func (m *mesh) connectMissing(ctx context.Context) {
	var targets []*relayEntry
	if m.up != nil {
		targets = append(targets, m.up)
	}
	if m.cfg.Volunteer { // relais bénévole : liaison vers chaque relais officiel joignable
		for _, s := range m.cfg.Official {
			if e, ok := parseRelayEntry(s); ok && e.meshURL != "" {
				targets = append(targets, e)
			}
		}
	}
	for _, s := range m.b.officialRelays() {
		if e, ok := parseRelayEntry(s); ok && e.meshURL != "" && hex.EncodeToString(e.key) > m.self {
			targets = append(targets, e)
		}
	}
	for _, e := range targets {
		k := hex.EncodeToString(e.key)
		m.mu.RLock()
		_, have := m.links[k]
		m.mu.RUnlock()
		if have || k == m.self {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		l, err := m.dial(dctx, e)
		cancel()
		if err != nil {
			continue
		}
		go m.run(l)
		l.sendIndex(m.localIndex())
	}
}

// --- vie d'une liaison ----------------------------------------------------

func (m *mesh) run(l *link) {
	defer m.drop(l)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(wire.PingPeriod)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if l.conn.Ping() != nil {
					return
				}
			}
		}
	}()
	if (!l.volunteer || l.exit) && !m.cfg.Volunteer {
		l.sendIndex(m.localIndex())
	}
	for {
		f, err := l.conn.Recv()
		if err != nil {
			return
		}
		if l.volunteer {
			switch f.T {
			case wire.TCircCreate, wire.TCircCreated, wire.TCircCell, wire.TCircDestroy:
			case wire.TFwd, wire.TMeshRPC: // seulement en tant que sortie de circuit
				if !l.exit {
					l.strikes.Add(1) // un bénévole honnête n'envoie jamais ça
					continue
				}
			default:
				l.strikes.Add(1)
				continue // jamais d'annuaire ni de réponse venant d'un bénévole
			}
		}
		switch f.T {
		case wire.TMeshIndex:
			l.setIndex(f.Data)
		case wire.TFwd:
			m.deliverFromLink(l, f)
		case wire.TCircCreate, wire.TCircCreated, wire.TCircCell, wire.TCircDestroy:
			m.b.onCircuitFrame(l, f)
		case wire.TMeshRPC:
			go m.serveRPC(l, f)
		case wire.TMeshRPCResp:
			l.mu.Lock()
			ch := l.wait[f.H.Q]
			delete(l.wait, f.H.Q)
			l.mu.Unlock()
			if ch != nil {
				ch <- f
			}
		}
	}
}

func (m *mesh) drop(l *link) {
	m.mu.Lock()
	if m.links[l.key] == l {
		delete(m.links, l.key)
	}
	m.mu.Unlock()
	l.mu.Lock()
	l.closed = true
	for q, ch := range l.wait {
		close(ch)
		delete(l.wait, q)
	}
	l.mu.Unlock()
	_ = l.conn.Close()
	m.b.dropEndpoint(l)
}

// --- annuaire partagé -----------------------------------------------------

// localIndex : bénévoles connectés à CE relais (jamais ceux appris d'un voisin).
func (m *mesh) localIndex() map[string][]wire.HostInfo {
	b := m.b
	out := map[string][]wire.HostInfo{}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for root, set := range b.index {
		for id := range set {
			if s := b.peers[id]; s != nil {
				out[root] = append(out[root], wire.HostInfo{Peer: id, Pub: s.pub, NoisePub: s.noisePub, NoiseSig: s.noiseSig})
			}
		}
	}
	return out
}

func (m *mesh) publishIndex() {
	idx := m.localIndex()
	m.mu.RLock()
	links := make([]*link, 0, len(m.links))
	for _, l := range m.links {
		if !l.volunteer || l.exit {
			links = append(links, l)
		}
	}
	m.mu.RUnlock()
	if m.cfg.Volunteer {
		return // un relais bénévole n'a pas de bénévoles à annoncer
	}
	for _, l := range links {
		l.sendIndex(idx)
	}
}

func (l *link) sendIndex(idx map[string][]wire.HostInfo) {
	b, err := json.Marshal(idx)
	if err != nil || len(b) > wire.MaxPayload {
		return
	}
	_ = l.conn.Send(&wire.Frame{T: wire.TMeshIndex, Data: b})
}

// setIndex : remplace l'annuaire du voisin ; chaque entrée est revérifiée
// (identité = empreinte de la clé, clé de chiffrement signée par cette clé).
func (l *link) setIndex(data []byte) {
	var in map[string][]wire.HostInfo
	if json.Unmarshal(data, &in) != nil {
		return
	}
	idx := map[string][]wire.HostInfo{}
	peers := map[string]bool{}
	for root, hosts := range in {
		if len(root) != 64 {
			continue
		}
		for _, h := range hosts {
			if len(h.Pub) != ed25519.PublicKeySize || peerid.IDFromPub(h.Pub) != h.Peer ||
				!peerid.VerifyNoise(h.Pub, h.NoisePub, h.NoiseSig) {
				continue
			}
			h.Score = 0
			idx[root] = append(idx[root], h)
			peers[h.Peer] = true
		}
	}
	l.mu.Lock()
	l.index, l.peers = idx, peers
	l.mu.Unlock()
}

// remoteHosts : bénévoles des relais voisins pour root.
func (m *mesh) remoteHosts(root string) []wire.HostInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []wire.HostInfo
	for _, l := range m.links {
		l.mu.Lock()
		out = append(out, l.index[root]...)
		l.mu.Unlock()
	}
	return out
}

// --- transfert des trames chiffrées ---------------------------------------

func (m *mesh) linkFor(peer string) *link {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if r, ok := m.routes[peer]; ok && time.Now().Before(r.exp) {
		if l := m.links[r.link]; l != nil {
			return l
		}
	}
	for _, l := range m.links {
		l.mu.Lock()
		ok := l.peers[peer]
		l.mu.Unlock()
		if ok {
			return l
		}
	}
	return nil
}

// forward : trame d'un pair local vers un pair d'un relais voisin.
func (m *mesh) forward(from, to string, sid uint64, data []byte) bool {
	l := m.linkFor(to)
	if l == nil {
		return false
	}
	return l.conn.Send(&wire.Frame{T: wire.TFwd, H: wire.Header{From: from, To: to, SID: sid}, Data: data}) == nil
}

// deliverFromLink : trame venue d'un voisin, pour un pair connecté ici.
// Un seul saut : jamais retransmise vers un autre relais.
func (m *mesh) deliverFromLink(l *link, f *wire.Frame) {
	if f.H.From == "" || !m.b.takeGlobal(len(f.Data)) {
		return
	}
	dst := m.b.peer(f.H.To)
	if dst == nil {
		// pseudonyme d'un circuit qui sort par ce relais
		if m.b.toPseudo(f.H.From, f.H.To, f.H.SID, f.Data) {
			m.mu.Lock()
			m.routes[f.H.From] = route{link: l.key, exp: time.Now().Add(routeTTL)}
			m.mu.Unlock()
		}
		return
	}
	m.mu.Lock()
	if len(m.routes) > maxRoutes {
		now := time.Now()
		for k, r := range m.routes {
			if now.After(r.exp) {
				delete(m.routes, k)
			}
		}
	}
	m.routes[f.H.From] = route{link: l.key, exp: time.Now().Add(routeTTL)}
	m.mu.Unlock()
	m.b.stats.FwdBytes.Add(int64(len(f.Data)))
	_ = dst.conn.Send(&wire.Frame{T: wire.TFwd, H: wire.Header{From: f.H.From, SID: f.H.SID}, Data: f.Data})
}

// --- origine via un relais amont ------------------------------------------

type rpcArgs struct {
	Root     string           `json:"root,omitempty"`
	Index    int              `json:"index,omitempty"`
	Nonce    []byte           `json:"nonce,omitempty"`
	Peer     string           `json:"peer,omitempty"`
	Site     string           `json:"site,omitempty"`
	Reporter string           `json:"reporter,omitempty"`
	OK       bool             `json:"ok,omitempty"`
	Load     *wire.LoadReport `json:"load,omitempty"`
}

// serveRPC : un voisin sans origine demande un document ou un service à l'origine.
func (m *mesh) serveRPC(l *link, f *wire.Frame) {
	reply := &wire.Frame{T: wire.TMeshRPCResp, H: wire.Header{Q: f.H.Q}}
	var a rpcArgs
	if !m.cfg.HasOrigin || json.Unmarshal(f.Data, &a) != nil {
		reply.H.Err = "origine indisponible"
		_ = l.conn.Send(reply)
		return
	}
	if l.volunteer {
		switch f.H.Kind {
		case "catalog", "hosts", "manifest", "chunk": // documents signés et morceaux vérifiables
			if !l.rpc.take(1) {
				l.strikes.Add(1)
				reply.H.Err = "trop de demandes"
				_ = l.conn.Send(reply)
				return
			}
		default:
			l.strikes.Add(1) // appel réservé aux relais officiels
			reply.H.Err = "refusé"
			_ = l.conn.Send(reply)
			return
		}
	}
	o := m.b.origin
	var data []byte
	var err error
	switch f.H.Kind {
	case "catalog":
		data, err = o.Catalog()
	case "hosts":
		data, err = o.Hosts()
	case "manifest":
		data, err = o.Manifest(a.Root)
	case "chunk":
		data, err = o.Chunk(a.Root, a.Index)
	case "volunteer":
		var t *trust.Ticket
		if t, err = o.Volunteer(a.Peer, a.Site); err == nil {
			data, err = json.Marshal(t)
		}
	case "audit-expect":
		data, err = o.AuditExpect(a.Root, a.Index, a.Nonce)
	case "audit-result":
		err = o.AuditResult(a.Peer, a.Root, a.OK)
	case "report":
		err = o.Report(a.Reporter, a.Peer, a.Root, a.Index)
	case "load": // rapport de charge d'un relais officiel voisin : son identité = la liaison
		lo, ok := o.(LoadOrigin)
		if !ok || a.Load == nil {
			err = errors.New("indisponible")
			break
		}
		r := *a.Load
		r.Relay = l.key
		err = lo.Load(r)
	default:
		err = errors.New("appel inconnu")
	}
	if err != nil {
		reply.H.Err = "refusé"
	} else {
		reply.Data = data
	}
	_ = l.conn.Send(reply)
}

// MeshOrigin : Origin d'un relais sans accès direct, servie par un relais amont.
type MeshOrigin struct{ b *Broker }

// NewMeshOrigin : à passer à New, puis EnableMesh avec un relais amont.
func NewMeshOrigin() *MeshOrigin { return &MeshOrigin{} }

func (o *MeshOrigin) call(kind string, a rpcArgs) ([]byte, error) {
	if o.b == nil || o.b.mesh == nil {
		return nil, errors.New("mesh: inactif")
	}
	m := o.b.mesh
	var l *link
	m.mu.RLock()
	if m.up != nil {
		l = m.links[hex.EncodeToString(m.up.key)]
	}
	if l == nil {
		for _, c := range m.links {
			if c.origin {
				l = c
				break
			}
		}
	}
	m.mu.RUnlock()
	if l == nil {
		return nil, errors.New("aucun relais amont connecté")
	}
	q := m.nextQ.Add(1)
	ch := make(chan *wire.Frame, 1)
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, errors.New("liaison fermée")
	}
	l.wait[q] = ch
	l.mu.Unlock()
	body, _ := json.Marshal(a)
	if err := l.conn.Send(&wire.Frame{T: wire.TMeshRPC, H: wire.Header{Q: q, Kind: kind}, Data: body}); err != nil {
		return nil, err
	}
	select {
	case r, ok := <-ch:
		if !ok || r == nil {
			return nil, errors.New("liaison fermée")
		}
		if r.H.Err != "" {
			return nil, errors.New("origine: " + r.H.Err)
		}
		return r.Data, nil
	case <-time.After(meshRPCTimeout):
		l.mu.Lock()
		delete(l.wait, q)
		l.mu.Unlock()
		return nil, errors.New("origine: délai dépassé")
	}
}

func (o *MeshOrigin) Catalog() ([]byte, error) { return o.call("catalog", rpcArgs{}) }
func (o *MeshOrigin) Hosts() ([]byte, error)   { return o.call("hosts", rpcArgs{}) }
func (o *MeshOrigin) Manifest(root string) ([]byte, error) {
	return o.call("manifest", rpcArgs{Root: root})
}
func (o *MeshOrigin) Chunk(root string, i int) ([]byte, error) {
	return o.call("chunk", rpcArgs{Root: root, Index: i})
}
func (o *MeshOrigin) Volunteer(peerID, site string) (*trust.Ticket, error) {
	b, err := o.call("volunteer", rpcArgs{Peer: peerID, Site: site})
	if err != nil {
		return nil, err
	}
	var t trust.Ticket
	return &t, json.Unmarshal(b, &t)
}
func (o *MeshOrigin) AuditExpect(root string, i int, nonce []byte) ([]byte, error) {
	return o.call("audit-expect", rpcArgs{Root: root, Index: i, Nonce: nonce})
}
func (o *MeshOrigin) AuditResult(peerID, root string, ok bool) error {
	_, err := o.call("audit-result", rpcArgs{Peer: peerID, Root: root, OK: ok})
	return err
}
func (o *MeshOrigin) Report(reporter, peerID, root string, i int) error {
	_, err := o.call("report", rpcArgs{Reporter: reporter, Peer: peerID, Root: root, Index: i})
	return err
}

// volunteerList : relais bénévoles cachés connectés ici, signée par ce relais.
// Seuls ceux qui ont l'ancienneté minimale sont proposés.
func (m *mesh) volunteerList() ([]byte, error) {
	now := time.Now()
	pol := m.b.Policy()
	var es []trust.VolunteerEntry
	m.mu.RLock()
	for k, l := range m.links {
		// mode urgence : annuaire vide, tout passe par les officiels
		if !l.volunteer || pol.Banned(k) || pol.VolunteerShare() == 0 {
			continue
		}
		since := m.seen[k]
		if now.Sub(since) < m.cfg.MinVolunteerAge {
			continue
		}
		es = append(es, trust.VolunteerEntry{Key: k, Family: l.family, Since: since.Unix(), Exit: l.exit})
	}
	m.mu.RUnlock()
	if len(es) > trust.MaxVolunteerList { // échantillon au hasard
		mrand.Shuffle(len(es), func(i, j int) { es[i], es[j] = es[j], es[i] })
		es = es[:trust.MaxVolunteerList]
	}
	v := trust.VolunteerList{Relay: m.self, Issued: now.Unix(), Volunteers: es}
	if v.Volunteers == nil {
		v.Volunteers = []trust.VolunteerEntry{}
	}
	if err := v.Sign(m.cfg.Key); err != nil {
		return nil, err
	}
	return json.Marshal(&v)
}

// MeshLinks : nombre de liaisons de fédération actives.
func (b *Broker) MeshLinks() int {
	if b.mesh == nil {
		return 0
	}
	b.mesh.mu.RLock()
	defer b.mesh.mu.RUnlock()
	return len(b.mesh.links)
}

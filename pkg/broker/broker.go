// Package broker : l'aiguilleur du VPS.
//
// Les pairs s'y connectent en WebSocket via Cloudflare. Le broker ne connaît
// d'eux qu'une clé publique aléatoire : il ne lit aucun header (ni
// CF-Connecting-IP, ni X-Forwarded-For…) et ne journalise rien d'identifiant.
// Il relaie entre pairs des messages chiffrés de bout en bout qu'il ne peut
// pas lire, indexe les bénévoles (tickets signés par l'origine), sert le
// catalogue signé et, faute de bénévole, les morceaux de l'origine.
package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"t2c/pkg/buildinfo"
	"t2c/pkg/peerid"
	"t2c/pkg/trust"
	"t2c/pkg/wire"
)

type Config struct {
	RootKey           ed25519.PublicKey
	MintBits          int           // PoW d'identité minimale exigée
	MaxPeers          int           // connexions simultanées max
	MsgPerSec         float64       // messages / s / pair
	MsgBurst          float64       //
	BytesPerSec       float64       // octets relayés / s / pair
	ByteBurst         float64       //
	CacheBytes        int64         // cache LRU des morceaux d'origine
	AuditEvery        time.Duration // 0 = pas d'audit automatique
	BanFor            time.Duration
	DocTTL            time.Duration // durée de cache du catalogue / hosts.json signés
	MaxPending        int           // poignées de main non authentifiées simultanées
	GlobalBytesPerSec float64       // plafond de débit relayé, tous pairs confondus (0 = illimité)
	HelloTimeout      time.Duration // délai pour s'identifier après le défi
	Logger            *log.Logger
	// Version : version de ce relais, annoncée dans le hello mesh (défaut
	// buildinfo.Version).
	Version string
	// AllowDevVersions : accepte les versions « dev » malgré le minimum de
	// l'avis de version (relais de test et de développement uniquement).
	AllowDevVersions bool
}

func (c *Config) defaults() {
	if c.MintBits == 0 {
		c.MintBits = peerid.DefaultMintBits
	}
	if c.MaxPeers == 0 {
		c.MaxPeers = 2000
	}
	if c.MaxPending == 0 {
		c.MaxPending = 256
	}
	if c.HelloTimeout == 0 {
		c.HelloTimeout = 8 * time.Second
	}
	if c.MsgPerSec == 0 {
		c.MsgPerSec, c.MsgBurst = 50, 200
	}
	if c.BytesPerSec == 0 {
		c.BytesPerSec, c.ByteBurst = 2<<20, 8<<20
	}
	if c.CacheBytes == 0 {
		c.CacheBytes = 64 << 20
	}
	if c.BanFor == 0 {
		c.BanFor = 15 * time.Minute
	}
	if c.DocTTL == 0 {
		c.DocTTL = 30 * time.Second
	}
	if c.Logger == nil {
		c.Logger = log.Default()
	}
	if c.Version == "" {
		c.Version = buildinfo.Version
	}
}

type Broker struct {
	cfg    Config
	origin Origin

	mu     sync.RWMutex
	peers  map[string]*session
	index  map[string]map[string]struct{} // racine → pairs
	banned map[string]time.Time

	hosts     cached[trust.HostsList]
	catalog   cached[trust.Catalog]
	manifests sync.Map // racine → *trust.Manifest
	chunks    *lru

	upgrader websocket.Upgrader
	pending  chan struct{}
	mesh     *mesh              // fédération de relais (nil = relais seul)
	policy   trust.PolicyKeeper // dernière consigne valide (gardée si le catalogue n'en porte plus)
	circs    *circuits          // circuits en oignon (entrée, milieu ou sortie)
	global   *bucket            // nil = pas de plafond global
	stats    Stats
	started  time.Time
}

// Stats : compteurs (sans aucune donnée identifiante).
type Stats struct {
	Peers, FwdBytes, OriginChunks, Audits, AuditFails atomic.Int64
	RelayedBytes                                      atomic.Int64 // octets passés par le plafond global
	Circuits                                          atomic.Int64 // circuits créés depuis le démarrage
	LastCircuit                                       atomic.Int64 // dernier circuit créé (Unix), 0 = aucun
}

func New(cfg Config, origin Origin) *Broker {
	cfg.defaults()
	b := &Broker{
		started: time.Now(),
		cfg:     cfg,
		origin:  origin,
		peers:   map[string]*session{},
		index:   map[string]map[string]struct{}{},
		banned:  map[string]time.Time{},
		chunks:  newLRU(cfg.CacheBytes),
		global:  newGlobalBucket(cfg.GlobalBytesPerSec), // -max-mbps : plafond du VPS (nil = illimité)
		pending: make(chan struct{}, cfg.MaxPending),
		upgrader: websocket.Upgrader{
			ReadBufferSize: 32 << 10, WriteBufferSize: 32 << 10,
			HandshakeTimeout: 5 * time.Second,
			Subprotocols:     []string{wire.Subprotocol},
			// pas de navigateur : l'app native n'envoie pas d'Origin ; un site web qui
			// tenterait d'ouvrir le relais depuis un navigateur est refusé
			CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
		},
	}
	if mo, ok := origin.(*MeshOrigin); ok {
		mo.b = b
	}
	return b
}

func (b *Broker) Stats() *Stats { return &b.stats }

func newGlobalBucket(rate float64) *bucket {
	if rate <= 0 {
		return nil
	}
	return newBucket(rate, rate*2)
}

// takeGlobal : réserve n octets sur le plafond du VPS.
func (b *Broker) takeGlobal(n int) bool {
	b.stats.RelayedBytes.Add(int64(n))
	if b.global == nil {
		return true
	}
	return b.global.take(float64(n)) // le seau a son propre verrou
}

// ServeHTTP : point d'entrée WebSocket. Seuls les en-têtes du protocole
// WebSocket sont lus ; jamais l'adresse ni les en-têtes d'identification.
// Tout ce qui n'est pas une ouverture WebSocket T2C conforme reçoit un 404 muet.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !conformUpgrade(r) {
		http.NotFound(w, r)
		return
	}
	select {
	case b.pending <- struct{}{}:
	default:
		http.Error(w, "", http.StatusServiceUnavailable)
		return
	}
	waiting := true
	release := func() {
		if waiting {
			waiting = false
			<-b.pending
		}
	}
	defer release()
	b.mu.RLock()
	full := len(b.peers) >= b.cfg.MaxPeers
	b.mu.RUnlock()
	if full {
		http.Error(w, "plein\n", http.StatusServiceUnavailable)
		return
	}
	// nosemgrep: websocket-missing-origin-check -- CheckOrigin refuse toute requête portant un en-tête Origin (navigateur)
	ws, err := b.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	c := wire.NewConn(ws)
	s, err := b.handshake(c)
	release()
	var obs *obsoleteErr
	if errors.As(err, &obs) {
		// motif distinct : l'application s'arrête d'insister et affiche la page
		// de mise à jour de l'avis signé (joint, vérifié par l'application)
		data, _ := json.Marshal(obs.notice)
		_ = c.Send(&wire.Frame{T: wire.TError, H: wire.Header{Err: wire.ErrObsolete}, Data: data})
		_ = c.Close()
		return
	}
	if err != nil {
		// motif volontairement générique : rien à apprendre pour un attaquant
		_ = c.Send(&wire.Frame{T: wire.TError, H: wire.Header{Err: "identification refusée"}})
		_ = c.Close()
		return
	}
	b.register(s)
	defer b.unregister(s)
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
				if c.Ping() != nil {
					return
				}
			}
		}
	}()
	b.readLoop(s)
}

// conformUpgrade : GET WebSocket v13 annonçant le sous-protocole T2C.
func conformUpgrade(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		websocket.IsWebSocketUpgrade(r) &&
		r.Header.Get("Sec-Websocket-Version") == "13" &&
		len(r.Header.Get("Sec-Websocket-Key")) == 24 &&
		slices.Contains(websocket.Subprotocols(r), wire.Subprotocol)
}

func (b *Broker) handshake(c *wire.Conn) (*session, error) {
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	if err := c.Send(&wire.Frame{T: wire.TChallenge, H: wire.Header{Nonce: nonce, MintBits: b.cfg.MintBits}}); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(b.cfg.HelloTimeout))
	f, err := c.Recv()
	if err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(wire.PongWait))
	h := f.H
	if f.T != wire.THello || len(h.Pub) != ed25519.PublicKeySize {
		return nil, errors.New("hello attendu")
	}
	pub := ed25519.PublicKey(h.Pub)
	if h.MintBits < b.cfg.MintBits || !peerid.CheckMint(pub, h.Mint, b.cfg.MintBits) {
		return nil, errors.New("PoW d'identité insuffisante")
	}
	if !ed25519.Verify(pub, wire.HelloPayload(nonce), h.Sig) {
		return nil, errors.New("signature hello invalide")
	}
	if !peerid.VerifyNoise(pub, h.NoisePub, h.NoiseSig) {
		return nil, errors.New("clé de chiffrement non signée")
	}
	id := peerid.IDFromPub(pub)
	if b.isBanned(id) {
		return nil, errors.New("identité bannie")
	}
	if m := b.mesh; m != nil && m.cfg.Volunteer && !m.entryOpen() {
		return nil, errors.New("relais d'entrée bénévole suspendu par les consignes")
	}
	if v := b.Versions(); v.Refuses(h.Version, b.cfg.AllowDevVersions) {
		return nil, &obsoleteErr{notice: v}
	}
	s := &session{
		b: b, id: id, pub: pub, noisePub: h.NoisePub, noiseSig: h.NoiseSig, conn: c,
		msgs:      newBucket(b.cfg.MsgPerSec, b.cfg.MsgBurst),
		bytes:     newBucket(b.cfg.BytesPerSec, b.cfg.ByteBurst),
		announced: map[string]struct{}{},
		pending:   map[uint64]chan *wire.Frame{},
		getSem:    make(chan struct{}, 4),
	}
	if err := c.Send(&wire.Frame{T: wire.TWelcome, H: wire.Header{ID: id}}); err != nil {
		return nil, err
	}
	return s, nil
}

func (b *Broker) register(s *session) {
	b.mu.Lock()
	old := b.peers[s.id]
	b.peers[s.id] = s
	b.mu.Unlock()
	if old != nil {
		_ = old.conn.Close() // même clé reconnectée : on garde la plus récente
	}
	b.stats.Peers.Add(1)
}

func (b *Broker) unregister(s *session) {
	b.mu.Lock()
	if b.peers[s.id] == s {
		delete(b.peers, s.id)
		for root := range s.announced {
			if set := b.index[root]; set != nil {
				delete(set, s.id)
				if len(set) == 0 {
					delete(b.index, root)
				}
			}
		}
	}
	b.mu.Unlock()
	s.failPending()
	_ = s.conn.Close()
	b.dropEndpoint(s)
	b.stats.Peers.Add(-1)
}

func (b *Broker) isBanned(id string) bool {
	b.mu.RLock()
	until, ok := b.banned[id]
	b.mu.RUnlock()
	if ok && time.Now().Before(until) {
		return true
	}
	if hl, err := b.hostsList(); err == nil && hl.IsBanned(id) {
		return true
	}
	return false
}

// Ban : exclut une clé (pas une IP — le broker n'en connaît aucune).
func (b *Broker) Ban(id string, d time.Duration) {
	b.mu.Lock()
	b.banned[id] = time.Now().Add(d)
	s := b.peers[id]
	for k, v := range b.banned {
		if time.Now().After(v) {
			delete(b.banned, k)
		}
	}
	b.mu.Unlock()
	if s != nil {
		_ = s.conn.Close()
	}
}

func (b *Broker) peer(id string) *session {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.peers[id]
}

// --- caches de documents signés ------------------------------------------

type cached[T any] struct {
	mu   sync.Mutex
	raw  []byte
	val  *T
	when time.Time
}

func (b *Broker) catalogDoc() ([]byte, *trust.Catalog, error) {
	return loadDoc(&b.catalog, b.cfg.DocTTL, b.origin.Catalog, func(c *trust.Catalog) error { return c.Verify(b.cfg.RootKey) })
}

// Versions : avis de version signé par la racine (nil si aucun).
func (b *Broker) Versions() *trust.VersionNotice {
	_, cat, err := b.catalogDoc()
	if err != nil || cat == nil {
		return nil
	}
	return cat.Versions
}

// obsoleteErr : version sous le minimum de l'avis (voir trust.VersionNotice.Refuses).
type obsoleteErr struct{ notice *trust.VersionNotice }

func (e *obsoleteErr) Error() string { return wire.ErrObsolete }

func (b *Broker) hostsList() (*trust.HostsList, error) {
	rl := b.rootList()
	_, v, err := loadDoc(&b.hosts, b.cfg.DocTTL, b.origin.Hosts, func(h *trust.HostsList) error { return h.VerifyNotRevoked(b.cfg.RootKey, rl) })
	return v, err
}

// rootList : liste racine du catalogue (clés de service révoquées), nil sans catalogue.
func (b *Broker) rootList() *trust.RelayList {
	_, cat, err := b.catalogDoc()
	if err != nil || cat == nil {
		return nil
	}
	return cat.Relays
}

func loadDoc[T any](c *cached[T], ttl time.Duration, fetch func() ([]byte, error), check func(*T) error) ([]byte, *T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.val != nil && time.Since(c.when) < ttl {
		return c.raw, c.val, nil
	}
	raw, err := fetch()
	if err != nil {
		if c.val != nil {
			return c.raw, c.val, nil // origine injoignable : on garde la dernière version signée
		}
		return nil, nil, err
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, nil, err
	}
	if err := check(&v); err != nil {
		return nil, nil, err // jamais servir un document mal signé
	}
	c.raw, c.val, c.when = raw, &v, time.Now()
	return raw, &v, nil
}

func (b *Broker) manifest(root string) (*trust.Manifest, error) {
	if v, ok := b.manifests.Load(root); ok {
		return v.(*trust.Manifest), nil
	}
	raw, err := b.origin.Manifest(root)
	if err != nil {
		return nil, err
	}
	var m trust.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if err := m.Verify(b.cfg.RootKey); err != nil {
		return nil, err
	}
	b.manifests.Store(root, &m)
	return &m, nil
}

func (b *Broker) originChunk(root string, i int) ([]byte, error) {
	key := root + ":" + itoa(i)
	if c := b.chunks.get(key); c != nil {
		return c, nil
	}
	m, err := b.manifest(root)
	if err != nil {
		return nil, err
	}
	c, err := b.origin.Chunk(root, i)
	if err != nil {
		return nil, err
	}
	if !m.VerifyChunk(i, c) {
		return nil, errors.New("morceau d'origine invalide")
	}
	b.chunks.put(key, c)
	b.stats.OriginChunks.Add(1)
	return c, nil
}

// --- index des bénévoles ---------------------------------------------------

// announce : la liste de tickets REMPLACE ce que le pair avait annoncé
// (un bénévole qui arrête d'héberger un site le retire en ne l'annonçant plus).
func (b *Broker) announce(s *session, tickets []trust.Ticket) int {
	_, cat, err := b.catalogDoc()
	if err != nil {
		return 0
	}
	live := map[string]bool{}
	for _, e := range cat.Sites {
		live[e.Root] = true
	}
	now := time.Now()
	accepted := map[string]struct{}{}
	for i := range tickets {
		t := &tickets[i]
		if t.Peer != s.id || !t.Valid(now) || !live[t.Root] || t.VerifyNotRevoked(b.cfg.RootKey, cat.Relays) != nil {
			continue
		}
		accepted[t.Root] = struct{}{}
	}
	b.mu.Lock()
	s.mu.Lock()
	for root := range s.announced {
		if _, keep := accepted[root]; !keep {
			if set := b.index[root]; set != nil {
				delete(set, s.id)
				if len(set) == 0 {
					delete(b.index, root)
				}
			}
		}
	}
	for root := range accepted {
		if b.index[root] == nil {
			b.index[root] = map[string]struct{}{}
		}
		b.index[root][s.id] = struct{}{}
	}
	s.announced = accepted
	s.mu.Unlock()
	b.mu.Unlock()
	return len(accepted)
}

const maxFound = 16

// localFirst : au-delà de ce nombre de bénévoles connectés ici pour un site,
// ceux des relais voisins ne sont pas proposés (l'app en sollicite 3 en parallèle).
const localFirst = 3

func (b *Broker) find(requester, root string) []wire.HostInfo {
	hl, _ := b.hostsList()
	now := time.Now()
	b.mu.RLock()
	var out []wire.HostInfo
	for id := range b.index[root] {
		if id == requester {
			continue
		}
		s := b.peers[id]
		if s == nil {
			continue
		}
		score := 0
		if hl != nil {
			if hl.IsBanned(id) {
				continue
			}
			score, _ = hl.HostScore(id, root, now)
		}
		out = append(out, wire.HostInfo{Peer: id, Pub: s.pub, NoisePub: s.noisePub, NoiseSig: s.noiseSig, Score: score})
	}
	b.mu.RUnlock()
	// meilleurs scores d'abord ; à score égal, ordre aléatoire (répartit la charge)
	rank := func(hs []wire.HostInfo) {
		srand.Shuffle(len(hs), func(i, j int) { hs[i], hs[j] = hs[j], hs[i] })
		sort.SliceStable(hs, func(i, j int) bool { return hs[i].Score > hs[j].Score })
	}
	rank(out)
	// bénévoles des relais voisins : seulement si ce relais en a moins que
	// localFirst pour ce site. Un échange qui reste dans un seul relais ne
	// traverse pas la fédération (moins de charge, notamment pour le relais principal).
	if b.mesh != nil && len(out) < localFirst {
		var remote []wire.HostInfo
		for _, h := range b.mesh.remoteHosts(root) {
			if h.Peer == requester || (hl != nil && hl.IsBanned(h.Peer)) {
				continue
			}
			if hl != nil {
				h.Score, _ = hl.HostScore(h.Peer, root, now)
			}
			remote = append(remote, h)
		}
		rank(remote)
		out = append(out, remote...)
	}
	if len(out) > maxFound {
		out = out[:maxFound]
	}
	return out
}

// Announced : (pair, racine) annoncés — pour l'auditeur.
func (b *Broker) announced() [][2]string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out [][2]string
	for root, set := range b.index {
		for id := range set {
			out = append(out, [2]string{id, root})
		}
	}
	return out
}

// --- audits de stockage ----------------------------------------------------

// Audit demande au bénévole H(nonce‖morceau) et compare avec l'origine.
func (b *Broker) Audit(ctx context.Context, peerID, root string, index int) (bool, error) {
	s := b.peer(peerID)
	if s == nil {
		return false, errors.New("pair hors ligne")
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	want, err := b.origin.AuditExpect(root, index, nonce)
	if err != nil {
		return false, err
	}
	resp, err := s.request(ctx, &wire.Frame{T: wire.TAudit, H: wire.Header{Root: root, Index: index, Nonce: nonce}})
	ok := err == nil && resp.T == wire.TAuditResp && subtle.ConstantTimeCompare(resp.H.Hash, want) == 1
	b.stats.Audits.Add(1)
	if !ok {
		b.stats.AuditFails.Add(1)
	}
	_ = b.origin.AuditResult(peerID, root, ok)
	return ok, nil
}

// RunAuditor audite un bénévole au hasard à chaque période.
func (b *Broker) RunAuditor(ctx context.Context) {
	if b.cfg.AuditEvery <= 0 {
		return
	}
	t := time.NewTicker(b.cfg.AuditEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		list := b.announced()
		if len(list) == 0 {
			continue
		}
		pick := list[srand.IntN(len(list))]
		m, err := b.manifest(pick[1])
		if err != nil {
			continue
		}
		actx, cancel := context.WithTimeout(ctx, 30*time.Second)
		ok, err := b.Audit(actx, pick[0], pick[1], srand.IntN(len(m.Chunks)))
		cancel()
		if err == nil && !ok {
			b.removeHost(pick[0], pick[1])
		}
	}
}

func (b *Broker) removeHost(peerID, root string) {
	b.mu.Lock()
	if set := b.index[root]; set != nil {
		delete(set, peerID)
	}
	b.mu.Unlock()
}

func itoa(i int) string {
	var buf [20]byte
	n := len(buf)
	if i == 0 {
		return "0"
	}
	for i > 0 {
		n--
		buf[n] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[n:])
}

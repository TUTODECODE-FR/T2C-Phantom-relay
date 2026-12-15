package broker

// Relais d'entrée bénévoles publics (phase C1).
//
// Un bénévole qui l'a CHOISI (serveur à lui, VPS, VPN avec redirection de port)
// annonce une adresse publique dans sa poignée de main (wire.Header.Addr) :
//   - le relais officiel la sonde (connexion à <adresse>/v1/mesh, le bénévole
//     doit prouver la MÊME clé), puis toutes les 10 minutes ; l'adresse n'est
//     publiée dans l'annuaire signé (VolunteerEntry.URL) qu'une fois vérifiée ;
//   - jamais d'adresse privée, de bouclage ou de réseau interne sondée (le relais
//     officiel ne doit pas servir à scanner un réseau interne), sauf en test ;
//   - le bénévole public accepte les sessions des membres (entrée de circuit
//     seulement), les sondes des officiels et les liaisons des autres bénévoles
//     listés dans l'annuaire signé d'un officiel ; il joint à la demande un
//     bénévole public pour prolonger un circuit.
// Il ne signe rien et ne donne aucun ordre : il relaie tel quel l'annuaire
// signé par un officiel (le client vérifie cette signature).

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"t2c/pkg/trust"
	"t2c/pkg/wire"
)

const (
	kindProbe         = "probe"
	rpcVolunteers     = "volunteers"
	probeTimeout      = 10 * time.Second
	maxProbes         = 8 // sondes simultanées
	defaultProbeEvery = 10 * time.Minute
	maxPeerLinks      = 64 // liaisons entre bénévoles
	peerLinkIdle      = 5 * time.Minute
	maxDemandDials    = 4 // connexions à la demande simultanées (prolongation de circuit)
	dirStale          = 8 * time.Minute
)

var (
	errProbe   = errors.New("mesh: sonde servie")
	errProbeIP = errors.New("mesh: adresse IP déjà sondée récemment")
)

// probeTXTPrefix : enregistrement DNS « _t2c-relay.<hôte> TXT "k=<clé hex>" »
// que le bénévole publie sur son propre nom : il prouve que le titulaire du
// nom consent à être sondé AVANT toute connexion (un tiers ne reçoit rien).
const (
	probeTXTPrefix  = "_t2c-relay."
	probeBackoffMax = 6 * time.Hour
	probeGateMax    = 4096 // entrées de limitation gardées (clés, cibles)
)

// lookupTXT : résolution DNS (remplacée dans les tests).
var lookupTXT = net.DefaultResolver.LookupTXT

// strictPublicURL : forme exigée en production d'une adresse annoncée, déjà
// normalisée par publicMeshURL : wss:// seulement, un NOM (pas d'adresse IP),
// port 443 ou 8443. Renvoie la cible « hôte:port » (limitation des sondes).
func strictPublicURL(wsURL string) (target string, ok bool) {
	u, err := url.Parse(wsURL)
	if err != nil || u.Scheme != "wss" {
		return "", false
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" {
		port = "443"
	}
	if net.ParseIP(host) != nil || !strings.Contains(strings.Trim(host, "."), ".") || (port != "443" && port != "8443") {
		return "", false
	}
	return net.JoinHostPort(strings.TrimSuffix(host, "."), port), true
}

// probeTXTOK : le nom de l'adresse publie-t-il la clé key ?
func probeTXTOK(ctx context.Context, host, key string) bool {
	txts, err := lookupTXT(ctx, probeTXTPrefix+host)
	if err != nil {
		return false
	}
	for _, t := range txts {
		if strings.EqualFold(strings.TrimSpace(t), "k="+key) {
			return true
		}
	}
	return false
}

// probeGate : sonde permise maintenant ? Une même cible (hôte:port) au plus
// une fois par cinquième de période, quelle que soit la clé qui l'annonce ;
// une clé en échec attend deux fois plus à chaque échec (jusqu'à 6 h), même
// si elle se reconnecte.
func (m *mesh) probeGate(key, target string, now time.Time) bool {
	m.gateMu.Lock()
	defer m.gateMu.Unlock()
	if m.keyNext == nil {
		m.keyNext, m.keyFails, m.targetNext = map[string]time.Time{}, map[string]int{}, map[string]time.Time{}
	}
	if len(m.keyNext)+len(m.targetNext) > probeGateMax {
		for k, t := range m.targetNext {
			if now.After(t) {
				delete(m.targetNext, k)
			}
		}
		for k, t := range m.keyNext {
			if now.After(t.Add(probeBackoffMax)) {
				delete(m.keyNext, k)
				delete(m.keyFails, k)
			}
		}
	}
	if now.Before(m.keyNext[key]) || now.Before(m.targetNext[target]) {
		return false
	}
	m.targetNext[target] = now.Add(m.probeEvery() / 5)
	return true
}

// ipGate : une même adresse IP jointe au plus une fois par cinquième de
// période, quel que soit le nom (avec son TXT) qui y mène : mille noms d'un
// attaquant pointant vers un tiers ne valent qu'une sonde.
func (m *mesh) ipGate(ip net.IP, now time.Time) bool {
	m.gateMu.Lock()
	defer m.gateMu.Unlock()
	if m.ipNext == nil {
		m.ipNext = map[string]time.Time{}
	}
	if len(m.ipNext) > probeGateMax {
		for k, t := range m.ipNext {
			if now.After(t) {
				delete(m.ipNext, k)
			}
		}
	}
	k := ip.String()
	if now.Before(m.ipNext[k]) {
		return false
	}
	m.ipNext[k] = now.Add(m.probeEvery() / 5)
	return true
}

// probeResult : réussite = compteur d'échecs remis à zéro ; échec = attente doublée.
func (m *mesh) probeResult(key string, ok bool, now time.Time) {
	m.gateMu.Lock()
	defer m.gateMu.Unlock()
	if ok {
		delete(m.keyNext, key)
		delete(m.keyFails, key)
		return
	}
	n := min(m.keyFails[key]+1, 16)
	m.keyFails[key] = n
	m.keyNext[key] = now.Add(min(m.probeEvery()/5<<(n-1), probeBackoffMax))
}

// publicMeshURL : adresse annoncée → forme normalisée « ws(s)://hôte/v1/ws » et
// point de fédération « ws(s)://hôte/v1/mesh ». Rien d'autre n'est accepté
// (pas d'identifiants, de requête ni de chemin arbitraire).
func publicMeshURL(addr string) (wsURL, meshURL string, ok bool) {
	if addr == "" || len(addr) > trust.MaxVolunteerURL {
		return "", "", false
	}
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/v1/ws") {
		return "", "", false
	}
	if h := u.Hostname(); h == "" || strings.ContainsAny(h, "/\\@") {
		return "", "", false
	}
	return u.Scheme + "://" + u.Host + "/v1/ws", u.Scheme + "://" + u.Host + "/v1/mesh", true
}

var reservedNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

// publicIP : adresse joignable sur Internet (ni privée, ni bouclage, ni lien
// local, ni CGNAT/Tailscale, ni réservée).
func publicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return false
	}
	for _, n := range reservedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// publicDialer : connexion vers une adresse de bénévole. L'adresse IP est
// contrôlée au moment même de la connexion (après résolution DNS) : un nom
// qui pointe vers un réseau interne est refusé, même s'il change entre-temps.
// onIP (facultatif) reçoit l'adresse effectivement jointe.
func (m *mesh) publicDialer(onIP ...func(net.IP) error) *websocket.Dialer {
	allow := m.cfg.AllowPrivateProbe
	nd := &net.Dialer{Timeout: probeTimeout, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if !allow && !publicIP(ip) {
			return errors.New("mesh: adresse non publique refusée")
		}
		for _, f := range onIP {
			if err := f(ip); err != nil {
				return err
			}
		}
		return nil
	}}
	return &websocket.Dialer{HandshakeTimeout: probeTimeout, Subprotocols: []string{wire.MeshSubprotocol},
		NetDialContext: nd.DialContext}
}

// --- côté relais officiel : sonde des adresses annoncées --------------------

func (m *mesh) probeEvery() time.Duration {
	if m.cfg.ProbeEvery > 0 {
		return m.cfg.ProbeEvery
	}
	return defaultProbeEvery
}

// probe lance (sans bloquer) la vérification de l'adresse annoncée par l.
func (m *mesh) probe(l *link) {
	if l.addr == "" || !l.probing.CompareAndSwap(false, true) {
		return
	}
	target := l.addr
	if !m.cfg.AllowPrivateProbe {
		var ok bool
		if target, ok = strictPublicURL(l.addr); !ok {
			l.probing.Store(false)
			return
		}
	}
	if !m.probeGate(l.key, target, time.Now()) {
		l.probing.Store(false)
		return
	}
	select {
	case m.probeSem <- struct{}{}:
	default: // trop de sondes en cours : la prochaine ronde s'en charge
		l.probing.Store(false)
		return
	}
	go func() {
		defer func() { <-m.probeSem; l.probing.Store(false) }()
		ok, ip := m.probeOnce(l.addr, l.key)
		m.probeResult(l.key, ok, time.Now())
		if ok {
			// famille d'un relais d'ENTRÉE : celle de l'adresse ANNONCÉE (là où
			// les membres se connectent), pas celle de sa liaison avec nous ;
			// plafond par famille appliqué aux entrées publiées
			fam := m.familyOf(ip.String(), l.key)
			l.mu.Lock()
			l.pubFamily = fam
			l.mu.Unlock()
			ok = m.publicFamilyCount(fam, l) < m.b.Policy().FamilyCap(m.cfg.MaxPerFamily)
		}
		l.verified.Store(ok)
		at := time.Now()
		if !ok { // échec (peut-être passager) : nouvel essai 5 fois plus tôt
			at = at.Add(-m.probeEvery() * 4 / 5)
		}
		l.probedAt.Store(at.UnixNano())
	}()
}

// publicFamilyCount : relais d'entrée vérifiés (autres que l) de la famille fam.
func (m *mesh) publicFamilyCount(fam string, self *link) int {
	m.mu.RLock()
	var ls []*link
	for _, l := range m.links {
		if l != self && l.volunteer && l.verified.Load() {
			ls = append(ls, l)
		}
	}
	m.mu.RUnlock()
	n := 0
	for _, l := range ls {
		l.mu.Lock()
		if l.pubFamily == fam {
			n++
		}
		l.mu.Unlock()
	}
	return n
}

// probeOnce : l'adresse répond-elle avec la clé key ? Aucune liaison créée.
// ip : adresse effectivement jointe (après résolution, publique sauf en test).
// En production, rien n'est joint sans adresse stricte (strictPublicURL) ni
// enregistrement TXT du nom portant la clé : impossible de faire contacter
// par un relais officiel un serveur dont le titulaire n'a rien demandé.
func (m *mesh) probeOnce(addr, key string) (ok bool, ip net.IP) {
	wsURL, meshURL, ok := publicMeshURL(addr)
	pub, err := trust.ParsePublicKey(key)
	if !ok || err != nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	if !m.cfg.AllowPrivateProbe {
		target, strict := strictPublicURL(wsURL)
		host, _, _ := net.SplitHostPort(target)
		if !strict || !probeTXTOK(ctx, host, key) {
			return false, nil
		}
	}
	ws, _, err := m.publicDialer(func(i net.IP) error {
		if !m.cfg.AllowPrivateProbe && !m.ipGate(i, time.Now()) {
			return errProbeIP
		}
		ip = i
		return nil
	}).DialContext(ctx, meshURL, nil)
	if err != nil || ip == nil {
		return false, nil
	}
	c := wire.NewConn(ws)
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(probeTimeout))
	f, err := c.Recv()
	if err != nil || f.T != wire.TMeshHello || len(f.H.Nonce) != 32 {
		return false, nil
	}
	nB := nonce32()
	if c.Send(&wire.Frame{T: wire.TMeshHello, H: wire.Header{Pub: m.cfg.Key.Public().(ed25519.PublicKey),
		Sig: ed25519.Sign(m.cfg.Key, wire.HandshakePayload(wire.HSProbe, f.H.Nonce)), Nonce: nB, Kind: kindProbe}}) != nil {
		return false, nil
	}
	r, err := c.Recv()
	ok = err == nil && r.T == wire.TMeshHello && pub.Equal(ed25519.PublicKey(r.H.Pub)) &&
		ed25519.Verify(pub, wire.HandshakePayload(wire.HSProbeReply, nB), r.H.Sig)
	return ok, ip
}

// reprobe : revérifie les adresses publiques (toutes les 10 min) ; jamais
// celles des bénévoles exclus par les consignes.
func (m *mesh) reprobe() {
	if m.cfg.Volunteer {
		return
	}
	pol := m.b.Policy()
	due := time.Now().Add(-m.probeEvery()).UnixNano()
	m.mu.RLock()
	var todo []*link
	for k, l := range m.links {
		if l.volunteer && l.addr != "" && !pol.Banned(k) && l.probedAt.Load() < due {
			todo = append(todo, l)
		}
	}
	m.mu.RUnlock()
	for _, l := range todo {
		m.probe(l)
	}
}

// official : clé d'un relais officiel. Un bénévole connaît les siens dès le
// départ (cfg.Official, tirée du catalogue vérifié), sans attendre de relire
// le catalogue lui-même (ce qui passe par ces mêmes officiels).
func (m *mesh) official(pub ed25519.PublicKey) bool {
	for _, s := range m.cfg.Official {
		if e, ok := parseRelayEntry(s); ok && e.key.Equal(pub) {
			return true
		}
	}
	return m.allowed(pub)
}

// answerProbe : sonde d'un relais officiel : on prouve notre clé, sans liaison.
func (m *mesh) answerProbe(c *wire.Conn, pub ed25519.PublicKey, nonce []byte) error {
	if !m.official(pub) {
		return errors.New("mesh: sonde refusée")
	}
	_ = c.Send(&wire.Frame{T: wire.TMeshHello, H: wire.Header{
		Pub: m.cfg.Key.Public().(ed25519.PublicKey), Sig: ed25519.Sign(m.cfg.Key, wire.HandshakePayload(wire.HSProbeReply, nonce)), Kind: m.kind(),
	}})
	return errProbe
}

// --- côté bénévole : annuaire signé d'un officiel ---------------------------

type volDir struct {
	mu    sync.Mutex
	raw   []byte              // liste telle que signée par l'officiel
	list  trust.VolunteerList // sa forme vérifiée
	at    time.Time           // dernière mise à jour réussie
	tried time.Time           // dernière tentative
}

func (m *mesh) dirEvery() time.Duration { return min(2*time.Minute, 10*m.cfg.Every) }

// refreshDir : annuaire demandé à un relais officiel relié (au hasard), vérifié.
// Au plus une demande par dirEvery/4 (jamais de rafale vers les officiels).
func (m *mesh) refreshDir() {
	d := &m.dir
	d.mu.Lock()
	if time.Since(d.tried) < m.dirEvery()/4 {
		d.mu.Unlock()
		return
	}
	d.tried = time.Now()
	d.mu.Unlock()
	m.mu.RLock()
	var off []*link
	for _, l := range m.links {
		if !l.volunteer && !l.peer {
			off = append(off, l)
		}
	}
	m.mu.RUnlock()
	if len(off) == 0 {
		return
	}
	l := off[srand.IntN(len(off))]
	raw, err := m.callLink(l, rpcVolunteers, rpcArgs{})
	if err != nil {
		return
	}
	var vl trust.VolunteerList
	pub, perr := trust.ParsePublicKey(l.key)
	if perr != nil || json.Unmarshal(raw, &vl) != nil || vl.Relay != l.key || vl.Verify(pub, time.Now()) != nil {
		return
	}
	d.mu.Lock()
	if vl.Issued >= d.list.Issued {
		d.raw, d.list, d.at = raw, vl, time.Now()
	}
	d.mu.Unlock()
}

// maybeRefreshDir : rafraîchissement périodique (bénévoles publics seulement :
// les relais cachés ne le demandent qu'au besoin, pour ne pas charger les officiels).
func (m *mesh) maybeRefreshDir() {
	if !m.cfg.Volunteer || m.cfg.PublicURL == "" {
		return
	}
	m.dir.mu.Lock()
	stale := time.Since(m.dir.at) > m.dirEvery()
	m.dir.mu.Unlock()
	if stale && m.dirBusy.CompareAndSwap(false, true) {
		go func() { defer m.dirBusy.Store(false); m.refreshDir() }()
	}
}

// dirEntry : entrée de l'annuaire pour key ; annuaire redemandé s'il manque.
func (m *mesh) dirEntry(key string) (trust.VolunteerEntry, bool) {
	find := func() (trust.VolunteerEntry, bool) {
		m.dir.mu.Lock()
		defer m.dir.mu.Unlock()
		for _, e := range m.dir.list.Volunteers {
			if e.Key == key {
				return e, true
			}
		}
		return trust.VolunteerEntry{}, false
	}
	if e, ok := find(); ok {
		return e, true
	}
	m.refreshDir()
	return find()
}

// directory : annuaire signé à servir aux membres (tel quel), redemandé s'il vieillit.
func (m *mesh) directory() ([]byte, error) {
	m.dir.mu.Lock()
	raw, issued := m.dir.raw, m.dir.list.Issued
	m.dir.mu.Unlock()
	if raw == nil || time.Since(time.Unix(issued, 0)) > dirStale {
		m.refreshDir()
		m.dir.mu.Lock()
		raw, issued = m.dir.raw, m.dir.list.Issued
		m.dir.mu.Unlock()
	}
	if raw == nil || time.Since(time.Unix(issued, 0)) > dirStale {
		return nil, errors.New("annuaire indisponible")
	}
	return raw, nil
}

// PublicVerified : ce relais bénévole figure dans l'annuaire signé d'un
// officiel AVEC son adresse publique (donc joignable et vérifié).
func (b *Broker) PublicVerified() bool {
	m := b.mesh
	if m == nil || m.cfg.PublicURL == "" {
		return false
	}
	want, _, _ := publicMeshURL(m.cfg.PublicURL)
	m.dir.mu.Lock()
	defer m.dir.mu.Unlock()
	if time.Since(m.dir.at) > 2*m.dirEvery()+time.Minute {
		return false
	}
	for _, e := range m.dir.list.Volunteers {
		if e.Key == m.self {
			return e.URL == want
		}
	}
	return false
}

// --- liaisons entre bénévoles -------------------------------------------------

func (m *mesh) peerCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, l := range m.links {
		if l.peer {
			n++
		}
	}
	return n
}

// peerAllowed : liaison entrante d'un autre bénévole, listé dans l'annuaire
// signé d'un officiel (qui a déjà vérifié sa preuve de travail à l'admission ;
// la signature du nonce prouve qu'il détient bien cette clé).
func (m *mesh) peerAllowed(pub ed25519.PublicKey, h wire.Header) bool {
	k := hex.EncodeToString(pub)
	pol := m.b.Policy()
	if m.cfg.PublicURL == "" || (h.Kind != kindVolunteer && h.Kind != kindVolunteerExit) ||
		pol.Banned(k) || pol.Urgent() || m.peerCount() >= maxPeerLinks {
		return false
	}
	_, ok := m.dirEntry(k)
	return ok
}

// dialPeer : liaison à la demande vers un bénévole public de l'annuaire.
func (m *mesh) dialPeer(key string) (*link, error) {
	if m.cfg.PublicURL == "" { // relais caché : jamais de connexion vers un bénévole
		return nil, errors.New("mesh: relais caché, aucune liaison à la demande")
	}
	if l := m.linkByKey(key); l != nil {
		return l, nil
	}
	e, ok := m.dirEntry(key)
	if pol := m.b.Policy(); !ok || e.URL == "" || pol.Banned(key) || pol.Urgent() || m.peerCount() >= maxPeerLinks {
		return nil, errors.New("mesh: bénévole inconnu ou sans adresse publique")
	}
	_, meshURL, ok := publicMeshURL(e.URL)
	pub, err := trust.ParsePublicKey(key)
	if !ok || err != nil {
		return nil, errors.New("mesh: adresse invalide")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*probeTimeout)
	defer cancel()
	l, err := m.dial(ctx, &relayEntry{meshURL: meshURL, key: pub}, true)
	if err != nil {
		return nil, err
	}
	go m.run(l)
	return l, nil
}

// prunePeers : ferme les liaisons entre bénévoles inutilisées.
func (m *mesh) prunePeers() {
	idle := time.Now().Add(-peerLinkIdle).UnixNano()
	m.mu.RLock()
	var out []*link
	for _, l := range m.links {
		if l.peer && l.lastUse.Load() < idle {
			out = append(out, l)
		}
	}
	m.mu.RUnlock()
	for _, l := range out {
		_ = l.conn.Close()
	}
}

// extendLater : prolongation vers un bénévole public pas encore relié (connexion
// à la demande, hors de la boucle de lecture, en nombre limité).
func (b *Broker) extendLater(c *circuit, key string, hs []byte) bool {
	m := b.mesh
	select {
	case m.demandSem <- struct{}{}:
	default:
		return false
	}
	go func() {
		defer func() { <-m.demandSem }()
		l, err := m.dialPeer(key)
		if err != nil || !b.extendTo(c, l, hs) {
			b.destroyCircuit(c, nil)
		}
	}()
	return true
}

// volunteerSessionFrame : ce qu'un membre peut demander à un relais d'entrée
// bénévole : l'annuaire signé et ses circuits, rien d'autre.
func volunteerSessionFrame(f *wire.Frame) bool {
	switch f.T {
	case wire.TCircCreate, wire.TCircCell, wire.TCircDestroy:
		return true
	case wire.TGet:
		return f.H.Kind == wire.KindVolunteers
	}
	return false
}

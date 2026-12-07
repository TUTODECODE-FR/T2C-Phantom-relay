package broker

// Circuits (routage en oignon) côté relais.
//
// Un relais peut être, pour un circuit donné :
//   - entrée : le pair est connecté ici (il connaît son IP), mais chaque cellule
//     est chiffrée pour les sauts suivants : il ne voit pas les demandes ;
//   - milieu : il ne connaît ni le pair ni les demandes ;
//   - sortie : il exécute les demandes (annuaire, documents, échanges chiffrés
//     avec un bénévole) au nom d'un pseudonyme jetable ; il ne connaît ni l'IP
//     ni la clé du pair.
// Chaque relais ne connaît que le lien précédent et le lien suivant.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"t2c/pkg/onion"
	"t2c/pkg/wire"
)

const (
	maxCircuitsPerPeer = 8
	maxCircuits        = 20_000
	circuitIdle        = 30 * time.Minute
)

// endpoint : côté précédent d'un circuit (pair connecté ici, ou relais voisin).
type endpoint interface {
	sendFrame(f *wire.Frame) error
	endpointKey() string
}

func (s *session) sendFrame(f *wire.Frame) error { return s.conn.Send(f) }
func (s *session) endpointKey() string           { return "s:" + s.id }
func (l *link) sendFrame(f *wire.Frame) error    { return l.conn.Send(f) }
func (l *link) endpointKey() string              { return "l:" + l.key }

type circuit struct {
	b      *Broker
	prev   endpoint
	prevID uint64
	hop    *onion.Hop
	next   *link
	nextID uint64
	pseudo string
	msgs   *bucket
	bytes  *bucket
	last   time.Time
	// sendMu : chiffrer puis envoyer d'un seul tenant ; le compteur de nonce
	// impose que les cellules partent dans l'ordre où elles sont chiffrées.
	sendMu sync.Mutex
	// padded : le client enveloppe ses cellules à taille fixe ; on fait de même.
	padded atomic.Bool
	// extending : connexion à la demande vers le saut suivant en cours.
	extending bool
}

type circuits struct {
	mu       sync.Mutex
	byPrev   map[string]*circuit
	byNext   map[string]*circuit
	byPseudo map[string]*circuit
	perPeer  map[string]int
}

func newCircuits() *circuits {
	return &circuits{byPrev: map[string]*circuit{}, byNext: map[string]*circuit{}, byPseudo: map[string]*circuit{}, perPeer: map[string]int{}}
}

func ckey(ep string, id uint64) string {
	return ep + "|" + hex.EncodeToString(binary.BigEndian.AppendUint64(nil, id))
}

func randID() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:]) | 1
}

var errNoMesh = errors.New("circuits: relais hors fédération")

// --- entrées --------------------------------------------------------------

// onCircuitFrame : trame de circuit reçue d'un pair (prev = session) ou d'un voisin.
func (b *Broker) onCircuitFrame(from endpoint, f *wire.Frame) {
	if b.mesh == nil || f.H.Circ == 0 {
		return
	}
	cs := b.circs
	switch f.T {
	case wire.TCircCreate:
		b.createCircuit(from, f)
	case wire.TCircCreated:
		if l, ok := from.(*link); ok {
			cs.mu.Lock()
			c := cs.byNext[ckey(l.endpointKey(), f.H.Circ)]
			cs.mu.Unlock()
			if c != nil { // classical reply, plus the hybrid tail if the next hop sent one
				c.reply(append(append([]byte{onion.CmdExtended}, f.Data...), f.H.Onion...))
			}
		}
	case wire.TCircCell:
		cs.mu.Lock()
		cn := cs.byNext[ckey(from.endpointKey(), f.H.Circ)]
		cp := cs.byPrev[ckey(from.endpointKey(), f.H.Circ)]
		cs.mu.Unlock()
		switch {
		case cn != nil: // réponse qui remonte vers le pair
			if b.takeGlobal(len(f.Data)) {
				cn.touch()
				cn.backward(f.Data)
			}
		case cp != nil:
			cp.forward(f.Data)
		}
	case wire.TCircDestroy:
		cs.mu.Lock()
		c := cs.byPrev[ckey(from.endpointKey(), f.H.Circ)]
		if c == nil {
			c = cs.byNext[ckey(from.endpointKey(), f.H.Circ)]
		}
		cs.mu.Unlock()
		if c != nil {
			b.destroyCircuit(c, from)
		}
	}
}

func (b *Broker) createCircuit(from endpoint, f *wire.Frame) {
	cs := b.circs
	if l, ok := from.(*link); ok && !b.mesh.cfg.Volunteer && b.mesh.volunteerRefused(l) {
		// officiel : urgence ou bénévole exclu, aucun circuit venant de lui
		_ = from.sendFrame(&wire.Frame{T: wire.TCircDestroy, H: wire.Header{Circ: f.H.Circ}})
		return
	}
	cs.mu.Lock()
	limit := maxCircuits
	if b.mesh.cfg.MaxCircuits > 0 {
		limit = b.mesh.cfg.MaxCircuits
	}
	if len(cs.byPrev) >= limit || cs.perPeer[from.endpointKey()] >= maxCircuitsPerPeer && limited(from) {
		cs.mu.Unlock()
		_ = from.sendFrame(&wire.Frame{T: wire.TCircDestroy, H: wire.Header{Circ: f.H.Circ}})
		return
	}
	cs.mu.Unlock()
	// classical X in Data, hybrid post-quantum tail (if any) in the header
	reply, hop, err := onion.Respond(b.mesh.cfg.Key, append(append([]byte(nil), f.Data...), f.H.Onion...))
	if err != nil {
		_ = from.sendFrame(&wire.Frame{T: wire.TCircDestroy, H: wire.Header{Circ: f.H.Circ}})
		return
	}
	c := &circuit{b: b, prev: from, prevID: f.H.Circ, hop: hop,
		msgs: newBucket(b.cfg.MsgPerSec, b.cfg.MsgBurst), bytes: newBucket(b.cfg.BytesPerSec, b.cfg.ByteBurst), last: time.Now()}
	cs.mu.Lock()
	k := ckey(from.endpointKey(), f.H.Circ)
	if cs.byPrev[k] != nil {
		cs.mu.Unlock()
		return
	}
	cs.byPrev[k] = c
	cs.perPeer[from.endpointKey()]++
	cs.mu.Unlock()
	b.stats.Circuits.Add(1)
	b.stats.LastCircuit.Store(time.Now().Unix())
	_ = from.sendFrame(&wire.Frame{T: wire.TCircCreated, H: wire.Header{Circ: f.H.Circ, Onion: reply[onion.ReplyLen:]}, Data: reply[:onion.ReplyLen]})
}

func isSession(e endpoint) bool { _, ok := e.(*session); return ok }

// limited : pairs et relais bénévoles ont un nombre de circuits plafonné.
func limited(e endpoint) bool {
	if l, ok := e.(*link); ok {
		return l.volunteer
	}
	return isSession(e)
}

func (c *circuit) touch() {
	c.b.circs.mu.Lock()
	c.last = time.Now()
	c.b.circs.mu.Unlock()
}

// forward : cellule venant du côté pair ; on retire notre couche.
func (c *circuit) forward(data []byte) {
	b := c.b
	p, err := c.hop.OpenForward(data)
	if err != nil || len(p) == 0 {
		b.destroyCircuit(c, nil)
		return
	}
	c.touch()
	b.circs.mu.Lock()
	next, nextID := c.next, c.nextID
	b.circs.mu.Unlock()
	if next != nil {
		if b.takeGlobal(len(p)) {
			_ = next.sendFrame(&wire.Frame{T: wire.TCircCell, H: wire.Header{Circ: nextID}, Data: p})
		}
		return
	}
	c.process(p)
}

// backward : réponse produite ici (dernier saut), chiffrée pour le pair.
func (c *circuit) backward(payload []byte) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	_ = c.prev.sendFrame(&wire.Frame{T: wire.TCircCell, H: wire.Header{Circ: c.prevID}, Data: c.hop.SealBackward(payload)})
}

// reply : commande produite ici, enveloppée à taille fixe si le client le fait.
func (c *circuit) reply(payload []byte) {
	if c.padded.Load() {
		p, ok := onion.Pad(payload)
		if !ok {
			return
		}
		payload = p
	}
	c.backward(payload)
}

func (c *circuit) replyFrame(f *wire.Frame) {
	enc, err := wire.Encode(f)
	if err != nil {
		return
	}
	c.reply(append([]byte{onion.CmdFrame}, enc...))
	// morceau de site vers un client qui bourre ses cellules : parfois une
	// cellule leurre de même taille, en décalé, pour que le volume reçu ne
	// trahisse pas la taille de ce qui est téléchargé
	if f.T == wire.TData && c.padded.Load() && mrand.IntN(decoyEvery) == 0 {
		d := decoyLike(1 + len(enc))
		go func() {
			jitter(50*time.Millisecond, 800*time.Millisecond)
			c.reply(d)
		}()
	}
}

// decoyEvery : une cellule leurre descendante pour decoyEvery morceaux envoyés.
const decoyEvery = 4

// decoyLike : cellule leurre (CmdDrop, ignorée par le client) qui, une fois
// enveloppée par onion.Pad, a la même taille que la commande réelle de n
// octets : aucune taille de cellule propre aux leurres.
func decoyLike(n int) []byte {
	real, ok := onion.Pad(make([]byte, n))
	if !ok {
		return []byte{onion.CmdDrop}
	}
	class := len(real)
	// entre la moitié et la totalité de la classe : toujours au-dessus de la
	// classe inférieure (au plus 1/8 de celle-ci), donc même taille finale
	l := class - 5 - mrand.IntN(class/2)
	if l < 1 {
		l = 1
	}
	d := make([]byte, l)
	d[0] = onion.CmdDrop
	return d
}

// jitter : délai aléatoire avant d'agir, pour casser la corrélation des temps
// entre ce qui entre dans le circuit et ce qui en sort.
func jitter(min, max time.Duration) {
	time.Sleep(min + time.Duration(srand.Int64N(int64(max-min)+1)))
}

// process : commande destinée à ce relais (dernier saut actuel du circuit).
func (c *circuit) process(p []byte) {
	b := c.b
	cs := b.circs
	if p[0] == onion.CmdPadded {
		inner, ok := onion.Unpad(p)
		if !ok {
			b.destroyCircuit(c, nil)
			return
		}
		c.padded.Store(true)
		p = inner
	}
	switch p[0] {
	case onion.CmdDrop:
		// cellule leurre : parfois une réponse leurre, pour brouiller aussi le sens retour
		if srand.IntN(3) == 0 {
			go func() {
				jitter(20*time.Millisecond, 400*time.Millisecond)
				c.reply([]byte{onion.CmdDrop})
			}()
		}

	case onion.CmdExtend:
		// [key 32][handshake]: classical (X) or hybrid post-quantum message
		if len(p) != 33+onion.MsgLen && len(p) != 33+onion.HybridMsgLen {
			b.destroyCircuit(c, nil)
			return
		}
		key := hex.EncodeToString(p[1:33])
		next := b.mesh.linkByKey(key)
		if b.mesh.volunteerRefused(next) { // consignes : urgence ou bénévole exclu
			b.destroyCircuit(c, nil)
			return
		}
		// bénévole PUBLIC seulement : le saut suivant peut être un bénévole public
		// pas encore relié (connexion à la demande). Un relais CACHÉ (app d'un
		// membre, sans adresse publique) ne se connecte JAMAIS de lui-même à un
		// bénévole : ce serait lui révéler l'adresse IP du membre et la clé
		// stable de son relais ; il ne prolonge que vers ses liaisons ouvertes
		// (relais officiels).
		later := next == nil && b.mesh.cfg.Volunteer && b.mesh.cfg.PublicURL != "" && key != b.mesh.self
		cs.mu.Lock()
		busy := c.next != nil || c.pseudo != "" || c.extending
		if !busy && later {
			c.extending = true
		}
		cs.mu.Unlock()
		switch {
		case busy || next == nil && !later:
			b.destroyCircuit(c, nil)
		case later:
			if !b.extendLater(c, key, append([]byte(nil), p[33:]...)) {
				b.destroyCircuit(c, nil)
			}
		default:
			b.extendTo(c, next, p[33:])
		}

	case onion.CmdBegin:
		if b.mesh.cfg.Volunteer && !b.mesh.cfg.VolunteerExit { // bénévole qui refuse d'être sortie
			b.destroyCircuit(c, nil)
			return
		}
		pseudo := string(p[1:])
		cs.mu.Lock()
		ok := c.pseudo == "" && c.next == nil && validPseudo(pseudo) && cs.byPseudo[pseudo] == nil
		if ok {
			c.pseudo = pseudo
			cs.byPseudo[pseudo] = c
		}
		cs.mu.Unlock()
		if !ok || b.peer(pseudo) != nil {
			b.destroyCircuit(c, nil)
		}

	case onion.CmdFrame:
		f, err := wire.Decode(p[1:])
		cs.mu.Lock()
		pseudo := c.pseudo
		cs.mu.Unlock()
		if err != nil || pseudo == "" {
			b.destroyCircuit(c, nil)
			return
		}
		if !c.msgs.take(1) {
			c.replyFrame(&wire.Frame{T: wire.TError, H: wire.Header{Q: f.H.Q, Err: "trop de messages"}})
			return
		}
		c.exit(pseudo, f)

	default:
		b.destroyCircuit(c, nil)
	}
}

// extendTo : le circuit c se prolonge par next (faux s'il a été fermé entre-temps).
func (b *Broker) extendTo(c *circuit, next *link, hs []byte) bool {
	cs := b.circs
	id := randID()
	cs.mu.Lock()
	if cs.byPrev[ckey(c.prev.endpointKey(), c.prevID)] != c || c.next != nil {
		cs.mu.Unlock()
		return false
	}
	c.next, c.nextID, c.extending = next, id, false
	cs.byNext[ckey(next.endpointKey(), id)] = c
	cs.mu.Unlock()
	if next.peer {
		next.lastUse.Store(time.Now().UnixNano())
	}
	// deployed relays read only the classical X in Data and ignore the hybrid tail
	_ = next.sendFrame(&wire.Frame{T: wire.TCircCreate, H: wire.Header{Circ: id, Onion: hs[onion.MsgLen:]}, Data: hs[:onion.MsgLen]})
	return true
}

// validPseudo : même forme qu'une identité (32 caractères base32 minuscules).
func validPseudo(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '2' && r <= '7') {
			return false
		}
	}
	return true
}

// exit : demande anonyme exécutée par le relais de sortie.
func (c *circuit) exit(pseudo string, f *wire.Frame) {
	b := c.b
	switch f.T {
	case wire.TFind:
		// hors de la boucle de lecture : sur un relais sans origine, la liste signée
		// arrive par la liaison amont, peut-être celle-là même qui porte le circuit
		go func() {
			jitter(10*time.Millisecond, 80*time.Millisecond)
			c.replyFrame(&wire.Frame{T: wire.TFound, H: wire.Header{Q: f.H.Q, Root: f.H.Root, Hosts: b.find(pseudo, f.H.Root)}})
		}()
	case wire.TGet:
		if f.H.Kind == wire.KindChunk && !c.bytes.take(float64(256<<10)) {
			c.replyFrame(&wire.Frame{T: wire.TError, H: wire.Header{Q: f.H.Q, Err: "débit dépassé"}})
			return
		}
		go func() {
			if f.H.Kind == wire.KindChunk {
				jitter(0, 10*time.Millisecond) // gros morceaux : à peine retardés
			} else {
				jitter(10*time.Millisecond, 80*time.Millisecond)
			}
			data, err := b.getDoc(f.H.Kind, f.H.Root, f.H.Index)
			if err != nil {
				c.replyFrame(&wire.Frame{T: wire.TError, H: wire.Header{Q: f.H.Q, Err: "indisponible"}})
				return
			}
			c.replyFrame(&wire.Frame{T: wire.TData, H: wire.Header{Q: f.H.Q, Kind: f.H.Kind, Root: f.H.Root, Index: f.H.Index}, Data: data})
		}()
	case wire.TFwd:
		if !c.bytes.take(float64(len(f.Data))) || !b.takeGlobal(len(f.Data)) {
			c.replyFrame(&wire.Frame{T: wire.TError, H: wire.Header{SID: f.H.SID, To: f.H.To, Err: "débit dépassé"}})
			return
		}
		b.stats.FwdBytes.Add(int64(len(f.Data)))
		go func() {
			jitter(0, 15*time.Millisecond)
			if dst := b.peer(f.H.To); dst != nil {
				_ = dst.conn.Send(&wire.Frame{T: wire.TFwd, H: wire.Header{From: pseudo, SID: f.H.SID}, Data: f.Data})
				return
			}
			if !b.mesh.forward(pseudo, f.H.To, f.H.SID, f.Data) {
				c.replyFrame(&wire.Frame{T: wire.TError, H: wire.Header{SID: f.H.SID, To: f.H.To, Err: "pair hors ligne"}})
			}
		}()
	default:
		c.replyFrame(&wire.Frame{T: wire.TError, H: wire.Header{Q: f.H.Q, Err: "type inattendu"}})
	}
}

// toPseudo : trame d'un bénévole pour le pseudonyme d'un circuit sortant ici.
func (b *Broker) toPseudo(from, to string, sid uint64, data []byte) bool {
	if b.circs == nil {
		return false
	}
	b.circs.mu.Lock()
	c := b.circs.byPseudo[to]
	b.circs.mu.Unlock()
	if c == nil {
		return false
	}
	c.replyFrame(&wire.Frame{T: wire.TFwd, H: wire.Header{From: from, SID: sid}, Data: data})
	return true
}

// destroyCircuit ferme le circuit et prévient l'autre côté (pas celui d'où vient l'ordre).
func (b *Broker) destroyCircuit(c *circuit, from endpoint) {
	cs := b.circs
	cs.mu.Lock()
	pk := ckey(c.prev.endpointKey(), c.prevID)
	if cs.byPrev[pk] != c {
		cs.mu.Unlock()
		return
	}
	delete(cs.byPrev, pk)
	if cs.perPeer[c.prev.endpointKey()]--; cs.perPeer[c.prev.endpointKey()] <= 0 {
		delete(cs.perPeer, c.prev.endpointKey())
	}
	if c.next != nil {
		delete(cs.byNext, ckey(c.next.endpointKey(), c.nextID))
	}
	if c.pseudo != "" {
		delete(cs.byPseudo, c.pseudo)
	}
	next, nextID := c.next, c.nextID
	cs.mu.Unlock()
	if from == nil || from.endpointKey() != c.prev.endpointKey() {
		_ = c.prev.sendFrame(&wire.Frame{T: wire.TCircDestroy, H: wire.Header{Circ: c.prevID}})
	}
	if next != nil && (from == nil || from.endpointKey() != next.endpointKey()) {
		_ = next.sendFrame(&wire.Frame{T: wire.TCircDestroy, H: wire.Header{Circ: nextID}})
	}
}

// dropEndpoint : un pair ou un voisin est parti, ses circuits aussi.
func (b *Broker) dropEndpoint(e endpoint) {
	if b.circs == nil {
		return
	}
	key := e.endpointKey()
	var gone []*circuit
	b.circs.mu.Lock()
	for _, c := range b.circs.byPrev {
		if c.prev.endpointKey() == key || (c.next != nil && c.next.endpointKey() == key) {
			gone = append(gone, c)
		}
	}
	b.circs.mu.Unlock()
	for _, c := range gone {
		b.destroyCircuit(c, e)
	}
}

// expireCircuits : ferme les circuits inactifs.
func (b *Broker) expireCircuits() {
	if b.circs == nil {
		return
	}
	var idle []*circuit
	b.circs.mu.Lock()
	for _, c := range b.circs.byPrev {
		if time.Since(c.last) > circuitIdle {
			idle = append(idle, c)
		}
	}
	b.circs.mu.Unlock()
	for _, c := range idle {
		b.destroyCircuit(c, nil)
	}
}

func (m *mesh) linkByKey(k string) *link {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.links[k]
}

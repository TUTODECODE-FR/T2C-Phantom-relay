package broker

import (
	"container/list"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"t2c/pkg/wire"
)

// session : un pair connecté, connu uniquement par sa clé.
type session struct {
	b         *Broker
	id        string
	pub       ed25519.PublicKey
	noisePub  []byte
	noiseSig  []byte
	conn      *wire.Conn
	msgs      *bucket
	bytes     *bucket
	getSem    chan struct{}
	mu        sync.Mutex
	announced map[string]struct{}
	pending   map[uint64]chan *wire.Frame
	nextQ     uint64
	strikes   int
}

func (s *session) errorf(q uint64, msg string) {
	_ = s.conn.Send(&wire.Frame{T: wire.TError, H: wire.Header{Q: q, Err: msg}})
}

// strike : abus de débit répétés → ban de la clé.
func (s *session) strike() bool {
	s.mu.Lock()
	s.strikes++
	n := s.strikes
	s.mu.Unlock()
	if n >= 20 {
		s.b.Ban(s.id, s.b.cfg.BanFor)
		return true
	}
	return false
}

func (b *Broker) readLoop(s *session) {
	for {
		f, err := s.conn.Recv()
		if err != nil {
			return
		}
		if !s.msgs.take(1) {
			if s.strike() {
				return
			}
			s.errorf(f.H.Q, "trop de messages")
			continue
		}
		// relais d'entrée bénévole : annuaire signé et circuits seulement
		// (ni hébergement, ni échanges directs, ni appels à l'origine)
		if b.mesh != nil && b.mesh.cfg.Volunteer && !volunteerSessionFrame(f) {
			s.errorf(f.H.Q, "indisponible")
			continue
		}
		switch f.T {
		case wire.TAnnounce:
			n := b.announce(s, f.H.Tickets)
			_ = s.conn.Send(&wire.Frame{T: wire.TData, H: wire.Header{Q: f.H.Q, Index: n}})

		case wire.TFind:
			hosts := b.find(s.id, f.H.Root)
			_ = s.conn.Send(&wire.Frame{T: wire.TFound, H: wire.Header{Q: f.H.Q, Root: f.H.Root, Hosts: hosts}})

		case wire.TGet:
			select {
			case s.getSem <- struct{}{}:
				go func(f *wire.Frame) {
					defer func() { <-s.getSem }()
					b.handleGet(s, f)
				}(f)
			default:
				s.errorf(f.H.Q, "trop de requêtes simultanées")
			}

		case wire.TFwd:
			if !s.bytes.take(float64(len(f.Data))) {
				if s.strike() {
					return
				}
				_ = s.conn.Send(&wire.Frame{T: wire.TError, H: wire.Header{SID: f.H.SID, To: f.H.To, Err: "débit dépassé"}})
				continue
			}
			if !b.takeGlobal(len(f.Data)) {
				// VPS saturé : le demandeur passe à un autre bénévole ou réessaie
				_ = s.conn.Send(&wire.Frame{T: wire.TError, H: wire.Header{SID: f.H.SID, To: f.H.To, Err: "relais saturé"}})
				continue
			}
			dst := b.peer(f.H.To)
			if dst == nil && b.toPseudo(s.id, f.H.To, f.H.SID, f.Data) {
				b.stats.FwdBytes.Add(int64(len(f.Data)))
				continue
			}
			if dst == nil && b.mesh != nil && b.mesh.forward(s.id, f.H.To, f.H.SID, f.Data) {
				b.stats.FwdBytes.Add(int64(len(f.Data)))
				continue
			}
			if dst == nil || dst == s {
				_ = s.conn.Send(&wire.Frame{T: wire.TError, H: wire.Header{SID: f.H.SID, To: f.H.To, Err: "pair hors ligne"}})
				continue
			}
			b.stats.FwdBytes.Add(int64(len(f.Data)))
			_ = dst.conn.Send(&wire.Frame{T: wire.TFwd, H: wire.Header{From: s.id, SID: f.H.SID}, Data: f.Data})

		case wire.TVolunteer:
			go func(q uint64, site string) {
				t, err := b.origin.Volunteer(s.id, site)
				if err != nil {
					s.errorf(q, "refusé")
					return
				}
				_ = s.conn.Send(&wire.Frame{T: wire.TTicket, H: wire.Header{Q: q, Ticket: t}})
			}(f.H.Q, f.H.Site)

		case wire.TReport:
			go func(h wire.Header) {
				_ = b.origin.Report(s.id, h.Peer, h.Root, h.Index)
				// vérification objective : on audite tout de suite ce morceau chez l'accusé
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if ok, err := b.Audit(ctx, h.Peer, h.Root, h.Index); err == nil && !ok {
					b.removeHost(h.Peer, h.Root)
				}
			}(f.H)

		case wire.TAuditResp:
			s.deliver(f)

		case wire.TCircCreate, wire.TCircCell, wire.TCircDestroy:
			b.onCircuitFrame(s, f)

		default:
			// message hors protocole : avertissement, puis bannissement si ça continue
			if s.strike() {
				return
			}
			s.errorf(f.H.Q, "type inattendu")
		}
	}
}

func (b *Broker) handleGet(s *session, f *wire.Frame) {
	if f.H.Kind == wire.KindChunk && !s.bytes.take(float64(256<<10)) {
		s.errorf(f.H.Q, "indisponible")
		return
	}
	data, err := b.getDoc(f.H.Kind, f.H.Root, f.H.Index)
	if err != nil {
		s.errorf(f.H.Q, "indisponible")
		return
	}
	_ = s.conn.Send(&wire.Frame{T: wire.TData, H: wire.Header{Q: f.H.Q, Kind: f.H.Kind, Root: f.H.Root, Index: f.H.Index}, Data: data})
}

// getDoc : document signé ou morceau, depuis le cache ou l'origine.
func (b *Broker) getDoc(kind, root string, index int) ([]byte, error) {
	switch kind {
	case wire.KindVolunteers:
		switch {
		case b.mesh == nil:
			return nil, errors.New("indisponible")
		case b.mesh.cfg.Volunteer: // bénévole public : annuaire d'un officiel, tel quel
			if b.mesh.cfg.PublicURL == "" {
				return nil, errors.New("indisponible")
			}
			return b.mesh.directory()
		}
		return b.mesh.volunteerList()
	case wire.KindCatalog:
		data, _, err := b.catalogDoc()
		return data, err
	case wire.KindHosts:
		if _, err := b.hostsList(); err != nil {
			return nil, err
		}
		b.hosts.mu.Lock()
		defer b.hosts.mu.Unlock()
		return b.hosts.raw, nil
	case wire.KindManifest:
		m, err := b.manifest(root)
		if err != nil {
			return nil, err
		}
		return json.Marshal(m) // signature vérifiée par le pair sur la même forme
	case wire.KindChunk:
		return b.originChunk(root, index)
	}
	return nil, errors.New("type inconnu")
}

// request : envoie une trame au pair et attend la réponse portant le même Q.
func (s *session) request(ctx context.Context, f *wire.Frame) (*wire.Frame, error) {
	ch := make(chan *wire.Frame, 1)
	s.mu.Lock()
	s.nextQ++
	q := s.nextQ | 1<<63 // espace de Q du broker, distinct de celui du pair
	s.pending[q] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, q)
		s.mu.Unlock()
	}()
	f.H.Q = q
	if err := s.conn.Send(f); err != nil {
		return nil, err
	}
	select {
	case r, ok := <-ch:
		if !ok {
			return nil, errors.New("déconnecté")
		}
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *session) deliver(f *wire.Frame) {
	s.mu.Lock()
	ch := s.pending[f.H.Q]
	delete(s.pending, f.H.Q)
	s.mu.Unlock()
	if ch != nil {
		ch <- f
	}
}

func (s *session) failPending() {
	s.mu.Lock()
	for q, ch := range s.pending {
		close(ch)
		delete(s.pending, q)
	}
	s.mu.Unlock()
}

// --- seau à jetons -----------------------------------------------------------

type bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate, burst float64) *bucket {
	return &bucket{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (b *bucket) take(n float64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// --- LRU borné en octets -----------------------------------------------------

type lru struct {
	mu    sync.Mutex
	max   int64
	size  int64
	ll    *list.List
	items map[string]*list.Element
}

type lruItem struct {
	key string
	val []byte
}

func newLRU(max int64) *lru {
	return &lru{max: max, ll: list.New(), items: map[string]*list.Element{}}
}

func (l *lru) get(k string) []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.items[k]; ok {
		l.ll.MoveToFront(e)
		return e.Value.(*lruItem).val
	}
	return nil
}

func (l *lru) put(k string, v []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.items[k]; ok || int64(len(v)) > l.max {
		return
	}
	l.items[k] = l.ll.PushFront(&lruItem{k, v})
	l.size += int64(len(v))
	for l.size > l.max {
		e := l.ll.Back()
		it := e.Value.(*lruItem)
		l.ll.Remove(e)
		delete(l.items, it.key)
		l.size -= int64(len(it.val))
	}
}

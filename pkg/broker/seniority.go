package broker

// Ancienneté des relais bénévoles, tenue par chaque relais officiel et
// enregistrée (<data-dir>/seniority.json) : un redémarrage de l'officiel ne la
// remet pas à zéro (sinon les gardes des membres, choisies parmi les bénévoles
// anciens, ne seraient jamais éligibles), et un bénévole ne peut pas la gagner
// par de brèves apparitions.
//
// Âge = présence CONTINUE : une absence de plus de 48 h la remet à zéro ; il
// est en outre plafonné au double de la présence cumulée (un bénévole présent
// une heure tous les deux jours ne vieillit presque pas).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	seniorityGap     = 48 * time.Hour   // absence qui remet l'ancienneté à zéro
	seniorityTick    = 10 * time.Minute // écart maximal compté comme présence continue
	senioritySave    = time.Minute      // enregistrement au plus toutes les minutes
	maxSeniorityRecs = 20_000
)

type senRec struct {
	First   int64 `json:"first"`   // première connexion (Unix)
	Last    int64 `json:"last"`    // dernière présence vue
	Start   int64 `json:"start"`   // début de la présence continue en cours
	Present int64 `json:"present"` // présence cumulée depuis Start (secondes)
}

type seniority struct {
	mu      sync.Mutex
	path    string // vide : en mémoire seulement
	recs    map[string]*senRec
	savedAt time.Time
	dirty   bool
}

func newSeniority(dataDir string) *seniority {
	s := &seniority{recs: map[string]*senRec{}}
	if dataDir == "" {
		return s
	}
	s.path = filepath.Join(dataDir, "seniority.json")
	if b, err := os.ReadFile(s.path); err == nil {
		_ = json.Unmarshal(b, &s.recs)
		if s.recs == nil {
			s.recs = map[string]*senRec{}
		}
	}
	return s
}

// touch : key est présent à now.
func (s *seniority) touch(key string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := now.Unix()
	r := s.recs[key]
	switch {
	case r == nil:
		if len(s.recs) >= maxSeniorityRecs {
			s.pruneLocked(now)
		}
		s.recs[key] = &senRec{First: t, Last: t, Start: t}
	case t-r.Last > int64(seniorityGap/time.Second):
		r.Start, r.Present, r.Last = t, 0, t // absence trop longue : on repart de zéro
	case t > r.Last:
		if gap := t - r.Last; gap <= int64(seniorityTick/time.Second) {
			r.Present += gap
		}
		r.Last = t
	}
	s.dirty = true
}

// since : début de l'ancienneté effective de key (now si inconnu).
func (s *seniority) since(key string, now time.Time) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[key]
	if r == nil || now.Unix()-r.Last > int64(seniorityGap/time.Second) {
		return now
	}
	age := min(now.Unix()-r.Start, 2*r.Present)
	return now.Add(-time.Duration(max(age, 0)) * time.Second)
}

// set : TESTS (ancienneté imposée).
func (s *seniority) set(key string, since time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[key] = &senRec{First: since.Unix(), Last: time.Now().Unix(), Start: since.Unix(), Present: time.Now().Unix() - since.Unix()}
}

func (s *seniority) pruneLocked(now time.Time) {
	for k, r := range s.recs {
		if now.Unix()-r.Last > int64(seniorityGap/time.Second) {
			delete(s.recs, k)
		}
	}
}

// save : enregistre (au plus toutes les senioritySave, sauf force).
func (s *seniority) save(now time.Time, force bool) {
	s.mu.Lock()
	if s.path == "" || !s.dirty || !force && now.Sub(s.savedAt) < senioritySave {
		s.mu.Unlock()
		return
	}
	s.pruneLocked(now)
	b, err := json.Marshal(s.recs)
	s.dirty, s.savedAt = false, now
	s.mu.Unlock()
	if err == nil {
		tmp := s.path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, s.path)
		}
	}
}

// tickSeniority : présence des bénévoles reliés, puis enregistrement.
func (m *mesh) tickSeniority() {
	now := time.Now()
	m.mu.RLock()
	var keys []string
	for k, l := range m.links {
		if l.volunteer && !l.peer {
			keys = append(keys, k)
		}
	}
	m.mu.RUnlock()
	for _, k := range keys {
		m.sen.touch(k, now)
	}
	m.sen.save(now, false)
}

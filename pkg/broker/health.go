package broker

import "time"

// Health : état de santé agrégé du relais, pour l'opérateur. Uniquement des
// compteurs : aucune clé, adresse ni identifiant de membre ou de bénévole.
type Health struct {
	UptimeSec       int64    `json:"uptime_sec"`
	Peers           int64    `json:"peers"`            // membres connectés
	Mesh            bool     `json:"mesh"`             // fédération activée
	OfficialLinks   int      `json:"official_links"`   // liaisons vers d'autres relais officiels
	OriginLink      bool     `json:"origin_link"`      // liaison vers l'origine (ou origine locale)
	VolunteerLinks  int      `json:"volunteer_links"`  // relais bénévoles cachés reliés
	OpenCircuits    int      `json:"open_circuits"`    // circuits ouverts par ce relais
	CircuitsCreated int64    `json:"circuits_created"` // depuis le démarrage
	LastCircuitAgo  int64    `json:"last_circuit_ago"` // secondes depuis le dernier circuit, -1 = aucun
	Healthy         bool     `json:"healthy"`
	Problems        []string `json:"problems,omitempty"`
}

// Health calcule l'état de santé. now est passé pour les tests.
func (b *Broker) Health(now time.Time) Health {
	h := Health{
		UptimeSec:       int64(now.Sub(b.started).Seconds()),
		Peers:           b.stats.Peers.Load(),
		CircuitsCreated: b.stats.Circuits.Load(),
		LastCircuitAgo:  -1,
	}
	if t := b.stats.LastCircuit.Load(); t > 0 {
		h.LastCircuitAgo = now.Unix() - t
	}
	if cs := b.circs; cs != nil {
		cs.mu.Lock()
		h.OpenCircuits = len(cs.byPrev)
		cs.mu.Unlock()
	}
	if m := b.mesh; m != nil {
		h.Mesh = true
		h.OriginLink = m.cfg.HasOrigin
		m.mu.RLock()
		for _, l := range m.links {
			switch {
			case l.origin:
				h.OriginLink = true
			case l.volunteer:
				h.VolunteerLinks++
			default:
				h.OfficialLinks++
			}
		}
		m.mu.RUnlock()
	}
	if !h.Mesh {
		h.Problems = append(h.Problems, "fédération désactivée")
	} else {
		if h.OfficialLinks == 0 {
			h.Problems = append(h.Problems, "aucun autre relais officiel relié : circuits anonymes impossibles")
		}
		if !h.OriginLink {
			h.Problems = append(h.Problems, "origine injoignable : catalogue et sites non rafraîchis")
		}
	}
	h.Healthy = len(h.Problems) == 0
	return h
}

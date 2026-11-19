package broker

import (
	"errors"
	"sync/atomic"
	"time"

	"t2c/pkg/wire"
)

// LoadOrigin : origine qui accepte les rapports de charge des relais
// officiels (interface facultative : les anciennes origines l'ignorent).
type LoadOrigin interface {
	Load(r wire.LoadReport) error
}

// strikesBan : fautes par période au-delà desquelles un bénévole est signalé.
const strikesBan = 20

type loadState struct {
	newVolunteers atomic.Int64
	last          time.Time
	lastBytes     int64
	busy          atomic.Bool
}

// Load (MeshOrigin) : transmis au relais amont, qui fixe l'identité.
func (o *MeshOrigin) Load(r wire.LoadReport) error {
	_, err := o.call("load", rpcArgs{Load: &r})
	return err
}

// maybeReportLoad : un rapport par période, envoyé sans bloquer la boucle.
func (m *mesh) maybeReportLoad() {
	if m.cfg.Volunteer || m.cfg.LoadEvery < 0 {
		return
	}
	now := time.Now()
	if m.load.last.IsZero() {
		m.load.last, m.load.lastBytes = now, m.b.stats.RelayedBytes.Load()
		return
	}
	if now.Sub(m.load.last) < m.cfg.LoadEvery || !m.load.busy.CompareAndSwap(false, true) {
		return
	}
	r := m.loadReport(now)
	go func() {
		defer m.load.busy.Store(false)
		if err := m.sendLoad(r); err != nil {
			m.b.cfg.Logger.Printf("rapport de charge: %v", err)
		}
	}()
}

func (m *mesh) loadReport(now time.Time) wire.LoadReport {
	period := now.Sub(m.load.last)
	bytes := m.b.stats.RelayedBytes.Load()
	r := wire.LoadReport{
		Relay: m.self, At: now.Unix(), Period: int64(period / time.Second),
		Peers: int(m.b.stats.Peers.Load()), Circuits: m.b.circuitCount(),
		Volunteers: m.volunteerCount(), NewVolunteers: int(m.load.newVolunteers.Swap(0)),
		BytesPerSec:    float64(bytes-m.load.lastBytes) / period.Seconds(),
		CapBytesPerSec: m.b.cfg.GlobalBytesPerSec,
	}
	m.load.last, m.load.lastBytes = now, bytes
	m.mu.RLock()
	for k, l := range m.links {
		if l.volunteer && l.strikes.Swap(0) >= strikesBan && len(r.Misbehaving) < wire.MaxMisbehaving {
			r.Misbehaving = append(r.Misbehaving, k)
		}
	}
	m.mu.RUnlock()
	return r
}

func (m *mesh) sendLoad(r wire.LoadReport) error {
	lo, ok := m.b.origin.(LoadOrigin)
	if !ok {
		return errors.New("origine sans rapports de charge")
	}
	return lo.Load(r)
}

func (b *Broker) circuitCount() int {
	if b.circs == nil {
		return 0
	}
	b.circs.mu.Lock()
	defer b.circs.mu.Unlock()
	return len(b.circs.byPrev)
}

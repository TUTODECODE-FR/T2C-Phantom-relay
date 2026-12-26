package broker

import (
	"errors"
	"io"
	"time"

	"t2c/pkg/trust"
)

// Mises à jour du relais (phase C3) : le broker ne fait que fournir l'avis
// signé et le contenu du site qui porte les binaires, par le chemin habituel
// (origine directe ou relais amont). Le remplacement du binaire et le
// redémarrage vivent dans pkg/updater.

// RelayRelease : release signée du catalogue (vérifiée, nil si aucune) et
// entrée effective de son site.
func (b *Broker) RelayRelease() (*trust.RelayRelease, *trust.SiteEntry, error) {
	_, cat, err := b.catalogDoc()
	if err != nil {
		return nil, nil, err
	}
	if cat.RelayRelease == nil {
		return nil, nil, nil
	}
	for i := range cat.Sites { // identifiant exact (jamais un alias)
		if cat.Sites[i].ID == cat.RelayRelease.Site {
			e := cat.Sites[i]
			return cat.RelayRelease, &e, nil
		}
	}
	return nil, nil, errors.New("site de la release absent du catalogue")
}

// FetchSite écrit dans w le contenu complet du site de racine root, morceau
// par morceau, chacun vérifié contre le manifeste signé (renvoyé). pace :
// pause entre deux morceaux (relais bénévole : ses demandes au relais
// officiel sont plafonnées). Les morceaux ne passent pas par le cache LRU.
func (b *Broker) FetchSite(root string, w io.Writer, pace time.Duration) (*trust.Manifest, error) {
	m, err := b.manifest(root)
	if err != nil {
		return nil, err
	}
	if m.Root != root {
		return nil, errors.New("manifeste d'une autre racine")
	}
	for i := range m.Chunks {
		if i > 0 && pace > 0 {
			time.Sleep(pace)
		}
		var c []byte
		for try := 0; ; try++ {
			if c, err = b.origin.Chunk(root, i); err == nil || try == 2 {
				break
			}
			time.Sleep(time.Second)
		}
		if err != nil {
			return nil, err
		}
		if !m.VerifyChunk(i, c) {
			return nil, errors.New("morceau de mise à jour invalide")
		}
		if _, err := w.Write(c); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// RevocationList : liste racine du catalogue vérifié (clés révoquées), nil
// sans catalogue. Permet à l'updater de mémoriser les révocations.
func (b *Broker) RevocationList() *trust.RelayList { return b.rootList() }

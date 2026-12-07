package updater

import (
	"errors"
	"slices"

	"t2c/pkg/trust"
)

// RevocationSource : Source qui connaît aussi la liste racine des clés
// révoquées (le broker : liste du catalogue vérifié). Facultative.
type RevocationSource interface {
	RevocationList() *trust.RelayList
}

// ErrRevoked : release signée par une clé de mise à jour révoquée.
var ErrRevoked = errors.New("release signée par une clé de mise à jour révoquée")

// checkRevoked refuse une release dont la clé de signature déléguée est
// révoquée : par la liste racine courante de la Source, ou par une liste vue
// auparavant (mémorisée dans update-state.json : un catalogue plus ancien,
// gardé en cache, ne peut pas lever une révocation). La racine elle-même
// n'est jamais révocable ici.
func (u *Updater) checkRevoked(rel *trust.RelayRelease) error {
	signer := rel.Signer()
	st := u.state()
	if rs, ok := u.cfg.Source.(RevocationSource); ok {
		if rl := rs.RevocationList(); rl != nil && rl.Verify(u.cfg.RootKey) == nil {
			added := false
			for _, k := range rl.Revoked {
				if k != "root" && !slices.Contains(st.Revoked, k) {
					st.Revoked = append(st.Revoked, k)
					added = true
				}
			}
			if added {
				if err := writeJSON(u.path("update-state.json"), &st); err != nil {
					return err
				}
			}
		}
	}
	if signer != "root" && slices.Contains(st.Revoked, signer) {
		return ErrRevoked
	}
	return nil
}

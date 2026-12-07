// Package updater : mises à jour signées du relais (phase C3).
//
// L'avis (trust.RelayRelease) est signé par la clé de mise à jour dédiée
// (hors ligne, déléguée par la racine) et arrive avec le catalogue ; le
// binaire est un fichier d'un site publié par la racine, téléchargé par le
// chemin habituel (manifeste signé, morceaux vérifiés), puis comparé au SHA256
// et à la taille de l'avis. Anti-retour arrière : version strictement
// supérieure à la version en cours ET à la dernière installée (fichier
// d'état) ; une version qui a planté n'est plus jamais retentée.
//
// Modes : « on » (installe et redémarre), « notify » (journal + fichier
// d'état update-status.json, rien n'est remplacé), « off ».
//
// Protection contre les plantages : avant de redémarrer sur le nouveau
// binaire, update-pending.json est écrit ; chaque démarrage l'incrémente
// (Startup). Au bout de MaxAttempts démarrages sans être resté sain
// HealthyAfter, ou si le binaire annonce une autre version que prévu,
// l'ancien binaire (<exe>.old) est remis en place et la version est bannie.
package updater

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"t2c/pkg/buildinfo"
	"t2c/pkg/trust"
)

const (
	ModeOn     = "on"
	ModeNotify = "notify"
	ModeOff    = "off"

	// MaxAttempts : démarrages du nouveau binaire avant retour à l'ancien.
	MaxAttempts = 3
)

// Résultat d'un Check.
const (
	None      = "none"
	Notified  = "notified"
	Installed = "installed"
)

// Source : le broker (avis signé du catalogue, contenu du site des binaires).
type Source interface {
	RelayRelease() (*trust.RelayRelease, *trust.SiteEntry, error)
	FetchSite(root string, w io.Writer, pace time.Duration) (*trust.Manifest, error)
}

type Config struct {
	Source   Source
	RootKey  ed25519.PublicKey
	RelayKey ed25519.PublicKey // tirage du déploiement progressif
	Mode     string
	Current  string // version en cours (défaut buildinfo.Version)
	AllowDev bool   // une version « dev » se met à jour (tests uniquement)
	DataDir  string // état : update-state.json, update-pending.json, update-status.json
	Exe      string // binaire à remplacer (défaut : os.Executable)
	// Exec : redémarre sur le binaire path (défaut : syscall.Exec, mêmes
	// arguments et environnement ; marche avec ou sans systemd).
	Exec         func(path string) error
	Every        time.Duration // période des vérifications (défaut 30 min)
	FirstDelay   time.Duration // première vérification (défaut 2 min)
	Pace         time.Duration // pause entre morceaux (relais bénévole)
	Platform     string        // défaut GOOS/GOARCH
	Healthy      func() bool   // relais en marche (fédération reliée)
	HealthyAfter time.Duration // durée saine qui confirme une mise à jour (défaut 2 min)
	Logger       *log.Logger
}

type Updater struct {
	cfg      Config
	mu       sync.Mutex
	notified string
}

type state struct {
	Installed string   `json:"installed,omitempty"`
	Bad       []string `json:"bad,omitempty"` // versions qui ont planté : jamais retentées
	// Revoked : clés de mise à jour révoquées par la racine, déjà vues. Gardées
	// même si un catalogue plus ancien (cache) ne les liste plus.
	Revoked []string `json:"revoked,omitempty"`
}

type pending struct {
	Version  string `json:"version"`
	From     string `json:"from"`
	Attempts int    `json:"attempts"`
}

// Status : fichier update-status.json (mode « notify », et dernier essai).
type Status struct {
	Available string `json:"available,omitempty"`
	InRollout bool   `json:"in_rollout"`
	Notes     string `json:"notes,omitempty"`
	Checked   int64  `json:"checked"`
}

func New(cfg Config) (*Updater, error) {
	switch cfg.Mode {
	case ModeOn, ModeNotify, ModeOff:
	default:
		return nil, fmt.Errorf("mode de mise à jour inconnu %q (on, notify, off)", cfg.Mode)
	}
	if cfg.DataDir == "" {
		return nil, errors.New("updater: DataDir obligatoire")
	}
	if cfg.Current == "" {
		cfg.Current = buildinfo.Version
	}
	if cfg.Exe == "" {
		exe, err := os.Executable()
		if err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err != nil {
			return nil, err
		}
		cfg.Exe = exe
	}
	if cfg.Exec == nil {
		cfg.Exec = func(path string) error { return syscall.Exec(path, os.Args, os.Environ()) }
	}
	if cfg.Every <= 0 {
		cfg.Every = 30 * time.Minute
	}
	if cfg.FirstDelay <= 0 {
		cfg.FirstDelay = 2 * time.Minute
	}
	if cfg.Platform == "" {
		cfg.Platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	if cfg.HealthyAfter <= 0 {
		cfg.HealthyAfter = 2 * time.Minute
	}
	if cfg.Healthy == nil {
		cfg.Healthy = func() bool { return true }
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	return &Updater{cfg: cfg}, nil
}

func (u *Updater) path(name string) string { return filepath.Join(u.cfg.DataDir, name) }
func (u *Updater) oldExe() string          { return u.cfg.Exe + ".old" }

func readJSON(path string, v any) bool {
	b, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(b, v) == nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (u *Updater) state() state {
	var s state
	readJSON(u.path("update-state.json"), &s)
	return s
}

func (u *Updater) pending() (pending, bool) {
	var p pending
	return p, readJSON(u.path("update-pending.json"), &p) && p.Version != ""
}

// Startup : à appeler au tout début, avant d'écouter. Peut redémarrer sur
// l'ancien binaire (Exec) : ne revient alors qu'en cas d'échec.
func (u *Updater) Startup() error {
	p, ok := u.pending()
	if !ok {
		return nil
	}
	switch {
	case same(u.cfg.Current, p.From) && !same(p.From, p.Version):
		// remplacement interrompu avant le renommage : rien n'a changé
		return os.Remove(u.path("update-pending.json"))
	case !same(u.cfg.Current, p.Version):
		return u.rollback(p, fmt.Sprintf("le binaire annonce %s au lieu de %s", u.cfg.Current, p.Version))
	case p.Attempts >= MaxAttempts:
		return u.rollback(p, fmt.Sprintf("%d démarrages sans rester sain", p.Attempts))
	}
	p.Attempts++
	return writeJSON(u.path("update-pending.json"), &p)
}

// rollback : remet <exe>.old, bannit la version, redémarre sur l'ancien binaire.
func (u *Updater) rollback(p pending, why string) error {
	st := u.state()
	if !slices.Contains(st.Bad, p.Version) {
		st.Bad = append(st.Bad, p.Version)
	}
	st.Installed = p.From
	if err := writeJSON(u.path("update-state.json"), &st); err != nil {
		return err
	}
	_ = os.Remove(u.path("update-pending.json"))
	u.cfg.Logger.Printf("mise à jour %s abandonnée (%s) : retour à %s, version bannie", p.Version, why, p.From)
	if err := os.Rename(u.oldExe(), u.cfg.Exe); err != nil {
		return fmt.Errorf("retour à l'ancien binaire impossible: %w", err)
	}
	return u.cfg.Exec(u.cfg.Exe)
}

// SetSource : source et test de bonne santé, fixés une fois le broker créé
// (Startup passe avant, pour revenir à l'ancien binaire au plus tôt).
func (u *Updater) SetSource(src Source, healthy func() bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.cfg.Source = src
	if healthy != nil {
		u.cfg.Healthy = healthy
	}
}

// confirm : une mise à jour qui tourne sainement HealthyAfter est confirmée.
func (u *Updater) confirm(ctx context.Context) {
	p, ok := u.pending()
	if !ok || !same(p.Version, u.cfg.Current) {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(u.cfg.HealthyAfter):
	}
	u.mu.Lock()
	healthy := u.cfg.Healthy
	u.mu.Unlock()
	for !healthy() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
	u.Confirm()
}

// Confirm : la version en cours est saine ; la protection est levée.
func (u *Updater) Confirm() {
	if p, ok := u.pending(); ok && same(p.Version, u.cfg.Current) {
		_ = os.Remove(u.path("update-pending.json"))
		u.cfg.Logger.Printf("mise à jour %s confirmée", p.Version)
	}
}

// Run : confirmation de la version en cours, puis vérifications périodiques.
func (u *Updater) Run(ctx context.Context) {
	go u.confirm(ctx)
	if u.cfg.Mode == ModeOff {
		return
	}
	wait := u.cfg.FirstDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = u.cfg.Every
		if _, err := u.Check(); err != nil {
			u.cfg.Logger.Printf("mise à jour : %v", err)
		}
	}
}

// Check : une vérification. Installe et redémarre (mode « on ») si une
// release applicable existe.
func (u *Updater) Check() (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.cfg.Mode == ModeOff || u.cfg.Source == nil {
		return None, nil
	}
	rel, site, err := u.cfg.Source.RelayRelease()
	if err != nil || rel == nil {
		return None, err
	}
	if err := rel.Verify(u.cfg.RootKey, time.Now()); err != nil {
		return None, err
	}
	if err := u.checkRevoked(rel); err != nil {
		return None, err
	}
	bin, ok := rel.Binaries[u.cfg.Platform]
	if !ok || !u.newer(rel.Version) {
		return None, nil
	}
	in := rel.Includes(u.cfg.RelayKey)
	if u.cfg.Mode == ModeNotify {
		if u.notified != rel.Version {
			u.notified = rel.Version
			u.cfg.Logger.Printf("mise à jour disponible : %s (déploiement %d %%, ce relais inclus : %v) — %s", rel.Version, rel.Percent, in, rel.Notes)
		}
		return Notified, writeJSON(u.path("update-status.json"), &Status{Available: rel.Version, InRollout: in, Notes: rel.Notes, Checked: time.Now().Unix()})
	}
	if !in {
		return None, nil
	}
	u.cfg.Logger.Printf("mise à jour %s : téléchargement", rel.Version)
	if err := u.install(rel, site, bin); err != nil {
		return None, fmt.Errorf("%s: %w", rel.Version, err)
	}
	u.cfg.Logger.Printf("mise à jour %s installée : redémarrage", rel.Version)
	if err := u.cfg.Exec(u.cfg.Exe); err != nil {
		return Installed, fmt.Errorf("redémarrage: %w (le nouveau binaire servira au prochain lancement)", err)
	}
	return Installed, nil
}

// newer : v est strictement plus récente que la version en cours et que la
// dernière installée, et n'a jamais planté.
func (u *Updater) newer(v string) bool {
	cur := u.cfg.Current
	if cur == trust.DevVersion {
		if !u.cfg.AllowDev {
			return false
		}
		cur = "0.0.0"
	}
	if c, err := trust.CompareSemver(v, cur); err != nil || c <= 0 {
		return false
	}
	st := u.state()
	if slices.Contains(st.Bad, v) {
		return false
	}
	if st.Installed != "" && st.Installed != trust.DevVersion {
		if c, err := trust.CompareSemver(v, st.Installed); err != nil || c <= 0 {
			return false
		}
	}
	return true
}

// install : télécharge le site, extrait et vérifie le binaire, puis le met
// à la place de l'exécutable (l'ancien reste en <exe>.old).
func (u *Updater) install(rel *trust.RelayRelease, site *trust.SiteEntry, bin trust.ReleaseBinary) error {
	dir := filepath.Dir(u.cfg.Exe)
	zf, err := os.CreateTemp(dir, ".t2c-relay-site-*")
	if err != nil {
		return err
	}
	defer os.Remove(zf.Name())
	defer zf.Close()
	m, err := u.cfg.Source.FetchSite(site.Root, zf, u.cfg.Pace)
	if err != nil {
		return err
	}
	// binaires publiés par la RACINE elle-même : ni une clé de site déléguée
	// ni la seule clé de mise à jour ne peuvent fournir du code
	if m.Deleg != nil || m.Site != rel.Site || m.Root != site.Root {
		return errors.New("site des binaires non signé par la racine")
	}
	zr, err := zip.NewReader(zf, m.Size)
	if err != nil {
		return err
	}
	var entry *zip.File
	for _, f := range zr.File {
		if f.Name == bin.Path {
			if entry != nil {
				return errors.New("binaire en double dans le site")
			}
			entry = f
		}
	}
	if entry == nil || entry.UncompressedSize64 != uint64(bin.Size) {
		return errors.New("binaire absent du site ou de taille inattendue")
	}
	rc, err := entry.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	newExe := u.cfg.Exe + ".new"
	_ = os.Remove(newExe)
	out, err := os.OpenFile(newExe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, bin.Size+1))
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && (n != bin.Size || hex.EncodeToString(h.Sum(nil)) != bin.SHA256) {
		err = errors.New("binaire altéré (SHA256 ou taille différents de la release signée)")
	}
	if err == nil {
		err = os.Chmod(newExe, 0o755)
	}
	if err != nil {
		os.Remove(newExe)
		return err
	}
	// ancien binaire gardé en <exe>.old (lien dur, sinon copie)
	_ = os.Remove(u.oldExe())
	if err := os.Link(u.cfg.Exe, u.oldExe()); err != nil {
		if err := copyFile(u.cfg.Exe, u.oldExe()); err != nil {
			os.Remove(newExe)
			return err
		}
	}
	if err := writeJSON(u.path("update-pending.json"), &pending{Version: rel.Version, From: u.cfg.Current}); err != nil {
		os.Remove(newExe)
		return err
	}
	if err := os.Rename(newExe, u.cfg.Exe); err != nil { // atomique
		os.Remove(newExe)
		_ = os.Remove(u.path("update-pending.json"))
		return err
	}
	st := u.state()
	st.Installed = rel.Version
	return writeJSON(u.path("update-state.json"), &st)
}

// same : même version (« v2.6.0 » = « 2.6.0 »).
func same(a, b string) bool {
	c, err := trust.CompareSemver(a, b)
	return a == b || err == nil && c == 0
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

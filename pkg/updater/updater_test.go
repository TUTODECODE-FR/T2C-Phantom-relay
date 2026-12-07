package updater

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"t2c/pkg/trust"
)

type fakeSource struct {
	rel  *trust.RelayRelease
	revs *trust.RelayList // liste racine (révocations), nil si aucune
	site *trust.SiteEntry
	m    *trust.Manifest
	blob []byte
}

func (f *fakeSource) RevocationList() *trust.RelayList { return f.revs }

func (f *fakeSource) RelayRelease() (*trust.RelayRelease, *trust.SiteEntry, error) {
	return f.rel, f.site, nil
}

func (f *fakeSource) FetchSite(root string, w io.Writer, _ time.Duration) (*trust.Manifest, error) {
	if root != f.m.Root {
		return nil, errors.New("racine inconnue")
	}
	_, err := w.Write(f.blob)
	return f.m, err
}

type env struct {
	root     ed25519.PublicKey
	rootPriv ed25519.PrivateKey
	updPriv  ed25519.PrivateKey
	deleg    *trust.Delegation
	relay    ed25519.PublicKey
	dir, exe string
	bin      []byte
	src      *fakeSource
	execs    []string
}

const platform = "linux/amd64"

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{}
	e.root, e.rootPriv, _ = ed25519.GenerateKey(rand.Reader)
	upd, updPriv, _ := ed25519.GenerateKey(rand.Reader)
	e.updPriv = updPriv
	e.deleg, _ = trust.NewDelegation(e.rootPriv, upd, time.Hour, trust.ScopeRelayUpdate)
	e.relay, _, _ = ed25519.GenerateKey(rand.Reader)
	e.dir = t.TempDir()
	e.exe = filepath.Join(e.dir, "bin", "t2c-relay")
	_ = os.MkdirAll(filepath.Dir(e.exe), 0o755)
	_ = os.WriteFile(e.exe, []byte("ANCIEN BINAIRE"), 0o755)
	e.bin = make([]byte, 300_000)
	_, _ = rand.Read(e.bin)
	e.publish(t, "linux-amd64/t2c-relay", e.bin, nil)
	e.src.rel = e.release(t, "2.6.0", 100, e.bin)
	return e
}

// publish : site « relais » (zip) signé par la racine (ou par signer/d).
func (e *env) publish(t *testing.T, name string, data []byte, d *trust.Delegation) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create(name)
	_, _ = w.Write(data)
	_ = zw.Close()
	m, err := trust.BuildManifest("relais", bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	m.Deleg = d
	_ = m.Sign(e.rootPriv)
	e.src = &fakeSource{site: &trust.SiteEntry{ID: "relais", Root: m.Root, Size: m.Size}, m: m, blob: buf.Bytes()}
}

func (e *env) release(t *testing.T, version string, pct int, bin []byte) *trust.RelayRelease {
	t.Helper()
	sum := sha256.Sum256(bin)
	r := &trust.RelayRelease{Version: version, Issued: time.Now().Unix(), Site: "relais", Percent: pct,
		Binaries: map[string]trust.ReleaseBinary{platform: {Path: "linux-amd64/t2c-relay", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(bin))}}}
	if err := r.SignDelegated(e.updPriv, e.deleg); err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *env) updater(t *testing.T, mode, current string) *Updater {
	t.Helper()
	u, err := New(Config{Source: e.src, RootKey: e.root, RelayKey: e.relay, Mode: mode, Current: current,
		DataDir: filepath.Join(e.dir, "data"), Exe: e.exe, Platform: platform, Logger: log.New(io.Discard, "", 0),
		Exec: func(p string) error { e.execs = append(e.execs, p); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *env) exeIs(t *testing.T, want []byte) {
	t.Helper()
	got, _ := os.ReadFile(e.exe)
	if !bytes.Equal(got, want) {
		t.Fatalf("exécutable : %d octets inattendus", len(got))
	}
}

func TestInstallGoodRelease(t *testing.T) {
	e := newEnv(t)
	u := e.updater(t, ModeOn, "2.5.0")
	res, err := u.Check()
	if err != nil || res != Installed {
		t.Fatal(res, err)
	}
	e.exeIs(t, e.bin)
	if old, _ := os.ReadFile(e.exe + ".old"); string(old) != "ANCIEN BINAIRE" {
		t.Fatal("ancien binaire non conservé")
	}
	if st, _ := os.Stat(e.exe); st.Mode().Perm() != 0o755 {
		t.Fatalf("droits %o", st.Mode().Perm())
	}
	if !slices.Equal(e.execs, []string{e.exe}) {
		t.Fatalf("redémarrage : %v", e.execs)
	}
	if p, ok := u.pending(); !ok || p.Version != "2.6.0" || p.From != "2.5.0" {
		t.Fatalf("protection : %+v", p)
	}
	// aucun fichier temporaire laissé à côté du binaire
	ents, _ := os.ReadDir(filepath.Dir(e.exe))
	if len(ents) != 2 {
		t.Fatalf("fichiers restants : %v", ents)
	}
	// le nouveau binaire démarre sainement : protection levée
	u2 := e.updater(t, ModeOn, "2.6.0")
	if err := u2.Startup(); err != nil {
		t.Fatal(err)
	}
	u2.Confirm()
	if _, ok := u2.pending(); ok {
		t.Fatal("protection non levée")
	}
	// même version : rien
	if res, _ := u2.Check(); res != None {
		t.Fatal("réinstallation de la même version")
	}
}

func TestRefusals(t *testing.T) {
	t.Run("sha", func(t *testing.T) {
		e := newEnv(t)
		bad := slices.Clone(e.bin)
		bad[0] ^= 1
		e.src.rel = e.release(t, "2.6.0", 100, bad) // release pour un autre binaire
		u := e.updater(t, ModeOn, "2.5.0")
		if res, err := u.Check(); err == nil || res != None {
			t.Fatal("binaire altéré accepté", res)
		}
		e.exeIs(t, []byte("ANCIEN BINAIRE"))
		if _, err := os.Stat(e.exe + ".new"); err == nil || len(e.execs) != 0 {
			t.Fatal("restes d'installation")
		}
	})
	t.Run("site-delegue", func(t *testing.T) {
		e := newEnv(t)
		svc, svcPriv, _ := ed25519.GenerateKey(rand.Reader)
		d, _ := trust.NewDelegation(e.rootPriv, svc, time.Hour, trust.ScopeSite("relais"))
		rootPriv := e.rootPriv
		e.rootPriv = svcPriv
		e.publish(t, "linux-amd64/t2c-relay", e.bin, d)
		e.rootPriv = rootPriv
		e.src.rel = e.release(t, "2.6.0", 100, e.bin)
		if res, err := e.updater(t, ModeOn, "2.5.0").Check(); err == nil || res != None {
			t.Fatal("site non racine accepté")
		}
		e.exeIs(t, []byte("ANCIEN BINAIRE"))
	})
	t.Run("release-non-signee", func(t *testing.T) {
		e := newEnv(t)
		e.src.rel.Percent = 99
		if res, err := e.updater(t, ModeOn, "2.5.0").Check(); err == nil || res != None {
			t.Fatal("release altérée acceptée")
		}
	})
	t.Run("versions", func(t *testing.T) {
		e := newEnv(t)
		for _, cur := range []string{"2.6.0", "2.7.0", "dev", "n'importe"} {
			if res, _ := e.updater(t, ModeOn, cur).Check(); res != None {
				t.Fatalf("%s : mise à jour vers 2.6.0", cur)
			}
		}
		// garde persistante : 2.6.0 déjà installée une fois
		u := e.updater(t, ModeOn, "2.5.0")
		_ = writeJSON(u.path("update-state.json"), &state{Installed: "2.6.0"})
		if res, _ := u.Check(); res != None {
			t.Fatal("retour arrière accepté")
		}
		e.exeIs(t, []byte("ANCIEN BINAIRE"))
		// « dev » autorisé explicitement (tests)
		u = e.updater(t, ModeOn, "dev")
		_ = os.Remove(u.path("update-state.json"))
		u.cfg.AllowDev = true
		if res, err := u.Check(); res != Installed {
			t.Fatal("dev autorisé : pas installé", err)
		}
	})
	t.Run("deploiement", func(t *testing.T) {
		e := newEnv(t)
		e.src.rel = e.release(t, "2.6.0", 1, e.bin)
		for e.src.rel.Includes(e.relay) {
			e.relay, _, _ = ed25519.GenerateKey(rand.Reader)
		}
		if res, err := e.updater(t, ModeOn, "2.5.0").Check(); res != None || err != nil {
			t.Fatal("hors déploiement : installé", err)
		}
		e.exeIs(t, []byte("ANCIEN BINAIRE"))
	})
	t.Run("notify", func(t *testing.T) {
		e := newEnv(t)
		u := e.updater(t, ModeNotify, "2.5.0")
		if res, err := u.Check(); res != Notified || err != nil {
			t.Fatal(res, err)
		}
		e.exeIs(t, []byte("ANCIEN BINAIRE"))
		var s Status
		if !readJSON(u.path("update-status.json"), &s) || s.Available != "2.6.0" || !s.InRollout {
			t.Fatalf("état : %+v", s)
		}
		if res, _ := e.updater(t, ModeOff, "2.5.0").Check(); res != None {
			t.Fatal("mode off")
		}
	})
}

func TestCrashProtection(t *testing.T) {
	e := newEnv(t)
	if res, err := e.updater(t, ModeOn, "2.5.0").Check(); res != Installed {
		t.Fatal(err)
	}
	e.execs = nil
	// le nouveau binaire plante à chaque démarrage (systemd le relance)
	for i := 1; i <= MaxAttempts; i++ {
		u := e.updater(t, ModeOn, "2.6.0")
		if err := u.Startup(); err != nil {
			t.Fatal(err)
		}
		if p, _ := u.pending(); p.Attempts != i || len(e.execs) != 0 {
			t.Fatalf("essai %d : %+v", i, p)
		}
	}
	u := e.updater(t, ModeOn, "2.6.0")
	if err := u.Startup(); err != nil {
		t.Fatal(err)
	}
	e.exeIs(t, []byte("ANCIEN BINAIRE"))
	if !slices.Equal(e.execs, []string{e.exe}) {
		t.Fatalf("pas de redémarrage sur l'ancien binaire : %v", e.execs)
	}
	if _, ok := u.pending(); ok || !slices.Contains(u.state().Bad, "2.6.0") {
		t.Fatal("version non bannie")
	}
	// l'ancien binaire ne retente jamais cette version
	old := e.updater(t, ModeOn, "2.5.0")
	if err := old.Startup(); err != nil {
		t.Fatal(err)
	}
	if res, _ := old.Check(); res != None {
		t.Fatal("version bannie retentée")
	}
	// mais une version corrigée passe
	e.src.rel = e.release(t, "2.6.1", 100, e.bin)
	if res, err := old.Check(); res != Installed {
		t.Fatal("version corrigée refusée", err)
	}
}

// Un binaire qui n'annonce pas la version de la release (ancien binaire
// rebaptisé par une clé de mise à jour volée) est aussitôt remplacé.
func TestWrongVersionRollsBack(t *testing.T) {
	e := newEnv(t)
	if res, err := e.updater(t, ModeOn, "2.5.0").Check(); res != Installed {
		t.Fatal(err)
	}
	e.execs = nil
	u := e.updater(t, ModeOn, "2.4.0")
	if err := u.Startup(); err != nil {
		t.Fatal(err)
	}
	e.exeIs(t, []byte("ANCIEN BINAIRE"))
	if len(e.execs) != 1 || !slices.Contains(u.state().Bad, "2.6.0") {
		t.Fatal("pas de retour arrière")
	}
}

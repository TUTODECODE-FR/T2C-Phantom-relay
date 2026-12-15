// t2c-relay : l'aiguilleur du VPS, derrière Cloudflare.
//
//	t2c-relay -listen :443 \
//	  -tls-cert /etc/t2c/cf-origin.pem -tls-key /etc/t2c/cf-origin.key \
//	  -aop-ca /etc/t2c/cf-origin-pull-ca.pem \
//	  -origin http://100.x.y.z:8080 -key /etc/t2c/relay.key \
//	  -root-pubkey <hex>
//
// Il ne lit aucun header d'IP et n'en journalise aucun : les pairs ne sont
// connus que par leur clé publique aléatoire.
//
// Relais bénévole (serveur ou VPS d'un bénévole, jamais un relais officiel) :
//
//	t2c-relay -volunteer -official 'wss://…/v1/ws#k=<hex>,…' -root-pubkey <hex> \
//	  [-public-url wss://mon-hôte:8443/v1/ws -listen :8443 -insecure-http] [-exit]
//
// Sans -public-url il reste caché (milieu de circuit, aucune écoute) ; avec,
// il devient aussi relais d'ENTRÉE une fois l'adresse vérifiée par un officiel.
// L'adresse doit être un NOM (pas une IP), port 443 ou 8443, et ce nom doit
// publier l'enregistrement DNS « _t2c-relay.<nom> TXT "k=<clé publique>" » :
// sans lui, aucun officiel ne s'y connecte.
//
// Mises à jour signées (pkg/updater) : -auto-update on|notify|off. Défaut :
// « on » pour un bénévole (installe la release signée par la clé de mise à
// jour, garde <binaire>.old, redémarre), « notify » pour un officiel (tenu
// par son administrateur : journal + <data-dir>/update-status.json). Le
// dossier du binaire doit être modifiable par le service en mode « on ».
//
// Réseau de test sur une seule machine (infra/testnet du dépôt serveur) :
// -allow-private-probe (sondes et liaisons vers 127.0.0.1) et
// -min-volunteer-age < 24 h. Refusés dès qu'une adresse (écoute, origine,
// relais amont ou officiels, adresse publique) n'est pas locale : ils ne
// peuvent pas servir à sonder un réseau interne depuis un relais en service.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"t2c-relay/pkg/broker"
	"t2c-relay/pkg/updater"
	"t2c/pkg/buildinfo"
	"t2c/pkg/peerid"
	"t2c/pkg/trust"
)

func die(err error) {
	fmt.Fprintln(os.Stderr, "t2c-relay:", err)
	os.Exit(1)
}

func main() {
	listen := flag.String("listen", ":443", "adresse d'écoute des pairs (« none » : relais caché, aucune écoute publique)")
	certFile := flag.String("tls-cert", "", "certificat Cloudflare Origin CA (PEM)")
	keyFile := flag.String("tls-key", "", "clé du certificat")
	aopCA := flag.String("aop-ca", "", "CA Cloudflare Authenticated Origin Pulls (PEM) : n'accepte que Cloudflare")
	origin := flag.String("origin", "", "URL de l'API t2c-serv (Tailscale), ex. http://100.x.y.z:8080")
	relayKeyFile := flag.String("key", "/etc/t2c/relay.key", "clé Ed25519 du relais (créée si absente) ; l'origine n'en connaît que la clé publique")
	showPub := flag.Bool("pubkey", false, "affiche la clé publique du relais (à donner à t2c-serv -relay-pubkey) et quitte")
	rootHex := flag.String("root-pubkey", os.Getenv("T2C_ROOT_PUBKEY"), "clé publique racine (hex)")
	mintBits := flag.Int("mint-bits", peerid.DefaultMintBits, "PoW d'identité minimale")
	maxPeers := flag.Int("max-peers", 2000, "connexions simultanées max")
	auditEvery := flag.Duration("audit-every", 2*time.Minute, "période des audits de bénévoles (0 = off)")
	cacheMB := flag.Int64("cache-mb", 64, "cache des morceaux d'origine (Mo)")
	meshListen := flag.String("mesh-listen", "", "adresse d'écoute supplémentaire, en clair, réservée à la fédération (ex. IP Tailscale:8443 pour les relais cachés)")
	upstream := flag.String("upstream", "", "relais amont de la fédération (wss://hôte/v1/ws#k=<clé hex>) : pour un relais sans accès direct à l'origine")
	meshAllow := flag.String("mesh-allow", "", "clés de relais acceptées en plus de la liste signée (hex, séparées par des virgules)")
	maxMbps := flag.Float64("max-mbps", 50, "plafond du trafic relayé entre pairs, en mégabits/s (0 = illimité)")
	insecure := flag.Bool("insecure-http", false, "HTTP clair, sans TLS : uniquement en écoute locale (derrière Tailscale Funnel, Cloudflare Tunnel ou en développement)")
	acceptVol := flag.Bool("accept-volunteers", true, "accepter les relais bénévoles cachés des apps (milieu des circuits uniquement)")
	volBits := flag.Int("volunteer-bits", broker.DefaultVolunteerBits, "preuve de travail exigée d'un relais bénévole")
	volunteer := flag.Bool("volunteer", false, "relais BÉNÉVOLE : se relie aux relais officiels (-official), ne signe rien")
	officialList := flag.String("official", "", "bénévole : relais officiels (wss://hôte/v1/ws#k=<clé hex>, séparés par des virgules)")
	publicURL := flag.String("public-url", "", "bénévole : adresse publique wss://nom-de-domaine[:443|:8443]/v1/ws (relais d'entrée ; vue des membres qui s'y connectent) ; le nom doit porter le TXT _t2c-relay.<nom> \"k=<clé publique>\"")
	volExit := flag.Bool("exit", false, "bénévole : accepte aussi d'être sortie de circuit")
	identityFile := flag.String("identity", "/etc/t2c/volunteer-identity.json", "bénévole : identité du relais (avec preuve de travail, créée si absente)")
	flag.StringVar(&upd.mode, "auto-update", "", "mises à jour signées du relais : on, notify ou off (défaut : on pour -volunteer, notify pour un officiel)")
	flag.DurationVar(&upd.every, "update-every", 30*time.Minute, "période de vérification des mises à jour")
	flag.StringVar(&upd.dataDir, "data-dir", "", "état des mises à jour et (officiel) ancienneté des bénévoles (défaut : dossier de -key, ou de -identity pour un bénévole)")
	flag.BoolVar(&upd.allowDev, "update-allow-dev", false, "une version « dev » accepte les mises à jour (tests uniquement)")
	flag.BoolVar(&allowDevVersions, "allow-dev-versions", false, "accepter les versions « dev » malgré le minimum de l'avis de version (tests et développement uniquement)")
	flag.BoolVar(&allowPrivateProbe, "allow-private-probe", false, "RÉSEAU DE TEST LOCAL uniquement : sonder et joindre des relais en 127.0.0.1 (refusé si une adresse n'est pas locale)")
	minVolAge := flag.Duration("min-volunteer-age", 24*time.Hour, "officiel : ancienneté avant de proposer un bénévole aux membres (moins de 24 h : réseau de test local uniquement, avec -allow-private-probe)")
	flag.Parse()
	if allowPrivateProbe {
		addrs := []string{*origin, *upstream, *publicURL}
		addrs = append(addrs, strings.Split(*officialList, ",")...)
		if err := localOnly(*listen, *volunteer && *publicURL == "", addrs); err != nil {
			die(fmt.Errorf("-allow-private-probe : %w", err))
		}
	}
	if *minVolAge < 24*time.Hour && !allowPrivateProbe {
		die(fmt.Errorf("-min-volunteer-age inférieur à 24 h : réseau de test local uniquement (avec -allow-private-probe)"))
	}

	if *volunteer {
		upd.defaults("on", *identityFile)
		runVolunteer(*rootHex, *identityFile, *officialList, *publicURL, *listen, *volExit, *insecure, *certFile, *keyFile, *mintBits, *maxPeers, *maxMbps)
		return
	}

	if _, err := os.Stat(*relayKeyFile); os.IsNotExist(err) {
		if _, err := trust.GenerateKey(*relayKeyFile); err != nil {
			die(err)
		}
	}
	relayKey, err := trust.LoadPrivateKey(*relayKeyFile)
	if err != nil {
		die(err)
	}
	relayPub := hex.EncodeToString(relayKey.Public().(ed25519.PublicKey))
	if *showPub {
		fmt.Println(relayPub)
		return
	}
	upd.defaults("notify", *relayKeyFile)
	if *origin == "" && *upstream == "" {
		die(fmt.Errorf("-origin (accès direct à l'origine) ou -upstream (relais amont) obligatoire"))
	}
	var allow []ed25519.PublicKey
	for _, h := range strings.Split(*meshAllow, ",") {
		if strings.TrimSpace(h) == "" {
			continue
		}
		k, err := trust.ParsePublicKey(h)
		if err != nil {
			die(fmt.Errorf("-mesh-allow: %w", err))
		}
		allow = append(allow, k)
	}
	rootKey, err := trust.ParsePublicKey(*rootHex)
	if err != nil {
		die(fmt.Errorf("-root-pubkey: %w", err))
	}

	// journal sans aucune donnée de connexion (pas d'IP, pas de header)
	logger := log.New(os.Stdout, "t2c-relay ", log.LstdFlags)
	logger.Printf("clé publique du relais : %s (version %s)", relayPub, buildinfo.Version)
	up := upd.start(rootKey, relayKey.Public().(ed25519.PublicKey), 0, logger)
	b := broker.New(broker.Config{
		RootKey:           rootKey,
		MintBits:          *mintBits,
		MaxPeers:          *maxPeers,
		CacheBytes:        *cacheMB << 20,
		GlobalBytesPerSec: *maxMbps * 1e6 / 8,
		AuditEvery:        *auditEvery,
		Logger:            logger,
		AllowDevVersions:  allowDevVersions,
	}, originFor(*origin, relayKey))
	if err := b.EnableMesh(broker.MeshConfig{Key: relayKey, HasOrigin: *origin != "", Upstream: *upstream, Allow: allow,
		AcceptVolunteers: *acceptVol, VolunteerBits: *volBits, MinVolunteerAge: minAge(*minVolAge), AllowPrivateProbe: allowPrivateProbe,
		DataDir: upd.dataDir}); err != nil { // ancienneté des bénévoles : seniority.json
		die(err)
	}
	logger.Printf("entrée de fédération : <url publique>/v1/ws#k=%s", relayPub)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go b.RunAuditor(ctx)
	go b.RunMesh(ctx)
	upd.run(ctx, up, b)

	mux := http.NewServeMux()
	mux.Handle("GET /v1/ws", b)
	mux.Handle("GET /v1/mesh", b.MeshHandler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok") // public : aucune statistique
	})

	if *meshListen != "" {
		// liaisons de relais cachés via un réseau privé déjà chiffré (Tailscale)
		mm := http.NewServeMux()
		mm.Handle("GET /v1/mesh", b.MeshHandler())
		// état de santé : seulement sur ce réseau privé, jamais sur l'écoute publique
		mm.HandleFunc("GET /v1/health", healthHandler(b))
		ms := &http.Server{Addr: *meshListen, Handler: mm, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(discard{}, "", 0)}
		go func() {
			<-ctx.Done()
			_ = ms.Close()
		}()
		// Bind before going on: a relay without federation cannot build circuits,
		// so fail loudly and let systemd restart it instead of running half-broken.
		ln, err := net.Listen("tcp", *meshListen)
		if err != nil {
			die(fmt.Errorf("écoute fédération sur %s: %w", *meshListen, err))
		}
		go func() {
			logger.Printf("fédération (relais cachés) sur %s", *meshListen)
			if err := ms.Serve(ln); err != nil && err != http.ErrServerClosed {
				die(fmt.Errorf("écoute fédération: %w", err))
			}
		}()
	}

	if *listen == "none" {
		logger.Printf("relais caché : aucune écoute publique, liaison sortante vers %s", strings.SplitN(*upstream, "#", 2)[0])
		<-ctx.Done()
		return
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(discard{}, "", 0), // les erreurs TLS/HTTP contiennent des adresses : on les jette
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	if *insecure && !loopbackAddr(*listen) {
		die(fmt.Errorf("-insecure-http n'est autorisé qu'en écoute locale (127.0.0.1:port ou [::1]:port), pas sur %q", *listen))
	}
	if *insecure {
		logger.Printf("HTTP clair sur %s (écoute locale, derrière un tunnel)", *listen)
		err = srv.ListenAndServe()
	} else {
		if *certFile == "" || *keyFile == "" {
			die(fmt.Errorf("-tls-cert et -tls-key obligatoires (certificat Cloudflare Origin CA)"))
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if *aopCA != "" {
			pem, err := os.ReadFile(*aopCA)
			if err != nil {
				die(err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				die(fmt.Errorf("-aop-ca: aucun certificat"))
			}
			cfg.ClientCAs = pool
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			logger.Printf("ATTENTION: sans -aop-ca, n'importe qui peut joindre le relais en contournant Cloudflare")
		}
		srv.TLSConfig = cfg
		logger.Printf("relais TLS sur %s → origine %s", *listen, *origin)
		err = srv.ListenAndServeTLS(*certFile, *keyFile)
	}
	if err != nil && err != http.ErrServerClosed {
		die(err)
	}
}

// runVolunteer : relais bénévole (caché, ou relais d'entrée avec -public-url).
// allowDevVersions : -allow-dev-versions (voir broker.Config.AllowDevVersions).
var allowDevVersions bool

// allowPrivateProbe : -allow-private-probe (réseau de test local, voir localOnly).
var allowPrivateProbe bool

// minAge : 0 ne doit pas retomber sur le défaut du broker (24 h).
func minAge(d time.Duration) time.Duration {
	if d <= 0 {
		return -1
	}
	return d
}

// localOnly : toutes les adresses sont locales (boucle locale) ; noListen =
// relais caché, sans écoute.
func localOnly(listen string, noListen bool, urls []string) error {
	if !noListen && !loopbackAddr(listen) {
		return fmt.Errorf("écoute %q non locale (127.0.0.1:port attendu)", listen)
	}
	for _, s := range urls {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		u, err := url.Parse(s)
		if err != nil {
			return fmt.Errorf("adresse invalide %q", s)
		}
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("adresse %q non locale", u.Host)
		}
	}
	return nil
}

func runVolunteer(rootHex, identityFile, officialList, publicURL, listen string, exit, insecure bool, certFile, keyFile string, mintBits, maxPeers int, maxMbps float64) {
	rootKey, err := trust.ParsePublicKey(rootHex)
	if err != nil {
		die(fmt.Errorf("-root-pubkey: %w", err))
	}
	var official []string
	for _, s := range strings.Split(officialList, ",") {
		if s = strings.TrimSpace(s); s != "" {
			official = append(official, s)
		}
	}
	if len(official) == 0 {
		die(fmt.Errorf("-official obligatoire avec -volunteer"))
	}
	id, err := peerid.LoadOrCreate(identityFile, broker.DefaultVolunteerBits)
	if err != nil {
		die(err)
	}
	logger := log.New(os.Stdout, "t2c-relay ", log.LstdFlags)
	logger.Printf("relais bénévole, clé %s (version %s)", hex.EncodeToString(id.Pub), buildinfo.Version)
	// demandes au relais officiel plafonnées (10/s) : un morceau toutes les 150 ms
	up := upd.start(rootKey, id.Pub, 150*time.Millisecond, logger)
	b := broker.New(broker.Config{RootKey: rootKey, MintBits: mintBits, MaxPeers: maxPeers,
		GlobalBytesPerSec: maxMbps * 1e6 / 8, Logger: logger, AllowDevVersions: allowDevVersions}, broker.NewMeshOrigin())
	if err := b.EnableMesh(broker.MeshConfig{Key: id.Priv, Volunteer: true, VolunteerExit: exit, Mint: id.MintNonce,
		MintBits: id.MintBits, Official: official, PublicURL: publicURL, AllowPrivateProbe: allowPrivateProbe}); err != nil {
		die(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go b.RunMesh(ctx)
	upd.run(ctx, up, b)
	if publicURL == "" {
		logger.Printf("relais caché : aucune écoute, liaisons sortantes vers les relais officiels")
		<-ctx.Done()
		return
	}
	mux := http.NewServeMux()
	mux.Handle("GET /v1/ws", b)
	mux.Handle("GET /v1/mesh", b.MeshHandler())
	srv := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 16 << 10, ErrorLog: log.New(discard{}, "", 0)}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		for ctx.Err() == nil {
			logger.Printf("relais d'entrée %s : vérifié par un officiel = %v", publicURL, b.PublicVerified())
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Minute):
			}
		}
	}()
	// WebSocket en clair (schéma ws) accepté : l'authenticité vient de la clé (poignée de main en
	// oignon), le contenu des circuits est chiffré de bout en bout
	if insecure || certFile == "" {
		err = srv.ListenAndServe()
	} else {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		err = srv.ListenAndServeTLS(certFile, keyFile)
	}
	if err != nil && err != http.ErrServerClosed {
		die(err)
	}
}

// upd : options des mises à jour signées.
var upd updOpts

type updOpts struct {
	mode, dataDir string
	every         time.Duration
	allowDev      bool
}

func (o *updOpts) defaults(mode, keyFile string) {
	if o.mode == "" {
		o.mode = mode
	}
	if o.dataDir == "" {
		o.dataDir = filepath.Dir(keyFile)
	}
}

// start : protection contre les plantages d'une mise à jour, AVANT d'écouter
// (peut redémarrer sur l'ancien binaire).
func (o *updOpts) start(root, relay ed25519.PublicKey, pace time.Duration, logger *log.Logger) *updater.Updater {
	u, err := updater.New(updater.Config{RootKey: root, RelayKey: relay, Mode: o.mode, AllowDev: o.allowDev,
		DataDir: o.dataDir, Every: o.every, Pace: pace, Logger: logger})
	if err != nil {
		die(err)
	}
	if err := u.Startup(); err != nil {
		logger.Printf("mise à jour : %v", err)
	}
	return u
}

func (o *updOpts) run(ctx context.Context, u *updater.Updater, b *broker.Broker) {
	u.SetSource(b, func() bool { return b.MeshLinks() > 0 })
	go u.Run(ctx)
}

// originFor : accès direct à l'origine (Tailscale) ou via le relais amont.
func originFor(origin string, key ed25519.PrivateKey) broker.Origin {
	if origin != "" {
		return broker.NewOriginHTTP(origin, key)
	}
	return broker.NewMeshOrigin()
}

// loopbackAddr : adresse d'écoute strictement locale.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// healthHandler : état de santé agrégé en JSON (503 si un problème est détecté,
// pour une sonde de supervision).
func healthHandler(b *broker.Broker) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		h := b.Health(time.Now())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !h.Healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(h)
	}
}

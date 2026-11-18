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
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"t2c-relay/pkg/broker"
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
	flag.Parse()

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
	logger.Printf("clé publique du relais : %s", relayPub)
	b := broker.New(broker.Config{
		RootKey:           rootKey,
		MintBits:          *mintBits,
		MaxPeers:          *maxPeers,
		CacheBytes:        *cacheMB << 20,
		GlobalBytesPerSec: *maxMbps * 1e6 / 8,
		AuditEvery:        *auditEvery,
		Logger:            logger,
	}, originFor(*origin, relayKey))
	if err := b.EnableMesh(broker.MeshConfig{Key: relayKey, HasOrigin: *origin != "", Upstream: *upstream, Allow: allow,
		AcceptVolunteers: *acceptVol, VolunteerBits: *volBits}); err != nil {
		die(err)
	}
	logger.Printf("entrée de fédération : <url publique>/v1/ws#k=%s", relayPub)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go b.RunAuditor(ctx)
	go b.RunMesh(ctx)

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
		ms := &http.Server{Addr: *meshListen, Handler: mm, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(discard{}, "", 0)}
		go func() {
			<-ctx.Done()
			_ = ms.Close()
		}()
		go func() {
			logger.Printf("fédération (relais cachés) sur %s", *meshListen)
			if err := ms.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Printf("écoute fédération: %v", err)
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

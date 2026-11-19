package broker

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"t2c/pkg/relayauth"
	"t2c/pkg/trust"
	"t2c/pkg/wire"
)

// OriginHTTP : client du VPS vers l'API de t2c-serv (via Tailscale).
// N'envoie aucune information sur les pairs à part leur clé pseudonyme.
// Chaque requête est signée par la clé du relais (relayauth) : aucun secret
// partagé, l'origine ne détient que la clé publique du relais.
type OriginHTTP struct {
	Base string // ex. http://100.x.y.z:8080
	Key  ed25519.PrivateKey
	HTTP *http.Client
}

func NewOriginHTTP(base string, key ed25519.PrivateKey) *OriginHTTP {
	return &OriginHTTP{
		Base: strings.TrimRight(base, "/"),
		Key:  key,
		HTTP: &http.Client{Timeout: 20 * time.Second},
	}
}

func (o *OriginHTTP) do(method, path string, body any, max int64) ([]byte, error) {
	var raw []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	req, err := http.NewRequest(method, o.Base+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set(relayauth.Header, relayauth.Sign(o.Key, method, path, raw))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errors.New("origine: réponse trop grande")
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("origine: HTTP %d", resp.StatusCode)
	}
	return data, nil
}

const docMax = 4 << 20

func (o *OriginHTTP) Catalog() ([]byte, error) { return o.do("GET", "/v1/catalog", nil, docMax) }
func (o *OriginHTTP) Hosts() ([]byte, error)   { return o.do("GET", "/v1/hosts", nil, docMax) }

func (o *OriginHTTP) Manifest(root string) ([]byte, error) {
	return o.do("GET", "/v1/manifest/"+root, nil, docMax)
}

func (o *OriginHTTP) Chunk(root string, i int) ([]byte, error) {
	return o.do("GET", fmt.Sprintf("/v1/chunk/%s/%d", root, i), nil, trust.ChunkSize)
}

func (o *OriginHTTP) Volunteer(peerID, site string) (*trust.Ticket, error) {
	b, err := o.do("POST", "/v1/volunteer", map[string]string{"peer": peerID, "site": site}, 16<<10)
	if err != nil {
		return nil, err
	}
	var t trust.Ticket
	return &t, json.Unmarshal(b, &t)
}

func (o *OriginHTTP) AuditExpect(root string, i int, nonce []byte) ([]byte, error) {
	b, err := o.do("POST", "/v1/audit/expect", map[string]any{"root": root, "index": i, "nonce": nonce}, 4096)
	if err != nil {
		return nil, err
	}
	var r struct {
		Hash []byte `json:"hash"`
	}
	return r.Hash, json.Unmarshal(b, &r)
}

func (o *OriginHTTP) AuditResult(peerID, root string, ok bool) error {
	_, err := o.do("POST", "/v1/audit/result", map[string]any{"peer": peerID, "root": root, "ok": ok}, 1024)
	return err
}

// Load : rapport de charge de ce relais (voir LoadOrigin).
func (o *OriginHTTP) Load(r wire.LoadReport) error {
	_, err := o.do("POST", "/v1/load", r, 1024)
	return err
}

func (o *OriginHTTP) Report(reporter, peerID, root string, i int) error {
	_, err := o.do("POST", "/v1/report", map[string]any{"reporter": reporter, "peer": peerID, "root": root, "index": i}, 1024)
	return err
}

# Durcissement systemd du relais

`infra/systemd/20-durci.conf` enferme le relais : système en lecture seule
(sauf ses clés et son binaire), aucune capacité hormis le port 443, noyau,
horloge et autres processus hors de portée, appels système limités. Une faille
dans le relais ne donne alors presque aucun accès au VPS.

Le fichier se pose **en surcouche** : l'unité existante n'est pas modifiée et
le retour arrière tient en une commande. Il ne touche ni à SSH ni à Tailscale.

## 1. Adapter les chemins

    sudo systemctl cat t2c-relay

Repérer dans `ExecStart` le chemin du binaire, `-key` et `-data` (par défaut le
dossier de la clé). Mettre ces dossiers dans `ReadWritePaths=` (par défaut
`/etc/t2c /usr/local/bin`). Si le service tourne avec `User=` non root, garder
quand même `AmbientCapabilities=CAP_NET_BIND_SERVICE` pour le port 443.

## 2. Installer et vérifier

    sudo install -D -m 0644 20-durci.conf /etc/systemd/system/t2c-relay.service.d/20-durci.conf
    sudo systemd-analyze verify /etc/systemd/system/t2c-relay.service
    sudo systemctl daemon-reload && sudo systemctl restart t2c-relay
    sleep 5; systemctl is-active t2c-relay
    sudo journalctl -u t2c-relay -n 30 --no-pager
    systemd-analyze security t2c-relay | tail -1   # score : plus bas = mieux

Puis `/v1/health` (via Tailscale) doit répondre `"healthy":true`.

## 3. Retour arrière (si le relais ne démarre pas)

    sudo rm /etc/systemd/system/t2c-relay.service.d/20-durci.conf
    sudo systemctl daemon-reload && sudo systemctl restart t2c-relay

Ne jamais lancer `systemctl restart nftables` sur le VPS (efface les règles
Tailscale).

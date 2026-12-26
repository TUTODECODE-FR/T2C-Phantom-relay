# Alerte de santé du relais

`infra/systemd/t2c-sante.timer` lance toutes les 5 minutes
`t2c-sante.service`, qui interroge `GET /v1/health` sur l'adresse privée
`-mesh-listen` du relais (Tailscale, jamais l'adresse publique) :

- relais malade (HTTP 503, liste `problems`) ou injoignable : message de
  priorité `err` dans le journal, à chaque passage tant que le problème dure ;
- notification **facultative**, envoyée seulement au changement d'état
  (sain → malade, malade → sain), si `T2C_ALERT_URL` est définie.

Par défaut rien ne sort du VPS : aucun service tiers, seulement le journal.
Pour être prévenu ailleurs, préférer un **ntfy auto-hébergé** ou un point
d'accès joignable **uniquement via Tailscale**, plutôt qu'un service public.

L'état précédent est gardé dans `/run/t2c-sante/` (effacé au redémarrage du
VPS : après un redémarrage, un relais malade est de nouveau signalé). Le
service tourne avec un utilisateur éphémère sans aucun droit
(`DynamicUser=yes`, système en lecture seule, aucune capacité).

## 1. Installer

Depuis `infra/systemd/` :

    sudo install -m 0755 t2c-sante.sh /usr/local/bin/t2c-sante
    sudo install -m 0644 t2c-sante.service t2c-sante.timer /etc/systemd/system/
    sudo install -D -m 0600 sante.env.exemple /etc/t2c/sante.env
    sudoedit /etc/t2c/sante.env

Dans `/etc/t2c/sante.env`, remplacer `<ip-tailscale>` et le port par l'adresse
passée à `-mesh-listen` (voir `systemctl cat t2c-relay`) :

    T2C_HEALTH_URL=http://<ip-tailscale>:8443/v1/health

Notification (facultatif) : `T2C_ALERT_URL` accepte

- une URL `http(s)://` au format ntfy (le message est envoyé en corps de
  requête POST, avec les en-têtes `Title` et `Priority`) :
  `T2C_ALERT_URL=http://<ip-tailscale-ntfy>/t2c-relais` ;
- ou le chemin absolu d'une commande locale, appelée avec deux arguments
  (titre, message). Elle tourne dans le même bac à sable que la sonde
  (utilisateur éphémère, système en lecture seule).

Le fichier reste en `0600` (root) : il peut contenir un jeton d'accès ntfy,
systemd le lit avant de lancer la sonde.

Puis activer :

    sudo systemd-analyze verify /etc/systemd/system/t2c-sante.service /etc/systemd/system/t2c-sante.timer
    sudo systemctl daemon-reload
    sudo systemctl enable --now t2c-sante.timer
    systemctl list-timers t2c-sante.timer

## 2. Tester

    sudo systemctl start t2c-sante.service
    journalctl -t t2c-sante -n 20 --no-pager           # « relais sain sur … »
    journalctl -t t2c-sante -p err --since -1h          # problèmes seulement
    systemd-analyze security t2c-sante | tail -1       # score : plus bas = mieux

Simuler une panne sans toucher au relais : mettre un port fermé dans
`T2C_HEALTH_URL`, relancer `systemctl start t2c-sante.service` : le journal doit
afficher `relais malade … injoignable` et la notification (si configurée) partir
une seule fois. Remettre la bonne URL, relancer : notification « relais OK ».

## 3. Retour arrière

    sudo systemctl disable --now t2c-sante.timer
    sudo rm /etc/systemd/system/t2c-sante.service /etc/systemd/system/t2c-sante.timer
    sudo rm /usr/local/bin/t2c-sante /etc/t2c/sante.env
    sudo systemctl daemon-reload

Le relais lui-même n'est jamais modifié par la sonde.

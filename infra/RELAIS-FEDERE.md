# Ajouter un relais à la fédération

Un relais fédéré est tenu par un opérateur de confiance (association, bénévole).
Il ne voit que l'IP des utilisateurs qui se connectent à lui, des clés
pseudonymes et des données chiffrées de bout en bout. Il n'a **jamais** accès
à Tailscale ni au serveur d'origine : il passe par le relais principal.

## Chez l'opérateur

1. Machine Linux avec un nom de domaine et un certificat TLS valide (Let's Encrypt,
   ou Cloudflare Origin + proxy Cloudflare).
2. Créer la clé du relais et noter la clé publique :

   ```bash
   t2c-relay -key /etc/t2c/relay.key -pubkey
   ```

3. Lancer le relais avec le relais principal comme amont :

   ```bash
   t2c-relay -listen :443 -tls-cert … -tls-key … \
     -key /etc/t2c/relay.key \
     -upstream "wss://<relais principal>/v1/ws#k=<clé publique du relais principal>" \
     -root-pubkey 985c6d08ed885e08d69611f861595b7d4d6ae7a11a0cfc4c6a7f8267fa2d984f
   ```

4. Envoyer à TUTODECODE son URL publique et sa clé publique.

## Chez TUTODECODE

Ajouter l'entrée `wss://<hôte>/v1/ws#k=<clé>` à `-bootstrap` du serveur
(liste séparée par des virgules), puis redémarrer `t2c-serv`. L'entrée est
publiée dans `hosts.json`, signé :

- le relais principal accepte alors la liaison de ce relais (clé listée) ;
- les clients apprennent ce relais et s'y répartissent au hasard.

Retirer un relais : supprimer son entrée de `-bootstrap`. Sa liaison est refusée
à la reconnexion suivante et les clients l'oublient à leur prochaine connexion.

## Ce que la fédération garantit

- Liaison entre relais authentifiée des deux côtés (chacun signe le défi de l'autre).
- Un seul saut : un relais ne retransmet jamais une trame reçue d'un autre relais.
- Annuaire des bénévoles revérifié (identité = empreinte de la clé, clé de
  chiffrement signée).
- Catalogue, manifestes, tickets et liste des bénévoles restent vérifiés par
  signature : un relais malveillant ne peut ni falsifier un site ni en inventer.

## Relais à la maison, publié sans exposer l'IP (Tailscale Funnel)

Un relais hébergé chez soi peut devenir point d'entrée sans ouvrir de port ni
révéler l'IP de la box : `infra/home/funnel.sh` le fait écouter uniquement en local
(`127.0.0.1:8090`, HTTP clair autorisé seulement en local) et le publie par
Tailscale Funnel (`https://<machine>.<tailnet>.ts.net`). Prérequis dans la console
Tailscale : HTTPS activé et attribut `funnel` accordé à son étiquette. Tailscale voit
alors les IP des utilisateurs qui entrent par ce relais (comme Cloudflare pour le VPS).
Quand le domaine est sur Cloudflare, Cloudflare Tunnel remplit le même rôle.

Remarque : un appareil membre du même tailnet ne résout pas le nom Funnel (son DNS
interne répond pour le réseau privé) ; l'application passe alors au relais suivant.

# T2C Phantom — relais

Le relais du réseau pair à pair **T2C Phantom** de l'association TUTODECODE : il fait entrer les membres dans le réseau, transporte les circuits anonymes chiffrés en couches et tient l'annuaire des bénévoles.

Ce dépôt contient :

- `pkg/broker` : le cœur du relais. Il est aussi **intégré à chaque application T2C Phantom**, qui fait tourner un *relais caché* (activé par défaut) pour soutenir l'anonymat de tout le réseau ;
- `cmd/t2c-relay` : le relais complet, pour ceux qui ont un serveur et veulent **soutenir le réseau** davantage ;
- `infra/RELAIS-FEDERE.md` : le guide pour faire tourner un relais.

## Ce qu'un relais voit, et ce qu'il ne peut pas faire

- Il ne transporte **que du contenu signé par TUTODECODE** : jamais « tout Internet ». Faire tourner un relais ne fait courir aucun des risques d'un relais de sortie Tor.
- Il ne peut **rien modifier** : chaque site, cours et document est signé par la clé de TUTODECODE et vérifié par l'application de chaque membre.
- Au milieu d'un circuit, il ne voit **ni qui est le membre ni ce qu'il demande** : seulement des cellules chiffrées de taille fixe.

## Compiler

Le protocole est dans le dépôt de l'application, à cloner à côté de celui-ci :

```bash
git clone https://github.com/TUTODECODE-FR/T2C-Phantom.git
git clone https://github.com/TUTODECODE-FR/T2C-Phantom-relay.git
cd T2C-Phantom-relay && go build ./cmd/t2c-relay
```

Licence : voir le dépôt T2C-Phantom.

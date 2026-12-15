<div align="center">

<a href="https://tutodecode.org"><img src="https://raw.githubusercontent.com/TUTODECODE-FR/T2DECODE/main/assets/TDC.png" width="112" height="112" alt="T2C Phantom relay"></a>

<h1>TUTODECODE / T2C Phantom relay</h1>

<p><strong>Apprendre. Construire. Comprendre.</strong></p>

<p>Relais du réseau de pairs pseudonymes de TUTODECODE : sites signés, bénévoles audités. Réseau en test (préversions publiques).</p>

<p>
<a href="LICENSE"><img src="https://img.shields.io/github/license/TUTODECODE-FR/T2C-Phantom-relay?style=flat-square&labelColor=000000&color=F5EBDA&label=licence" alt="Licence"></a>
<a href="https://github.com/TUTODECODE-FR/T2C-Phantom-relay/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/TUTODECODE-FR/T2C-Phantom-relay/ci.yml?style=flat-square&labelColor=000000&color=F5EBDA&label=CI" alt="CI"></a>
</p>

<p>
<a href="https://tutodecode.org">tutodecode.org</a> &middot;
<a href="https://tutodecode.org/projets/t2c-phantom/">Page du projet</a> &middot;
<a href="https://github.com/TUTODECODE-FR/T2C-Phantom">Client T2C Phantom</a> &middot;
<a href="SECURITY.md">Sécurité</a>
</p>

</div>

> **État du projet : en test.** Le réseau T2C Phantom est en cours de validation et n'est pas encore ouvert au public.

<img src="https://raw.githubusercontent.com/TUTODECODE-FR/T2DECODE/main/assets/separator.svg" width="100%" height="4">

## Présentation

Le **relais** du réseau pair à pair T2C Phantom : il fait entrer les membres dans le réseau, transporte les circuits anonymes chiffrés en couches, et tient l'annuaire des bénévoles.

Ce dépôt contient :

- **`pkg/broker`** — le cœur du relais. Il est aussi **intégré à chaque application T2C Phantom**, qui fait tourner un *relais caché* (activé par défaut) pour soutenir l'anonymat de tout le réseau ;
- **`cmd/t2c-relay`** — le relais complet, pour ceux qui ont un serveur et veulent **soutenir le réseau** davantage ;
- **`infra/RELAIS-FEDERE.md`** — le guide pour faire tourner un relais.

<img src="https://raw.githubusercontent.com/TUTODECODE-FR/T2DECODE/main/assets/separator.svg" width="100%" height="4">

## Écosystème T2C Phantom

T2C Phantom se compose de **trois dépôts** complémentaires. Ils partagent la même structure de README, pour se repérer d'un dépôt à l'autre sans tout relire.

| Dépôt | Rôle | Visibilité |
|---|---|---|
| **[T2C-Phantom](https://github.com/TUTODECODE-FR/T2C-Phantom)** | Le **client** : application de bureau, proxy local `.t2c`, circuits en oignon | public |
| **[T2C-Phantom-relay](https://github.com/TUTODECODE-FR/T2C-Phantom-relay)** | Le **relais** : entrée dans le réseau, transport des circuits chiffrés, annuaire des bénévoles | public |
| **T2C-Phantom-serv** | L'**origine** : catalogue signé, publication des sites, pilote automatique | privé |

> Le **protocole** est défini dans le dépôt du **client**. Le relais et l'origine se clonent à côté de lui pour compiler.

<img src="https://raw.githubusercontent.com/TUTODECODE-FR/T2DECODE/main/assets/separator.svg" width="100%" height="4">

## Ce qu'un relais voit, et ce qu'il ne peut pas faire

- Il ne transporte **que du contenu signé par TUTODECODE** : jamais « tout Internet ». Faire tourner un relais ne fait courir aucun des risques d'un relais de sortie Tor.
- Il ne peut **rien modifier** : chaque site, cours et document est signé par la clé de TUTODECODE et vérifié par l'application de chaque membre.
- Au milieu d'un circuit, il ne voit **ni qui est le membre ni ce qu'il demande** : seulement des cellules chiffrées de taille fixe.
- **Les adresses IP** : les membres entrent par Cloudflare, qui voit leur IP et absorbe les attaques par saturation (DDoS). Le relais ne lit pas l'IP que Cloudflare lui transmet et ne garde rien qui identifie un membre ; les bénévoles ne voient jamais l'IP d'un membre. Un tricheur est banni par sa **clé** (32 octets), dont chaque nouvel exemplaire coûte un calcul, jamais par une empreinte de son appareil.
- **Bénévole porte d'entrée (rare)** : avant de vérifier son adresse, le relais exige une note dans l'annuaire DNS de son nom (`_t2c-relay.<nom>` TXT `k=<clé>`). Seul le propriétaire du nom peut l'écrire : personne ne peut envoyer le relais frapper chez un inconnu.

Détail complet du modèle de menaces : **[SECURITY.md](SECURITY.md)**.

<img src="https://raw.githubusercontent.com/TUTODECODE-FR/T2DECODE/main/assets/separator.svg" width="100%" height="4">

## Compiler

Le protocole est dans le dépôt du client, à cloner **à côté** de celui-ci :

```bash
git clone https://github.com/TUTODECODE-FR/T2C-Phantom.git
git clone https://github.com/TUTODECODE-FR/T2C-Phantom-relay.git
cd T2C-Phantom-relay && go build ./cmd/t2c-relay
```

Pour faire tourner un relais et soutenir le réseau : voir **`infra/RELAIS-FEDERE.md`**.

<img src="https://raw.githubusercontent.com/TUTODECODE-FR/T2DECODE/main/assets/separator.svg" width="100%" height="4">

## Tests &amp; sécurité

À chaque commit, les workflows publics (onglet **[Actions](https://github.com/TUTODECODE-FR/T2C-Phantom-relay/actions)**) lancent : compilation et tests (**ci**), analyse de sécurité (**codeql**), fuzzing du protocole (**fuzz**) et scanners agrégés (**securite**). Avant chaque publication, un banc local monte un réseau complet et **attaque** le relais (voir [SECURITY.md](SECURITY.md)).

<img src="https://raw.githubusercontent.com/TUTODECODE-FR/T2DECODE/main/assets/separator.svg" width="100%" height="4">

## Licence

GNU AGPL v3 — voir [LICENSE](LICENSE).

---

<div align="center">
<sub>
&copy; 2026 Association TUTODECODE &middot; loi 1901 &middot; SIREN 102 763 133 &middot; RNA W134011896 &middot; Saint-Victoret (13)<br>
Fondée et présidée par Maxime MARTIN CIVET &middot; <a href="https://tutodecode.org">tutodecode.org</a> &middot; <a href="https://github.com/TUTODECODE-FR">GitHub</a><br>
<strong>Apprendre. Construire. Comprendre.</strong>
</sub>
</div>

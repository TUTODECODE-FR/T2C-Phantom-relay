<div align="center">

<a href="https://tutodecode.org"><img src="https://raw.githubusercontent.com/TUTODECODE-FR/T2DECODE/main/assets/TDC.png" width="112" height="112" alt="T2C Phantom relay"></a>

<h1>TUTODECODE / T2C Phantom relay</h1>

<p><strong>Apprendre. Construire. Comprendre.</strong></p>

<p>Relais du réseau de pairs pseudonymes de TUTODECODE : sites signés, bénévoles audités. Réseau en test (préversions publiques).</p>

<p>
<a href="LICENSE"><img src="https://img.shields.io/github/license/TUTODECODE-FR/T2C-Phantom-relay?style=flat-square&labelColor=000000&color=F5EBDA&label=licence" alt="Licence"></a>
<a href="https://github.com/TUTODECODE-FR/T2C-Phantom-relay/actions"><img src="https://img.shields.io/github/actions/workflow/status/TUTODECODE-FR/T2C-Phantom-relay/ci.yml?style=flat-square&labelColor=000000&color=F5EBDA&label=CI" alt="CI"></a>
</p>

<p>
<a href="https://tutodecode.org">tutodecode.org</a> ·
<a href="https://tutodecode.org/projets/t2c-phantom/">Page du projet</a> ·
<a href="https://github.com/TUTODECODE-FR/T2C-Phantom">Client T2C Phantom</a>
</p>

</div>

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

Licence : GNU AGPL v3, voir [LICENSE](LICENSE).

---

<div align="center">
<sub>
© 2026 Association TUTODECODE · loi 1901 · SIREN 102 763 133 · RNA W134011896 · Saint-Victoret (13)<br>
Fondée et présidée par Maxime MARTIN CIVET · <a href="https://tutodecode.org">tutodecode.org</a> · <a href="https://github.com/TUTODECODE-FR">GitHub</a><br>
<strong>Apprendre. Construire. Comprendre.</strong>
</sub>
</div>

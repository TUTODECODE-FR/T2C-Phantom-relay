# Politique de sécurité — T2C Phantom relay

Le relais fait partie du réseau **T2C Phantom**. Le **modèle de menaces complet**, le tableau « qui voit quoi », les protections et les vérifications avant publication sont décrits une seule fois, dans le dépôt du client :

👉 **[T2C-Phantom/SECURITY.md](https://github.com/TUTODECODE-FR/T2C-Phantom/blob/main/SECURITY.md)**

## Ce que garantit le relais

- Il ne transporte **que du contenu signé par TUTODECODE** — jamais « tout Internet » (aucun risque de relais de sortie Tor).
- Il ne peut **rien modifier** : tout est signé par la clé de l'association et vérifié par le client.
- Au milieu d'un circuit, il ne voit **ni l'identité du membre ni ce qu'il demande** (cellules chiffrées de taille fixe).
- Il ne détient **aucun secret de l'origine** : chaque requête vers l'origine est signée par sa propre clé, horodatée et non rejouable.

## Divulgation responsable

N'ouvrez **pas** d'issue publique pour une vulnérabilité critique (désanonymisation, exécution de code, élévation de privilèges). Utilisez un canal privé :

- Avis de sécurité privé GitHub (**Security Advisories**) ;
- e-mail : `contact@tutodecode.org`.

Merci d'indiquer la version ou le commit, les étapes de reproduction (preuve de concept) et l'impact. Réponse sous 72 h, tri sous 7 jours ouvrés.

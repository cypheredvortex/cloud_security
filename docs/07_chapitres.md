## Introduction générale
Les organisations déplacent leurs applications vers le Cloud, ce qui élargit leur surface d'attaque : identités compromises, stockage exposé, clés divulguées, conteneurs vulnérables, minage et exfiltration. Les ressources étant éphémères et pilotées par API, la défense repose sur la collecte et l'analyse continues des journaux. Ce rapport présente la conception et la réalisation d'une plateforme de supervision et de détection sur AWS. Il suit la démarche du projet : cadrage, état de l'art, conception, réalisation, validation, puis limites et perspectives.

## Réalisation
### Infrastructure as Code
Terraform décrit le réseau, les trois rôles de machines (manager, cible, serveur de tickets optionnel), le stockage, la base DynamoDB, les identités, la journalisation et l'alerte budgétaire. Les objets volontairement vulnérables ne sont créés que si `enable_vulnerable` vaut vrai. Ansible installe Wazuh, l'agent, Falco, Suricata, k3s, Prometheus et Grafana.

### Collecte
Le manager lit les journaux CloudTrail et Flow Logs dans S3. L'agent de la cible remonte les journaux système, les événements Falco et les alertes Suricata.

### Détection
Les règles CloudTrail sont définies une seule fois dans `detection/rules.py`, puis générées au format Wazuh et Sigma avec leur documentation. Six corrélations repèrent les rafales. Un détecteur ajoute trois anomalies : pays inhabituel, déplacement impossible et identifiants d'instance utilisés à l'extérieur. Un script Isolation Forest fournit une analyse complémentaire hors ligne.

### Réponse
Pour chaque alerte de niveau 10 ou plus, `custom-soar` enrichit l'adresse IP, crée un ticket, notifie et propose une action de confinement. Le mode simulation est actif par défaut et les comptes d'administration sont protégés.

### Difficultés rencontrées
_[À compléter avec vos observations réelles pendant le déploiement.]_

## Tests et résultats
_[Coller ici le rapport de tests après exécution.]_

## Limites et perspectives
Latence de livraison de CloudTrail ; dépendance à un service de géolocalisation approximatif ; seuils à régler ; un seul compte et un seul nœud ; MISP, Zeek, Shuffle et Cortex non intégrés. Perspectives : EventBridge, multi-comptes, profils comportementaux par identité.

## Conclusion
_[À rédiger après les tests : réponse à la problématique, résultats chiffrés, apports personnels.]_

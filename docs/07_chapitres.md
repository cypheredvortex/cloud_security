## Introduction générale
Les organisations déplacent leurs applications vers le Cloud, ce qui élargit leur surface d'attaque : identités compromises, stockage exposé, clés divulguées, conteneurs vulnérables, minage et exfiltration. Les ressources étant éphémères et pilotées par API, la défense repose sur la collecte et l'analyse continues des journaux. Ce rapport présente la conception et la réalisation d'une plateforme de supervision et de détection sur AWS. Il suit la démarche du projet : cadrage, état de l'art, conception, réalisation, validation, puis limites et perspectives.

## Réalisation
### Infrastructure as Code
Terraform décrit le réseau, les trois rôles de machines (manager, cible, serveur de tickets optionnel), le stockage, la base DynamoDB, les identités, la journalisation et l'alerte budgétaire. Les objets volontairement vulnérables ne sont créés que si `enable_vulnerable` vaut vrai. Ansible installe Wazuh, l'agent, Falco, Suricata, k3s, Prometheus et Grafana.

### Collecte
Le manager lit CloudTrail et VPC Flow Logs dans des buckets S3 distincts. CloudTrail couvre les événements de gestion, les événements objet du bucket de données et les événements de la table DynamoDB. L'agent de la cible remonte les journaux de k3s, les événements Falco et les événements Suricata en plus de la télémétrie système.

### Détection
Les règles CloudTrail sont définies une seule fois dans `detection/rules.py`, puis générées au format Wazuh et Sigma avec leur documentation. Six corrélations repèrent les rafales. Un détecteur ajoute trois anomalies : pays inhabituel, déplacement impossible et identifiants d'instance utilisés à l'extérieur. Un script Isolation Forest fournit une analyse complémentaire hors ligne.

### Réponse
Pour chaque alerte PFA de niveau 10 ou plus, `custom-soar` crée un ticket, contacte les services de notification et de renseignement configurés et évalue le confinement. Le mode simulation est actif par défaut. L'exécution dépend d'une politique IAM optionnelle et de la liste des ressources du laboratoire.

### Console de soutenance
Le navigateur pilote des rejeux synthétiques et présente leur journal, les alertes, les tickets, la réponse et les mesures. Le serveur Python réutilise les définitions des règles CloudTrail et le planificateur SOAR. Les trois playbooks modifient l’état de ressources fictives conservées dans SQLite. Le coût de service de ce parcours est nul.

### Difficultés rencontrées
La validation dans Wazuh a révélé que la règle parente limitée à la liste AWS intégrée ignorait certaines opérations S3 et d'inventaire. Les règles du projet acceptent désormais les événements CloudTrail en amont de ce filtre. La livraison VPC Flow Logs dispose de son propre bucket.

## Tests et résultats
Le rapport ci-dessous présente les résultats locaux et le protocole de mesure à exécuter dans le compte AWS du laboratoire.

## Limites et perspectives
Latence de livraison de CloudTrail ; dépendance à un service de géolocalisation approximatif ; seuils à régler ; un seul compte et un seul nœud ; MISP, Zeek, Shuffle et Cortex non intégrés. Perspectives : EventBridge, multi-comptes, profils comportementaux par identité.

## Conclusion
L’architecture relie des sources AWS et Linux à une bibliothèque de 35 règles et quatre playbooks. Le rejeu local valide des chemins de détection, dont une corrélation S3. La console permet de démontrer trois playbooks dans le navigateur. La recette AWS reste nécessaire pour mesurer les délais réels, les faux positifs et l’effet du confinement sur des ressources cloud.

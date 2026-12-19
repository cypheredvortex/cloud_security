# Dossier d'architecture

## Démonstration locale à coût zéro

```mermaid
flowchart LR
  U[Navigateur] -->|Scénario prédéfini| C[Collecte de journaux synthétiques]
  C --> D[23 règles CloudTrail et 6 corrélations]
  D --> R[Planificateur de réponse SOAR]
  R --> S[(SQLite sur la machine de démonstration)]
  S -->|Journaux, alertes, tickets, états et mesures| U
```

Un serveur HTTP Python écoute sur la boucle locale. SQLite stocke les événements, alertes, tickets, notifications et ressources fictives associés au rejeu. Chaque étape est exécutée et enregistrée dans une transaction distincte. Les corrélations utilisent l’heure des événements et la même adresse source. Les définitions CloudTrail, le détecteur comportemental et le planificateur de réponse sont partagés avec le code Wazuh. Un catalogue synthétique local illustre l’enrichissement. Le contrôle Wazuh optionnel déclenche un flux distinct dans Docker et lit ses preuves dans l’indexeur. Les deux parcours utilisent des signaux synthétiques et ne consomment aucune API cloud.

## Architecture AWS de référence

## Schéma réseau
```mermaid
flowchart TB
  A[Analyste<br/>IP admin /32]
  subgraph VPC["VPC 10.20.0.0/16 — sous-réseau public 10.20.1.0/24"]
    M["pfa-manager (c6i.xlarge)<br/>Wazuh, Prometheus, Grafana"]
    T["pfa-target (t3.small)<br/>k3s, Falco, Suricata, agent"]
    S["pfa-soar (t3.xlarge, optionnel)<br/>TheHive"]
  end
  A -->|22, 443, 3000| M
  A -->|22| T
  A -->|22, 443| S
  T -->|1514-1515| M
  M -->|9100| T
  M -->|443| S
  CT[CloudTrail] --> B[(S3 logs)]
  FL[VPC Flow Logs] --> F[(S3 Flow Logs)]
  B -->|module aws-s3| M
  F -->|module aws-s3| M
  M -->|boto3| API[API AWS]
  M --> TG[Telegram]
  M --> TI[AbuseIPDB, OTX]
```

## Chaîne de traitement
```mermaid
sequenceDiagram
  participant X as Attaque
  participant L as CloudTrail et S3
  participant W as Wazuh
  participant R as custom-soar
  X->>L: appel API
  L->>W: collecte (toutes les 2 min)
  W->>W: règles et corrélation
  W->>R: alerte PFA
  R->>R: anomalie, enrichissement, ticket
  R-->>X: confinement (si activé)
```

## Les cinq couches
| Couche | Composants |
|---|---|
| Supervisée | 2 à 3 EC2, k3s, S3, DynamoDB, IAM, VPC |
| Collecte | CloudTrail multi-région (gestion, objets du bucket du laboratoire et données de la table DynamoDB), VPC Flow Logs, agent Wazuh, journal k3s, Falco, Suricata |
| Stockage | Wazuh indexer (OpenSearch) ; S3 avec expiration à 30 jours |
| Analyse | Règles Wazuh et Sigma, corrélation, détecteur comportemental, Isolation Forest, AbuseIPDB, OTX |
| Alerte et réponse | Dashboards Wazuh, Grafana, tickets, TheHive, Telegram, boto3 |

## Décisions et justifications
| Choix | Justification | Contrepartie |
|---|---|---|
| AWS | Traçabilité CloudTrail, émulation d'attaques mature | Coût |
| Wazuh mono-nœud | Simplicité | Pas de haute disponibilité |
| Script d'intégration plutôt que Shuffle | Léger et testable | Pas d'éditeur visuel |
| Ticket local et TheHive optionnel | La chaîne fonctionne sans troisième VM | Deux modes à connaître |
| Rôle d'instance, IMDSv2 | Aucune clé sur le serveur | — |

Le manager utilise 4 vCPU, 8 Gio de mémoire et 50 Gio de disque pour le déploiement Wazuh mono-nœud. [Dimensionnement Wazuh](https://documentation.wazuh.com/current/quickstart.html)

## Sécurité de la plateforme
Les accès administratifs sont limités à un IPv4 /32. Les disques sont chiffrés. Le rôle de collecte lit les deux buckets de journaux. Une politique de confinement optionnelle limite les écritures au trail, aux buckets et à l'identité déclarés et à l'instance cible. Le budget signale les coûts. L'état Terraform est local et les composants Wazuh installent des certificats propres au laboratoire.

Les buckets de logs expirent après 30 jours. Le tableau d'inventaire affiche les événements indexés en tant qu'alertes, dont la règle de télémétrie CloudTrail 100100. Sur le nœud de 50 Gio, mesurer le volume journalier et la taille des index avant de fixer une politique ISM. La recette vérifie ensuite cette politique sur l'indexeur et la rotation locale des journaux.

La séparation des buckets évite qu'une politique appliquée par la livraison VPC Flow Logs écrase celle de CloudTrail. [Documentation AWS sur la livraison S3 de VPC Flow Logs](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html)

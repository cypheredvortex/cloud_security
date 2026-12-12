# Dossier d'architecture

## Schéma réseau
```mermaid
flowchart TB
  A[Analyste<br/>IP admin /32]
  subgraph VPC["VPC 10.20.0.0/16 — sous-réseau public 10.20.1.0/24"]
    M["pfa-manager (t3.large)<br/>Wazuh, Prometheus, Grafana"]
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
  FL[VPC Flow Logs] --> B
  B -->|module aws-s3| M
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
| Collecte | CloudTrail multi-région (gestion, et données du bucket surveillé), VPC Flow Logs, agent Wazuh, Falco, Suricata |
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

## Sécurité de la plateforme
Entrées limitées à l'IP d'administration ; disques chiffrés ; secrets hors Git. Limites : IP publiques, permissions de réponse larges, état Terraform local, certificats auto-signés.

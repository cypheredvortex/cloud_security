# Dossier d'architecture

```mermaid
flowchart LR
  subgraph AWS
    API[IAM / S3 / EC2 / DynamoDB] --> CT[CloudTrail]
    VPC[VPC] --> FL[Flow Logs]
    CT --> S3[(Bucket de logs)]
    FL --> S3
    T[VM cible : k3s + Falco + agent] --> M
    S3 --> M[Wazuh manager + indexer + dashboard]
    M --> R[custom-soar]
    R -->|confinement| API
    R -->|isolation| T
  end
  R --> TG[Telegram]
  R -.-> TH[TheHive]
  A[Analyste] -->|HTTPS, IP restreinte| M
```

## Les cinq couches
| Couche | Composants |
|---|---|
| Supervisée | VPC 10.20.0.0/16, 2 EC2, k3s, S3, DynamoDB, IAM |
| Collecte | CloudTrail multi-région, VPC Flow Logs, agent Wazuh, Falco |
| Stockage | Wazuh indexer (OpenSearch) ; S3 avec expiration à 30 jours |
| Analyse | Règles Wazuh/Sigma, corrélation, AbuseIPDB |
| Réponse | Dashboard Wazuh, Telegram, TheHive (optionnel), scripts boto3 |

## Décisions
- **Un seul nœud Wazuh** : suffisant pour un laboratoire ; pas de haute disponibilité.
- **Rôle d'instance** plutôt que clés AWS sur le serveur ; IMDSv2 obligatoire.
- **Script d'intégration** plutôt que Shuffle : moins de mémoire, logique testable.
- **Aucune clé d'accès dans Terraform** : elle apparaîtrait dans l'état.

## Limites de sécurité assumées
VM avec IP publique (entrées limitées à l'IP d'administration) ; permissions de réponse larges sur S3, EC2 et IAM, à restreindre par condition de tag en production ; état Terraform local.

## Réseau
Les VPC Flow Logs sont collectés et consultables ; aucune règle personnalisée ne les exploite dans cette version.

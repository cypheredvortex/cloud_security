# Rapport de validation de la détection

## Résultats locaux

Les neuf tests Python vérifient la sélection des alertes, les cibles autorisées et la géolocalisation avec des données fournies. Chacun des quatre playbooks crée un ticket et journalise l’action prévue en mode simulation. Les appels de confinement sont testés avec un client AWS simulé. Le moteur Wazuh 4.14.5 a traité 49 événements synthétiques dans un conteneur isolé du réseau.

| Signal journalisé | Technique ATT&CK | Résultat observé |
|---|---|---|
| Arrêt d'un trail | T1685.002 | Règle 100104 |
| Attachement d'une politique administrateur | T1098.003 | Règle 100109 |
| Énumération IAM et ressources | T1580 | Événement unitaire 100115 |
| Accès aux objets du bucket du laboratoire | T1530 | Règle unitaire 100120 et corrélation 100205 au 20e événement |
| Processus de minage signalé par Falco | T1496.001 | Règle 100302 |
| Accès hôte signalé par Falco | T1611 | Règle 100303 |
| Déplacement impossible | T1078.004 | Règle 100402 |
| Lecture d'un autre bucket, lecture DynamoDB | — | Télémétrie 100100, hors file de réponse |

Les horodatages de ces entrées synthétiques ne mesurent pas le transport CloudTrail, l'ingestion, la latence de la plateforme ou le taux de faux positifs.

## Protocole de recette AWS

1. Identifier le compte du laboratoire, la version des composants, la région et les sources effectivement visibles dans Wazuh. Vérifier les métriques Prometheus dans Grafana.
2. Pour chaque essai autorisé, relever le début UTC, la technique, l'identité ou l'agent et l'identifiant d'événement si disponible. Conserver une fenêtre de 20 minutes par essai et documenter les résultats tardifs.
3. Exporter les alertes Wazuh. Confirmer le rapprochement via `eventID` ou l'identifiant de l'alerte après inspection. Prévoir une fenêtre d'activité normale avec des horodatages distincts. Qualifier chaque alerte PFA de niveau 10 ou plus comme vrai ou faux positif.
4. Pour PB1 à PB4, relever l'heure d'alerte, le ticket, l'heure et le résultat de la réponse. Dans un déploiement disposant des droits de confinement, confirmer l'état réel de la ressource après l'action et après la reprise.

Le CSV de scénarios contient `scenario,technique,start_utc,expected_rule,event_id,alert_id,agent_name`. Les quatre premières colonnes sont obligatoires. Le CSV de qualification contient `alert_id,verdict`, avec le verdict `tp` ou `fp`.

```bash
python attacks/measure.py results.csv alerts.json \
  --baseline-start 2026-12-01T09:00:00Z --baseline-end 2026-12-01T11:00:00Z \
  --baseline-labels qualification.csv
```

Une correspondance par règle et fenêtre seule reste à qualifier. Le taux publié porte sur les détections confirmées. Le taux de faux positifs par jour nécessite la qualification de toutes les alertes observées durant la période normale.

## Mesures à relever

| Scénario | Technique | Alerte attendue | Résultat AWS | Délai |
|---|---|---|---|---|
| Utilisation d'identifiants d'instance hors de leur origine habituelle | T1552.005 | 100403 | À mesurer | — |
| Énumération répétée | T1580 | 100202 | À mesurer | — |
| Collecte d'objets S3 | T1530 | 100205 | À mesurer | — |
| Signal Falco de cryptominage | T1496.001 | 100302 | À mesurer | — |
| Signal Falco d'accès hôte | T1611 | 100303 | À mesurer | — |
| Échecs SSH répétés | T1110.001 | 100301 | À mesurer | — |
| Altération de la journalisation | T1685.002 | 100104 | À mesurer | — |

Éléments à annexer à la recette finale. Export horodaté, tableau de délais, activité normale qualifiée, et preuves de notification, de ticket et de confinement pour les playbooks retenus.

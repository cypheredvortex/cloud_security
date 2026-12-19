# Rapport de validation de la détection

## Recette de la console à coût zéro

Suite complète sur une base SQLite vierge, vérifiée dans Microsoft Edge le 19 décembre 2026.

| Scénario | Journaux | Règle observée | Réponse locale |
|---|---:|---|---|
| Privilèges IAM | 1 | 100109 · T1098.003 | Ticket, notification dans la console, clé inactive (PB1) |
| Bucket exposé | 1 | 100121 · T1530 | Ticket, notification, blocage public (PB2) |
| Journalisation interrompue | 1 | 100104 · T1685.002 | Ticket, notification, journalisation rétablie (PB3) |
| Lectures S3 groupées | 20 | 100205 · T1530 sur le 20e journal | Ticket, notification, clé inactive (PB1) |
| Activité de référence autorisée | 4 | 100111 sur un changement de politique S3 autorisé | Ticket de triage, aucune action de confinement |

Résultat observé sur les entrées fournies. Quatre détections attendues sur quatre essais et un faux positif sur quatre événements autorisés. Le délai affiché est la durée moyenne entre la réception locale et la détection. L’échantillon synthétique valide les parcours du prototype et ne permet pas d’estimer les performances sur du trafic cloud réel. Le test navigateur a aussi confirmé le filtrage ATT&CK, le lien journal–alerte–ticket, l’export JSON, la vérification manuelle d’un ticket et sa persistance après rechargement.

## Résultats locaux

Les neuf tests Python vérifient la sélection des alertes, les cibles autorisées et la géolocalisation avec des données fournies. Chacun des quatre playbooks crée un ticket et journalise l’action prévue en mode simulation. Les appels de confinement sont testés avec un client AWS simulé. Le moteur Wazuh 4.14.5 a traité 49 événements synthétiques dans un conteneur isolé du réseau.

Dans la pile Wazuh locale complète le 19 décembre 2026, les règles `100104`, `100109` et `100121` ont produit des alertes indexées. Le contrôle a relié chaque identifiant d’alerte à un ticket local et à son action SOAR consignée en mode simulation. Ce test exerce le collecteur, le manager, l’indexeur et l’intégration de réponse sans compte cloud.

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

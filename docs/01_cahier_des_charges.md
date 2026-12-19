# Cahier des charges

## Contexte
La migration vers le Cloud élargit la surface d'attaque (identités IAM, stockage public, clés exposées, conteneurs, cryptominage, exfiltration). Les ressources éphémères imposent une supervision centrée sur les journaux et les API.

## Problématique
Comment concevoir et déployer une plateforme capable de superviser une infrastructure Cloud, de détecter les menaces en quasi temps réel et de faciliter la réponse aux incidents ?

## Exigences fonctionnelles
| ID | Exigence | Critère d'acceptation |
|---|---|---|
| F1 | Collecter CloudTrail, VPC Flow Logs, journaux système et runtime | Chaque source visible dans le dashboard |
| F2 | Au moins 15 règles mappées ATT&CK | 35 règles documentées |
| F3 | Corréler des événements répétés | 6 règles de corrélation |
| F4 | Alerter les événements de niveau ≥ 10 | Ticket créé et notification Telegram reçue |
| F5 | Automatiser le confinement | 4 actions, mode simulation par défaut |
| F6 | Valider par des attaques contrôlées | Tableau de résultats mesurés |

## Exigences non fonctionnelles
Infrastructure reproductible par code, accès d'administration restreint à une IP, moindre privilège, données fictives et secrets hors Git. La soutenance impose une dépense de 0. Le déploiement AWS de référence nécessite une vérification distincte du budget et des ressources autorisées.

## Périmètre
Inclus : AWS (VPC, EC2, S3, DynamoDB, IAM, CloudTrail), un nœud k3s, Wazuh, Falco.
Également inclus : Suricata, Prometheus et Grafana, détection comportementale, Isolation Forest, TheHive (optionnel).
Hors périmètre : haute disponibilité, multi-comptes, Azure/GCP, MISP, Zeek, Shuffle, Cortex.

## Choix de la plateforme Cloud
AWS : CloudTrail offre une traçabilité détaillée des appels API, et des outils d'émulation d'attaque matures existent (Stratus Red Team, CloudGoat). Proxmox éviterait le coût mais n'offre pas de plan de contrôle IAM comparable.

La soutenance utilise un laboratoire local sur Python et SQLite pour démontrer les règles CloudTrail, la corrélation, les tickets et trois playbooks sans compte cloud. Pour une recette AWS distincte, l’équipe vérifie le plan AWS, les crédits et l’éligibilité des ressources EC2, EBS, S3 et VPC Flow Logs avant tout déploiement. Elle consigne la validation du cahier des charges et les points hebdomadaires avec l’encadrant. [Options sans dépense personnelle](10_remise.md#accès-aws-sans-dépense-personnelle)

## Planning
| Phase | Semaines | Jalon |
|---|---|---|
| 0 Cadrage | 1-2 | Cahier des charges, état de l'art |
| 1 Infrastructure | 3-4 | terraform apply reproductible |
| 2 Collecte | 5-6 | Journaux centralisés |
| 3 Détection | 7-9 | Règles testées |
| 4 Attaques | 10-11 | Résultats mesurés |
| 5 Réponse | 12-13 | Démonstration de bout en bout |
| 6 Finalisation | 14 | Rapport, soutenance |

## Risques
| Risque | Parade |
|---|---|
| Dépassement de budget | Alerte budget, destroy après séance |
| Latence CloudTrail | La mesurer et l'annoncer comme limite |
| Faux positifs | Phase d'observation avant d'activer le confinement |
| Confinement d'un compte légitime | Mode simulation, liste d'utilisateurs protégés |

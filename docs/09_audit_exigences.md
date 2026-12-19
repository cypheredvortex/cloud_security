# Audit des exigences du PFA

## Recette de livraison à coût zéro, 19 décembre 2026

| Livrable du sujet | Preuve disponible à coût zéro | Recette encore ouverte |
|---|---|---|
| 1. Cadrage et état de l’art | [Cahier des charges](01_cahier_des_charges.md) et [état de l’art](02_etat_de_l_art.md) | Validation et suivi avec l’encadrant |
| 2. Architecture | [Schémas et choix des deux environnements](03_architecture.md) | Validation du périmètre par l’encadrant |
| 3. Infrastructure par code | Pile SIEM locale déployée avec Compose. Terraform validé et Ansible fourni pour l’infrastructure AWS | Déployer une infrastructure IaaS cible complète. Cela peut se faire gratuitement avec un cloud privé si le matériel et l’accès sont disponibles |
| 4. Collecte, détection et dashboards | Six parcours de démonstration avec étapes et preuves persistées. Le bouton Wazuh vérifie trois alertes indexées et trois tickets du SIEM local | Vérifier l’ingestion native, les agents et les métriques de toutes les sources du laboratoire cible. Mesurer le volume et valider la rétention de ses index |
| 5. Au moins 15 règles ATT&CK | 35 règles documentées. La console présente 23 règles CloudTrail, 6 corrélations et 3 règles comportementales. Le déplacement impossible est testé avec un catalogue d’indicateurs de démonstration hors ligne | Vérifier les seuils en charge et qualifier l’enrichissement auprès d’un fournisseur ou d’un catalogue réel |
| 6. Rapport de tests | Six scénarios synthétiques, mesures, classification du faux positif, exports JSON et CSV. [Rapport de tests](06_rapport_de_tests.md) | La recette synthétique ne couvre ni une campagne d’attaques exécutées, ni le taux de faux positifs sur trafic réel |
| 7. Au moins trois playbooks | PB1, PB2 et PB3 avec notification enregistrée, ticket et opération témoin avant et après dans la console. Wazuh confirme trois réponses en simulation | Vérifier les notifications externes et le confinement de ressources d’un cloud cible |
| 8. Rapport, présentation et démonstration | Rapport final, présentation, [parcours dans le navigateur](08_guide_demo.md) et [vidéo de secours](../output/demo/demo-console-gratuite.mp4) | Soutenance et validation pédagogique |

Le dépôt peut être présenté comme un prototype de supervision locale reproductible et démontrable. La conformité intégrale au sujet dépend encore d’une recette IaaS avec toutes les sources et de la validation pédagogique. Ces écarts ne se résument pas à un coût de service. [Matrice Cloud MITRE ATT&CK](https://attack.mitre.org/matrices/enterprise/cloud/)

Audit du dépôt `pfa-cloud-detection`, le 13 décembre 2026, à partir du sujet CIR 2026–2027 de Pr. Hatim Jaadouni. Les résultats s'appuient sur l'inspection du code, des tests locaux et un replay dans le moteur Wazuh 4.14.5.

| Livrable du sujet | État après corrections | Preuve ou recette restante |
|---|---|---|
| 1. Cahier des charges et état de l'art | Documents présents. Le cadrage couvre le périmètre, les outils et les jalons | Validation du cahier des charges et points hebdomadaires à consigner par l'équipe |
| 2. Dossier d'architecture | Diagrammes et choix AWS/Wazuh documentés, séparation des deux chaînes S3 ajoutée | [Architecture](03_architecture.md) |
| 3. Infrastructure par code | Terraform validé, trois playbooks Ansible vérifiés syntaxiquement, versions des fournisseurs verrouillées | Le plan AWS puis le déploiement et la destruction restent à vérifier dans le compte du laboratoire |
| 4. Supervision opérationnelle | CloudTrail, VPC Flow Logs, données S3/DynamoDB et agent configurés. Configuration du manager vérifiée dans Wazuh 4.14.5. Dashboards d'alertes et Grafana fournis | Vérifier chaque source, l'indexation, l'import Wazuh, les métriques et la rétention sur le déploiement |
| 5. Au moins 15 règles documentées et mappées | 35 règles avec identifiants ATT&CK. 49 entrées synthétiques rejouées avec les résultats attendus | [Bibliothèque](04_bibliotheque_regles.md) et [matrice ATT&CK](05_matrice_attack.md). Les seuils et sources restent à valider en conditions réelles |
| 6. Rapport de tests d'attaque | Rapport de validation locale, plan de recette et calcul des détections confirmées, délais et faux positifs | Les alertes et mesures de la recette AWS restent à collecter |
| 7. Trois playbooks de réponse minimum | Quatre playbooks documentés. Pour chacun, le test d’intégration confirme le ticket et l’audit en simulation. Les quatre appels sont testés avec un client AWS simulé | Vérifier Telegram ou TheHive si configuré et observer les effets des actions sur le laboratoire |
| 8. Rapport final, présentation et démonstration | Rapport régénéré, présentation HTML autonome et guide de soutenance | Compléter les noms, les résultats de la recette et la vidéo de secours, puis effectuer la démonstration |

## Constats techniques

- **Collecte AWS.** CloudTrail et les flux VPC partageaient un bucket. AWS peut remplacer la politique du bucket lors de l'activation des flux. Le déploiement utilise désormais deux buckets, inclut les événements DynamoDB et remet les sorties nécessaires à Ansible. [Documentation AWS](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html)
- **Détection.** Certaines opérations, dont `GetObject`, ne franchissaient pas le filtre intégré 80202. Le replay a confirmé le passage en 100120 après correction, puis en 100205 sur le vingtième événement de la même adresse. La règle 100100 fournit un flux de télémétrie distinct des 35 règles de menace. [Règles intégrées Wazuh 4.14](https://github.com/wazuh/wazuh/blob/v4.14.0/ruleset/rules/0350-amazon_rules.xml)
- **Déploiement.** Le manager est dimensionné à 4 vCPU et 8 Gio. L'agent installe la version effectivement déployée sur le manager. Les fichiers du dashboard Wazuh contiennent leur propre référence d'index. [Dimensionnement Wazuh](https://documentation.wazuh.com/current/quickstart.html)
- **Réponse.** Les autorisations AWS d'écriture sont désactivées par défaut et limitées aux ressources déclarées lorsqu'elles sont activées. Les échecs de notification n'empêchent pas la tentative vers l'autre canal configuré. L'état du détecteur est mis à jour sous verrou et le calcul de déplacement utilise l'heure CloudTrail.
- **Mesures.** L'ancien calcul pouvait attribuer une même alerte à plusieurs essais. Le rapport distingue désormais les correspondances confirmées, candidates ou ambiguës et exige une qualification humaine des alertes de la période normale.

## Acceptation en conditions réelles

L'environnement d'audit ne disposait d'aucun identifiant AWS utilisable. La recette doit établir l'arrivée de chaque source, les délais de bout en bout, le taux de détection, les faux positifs et les effets d'au moins trois playbooks. Elle doit aussi vérifier le volume quotidien, la rétention des index Wazuh et la politique de stockage des preuves. L'option sensible du laboratoire reste désactivée par défaut. [Protocole et données à relever](06_rapport_de_tests.md)

## Vérifications du 16 décembre 2026

Terraform 1.14.3 valide la configuration. Ansible confirme la syntaxe de `site.yml`, `monitoring.yml` et `thehive.yml`. Les neuf tests Python passent et les 49 événements synthétiques correspondent aux règles attendues dans Wazuh 4.14.5. L’état de l’art est disponible en cinq pages. La recette AWS et la validation pédagogique restent à compléter. [Dossier de remise](10_remise.md)

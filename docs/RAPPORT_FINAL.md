# Conception d'une plateforme de supervision et de détection des menaces dans le Cloud

Sghiri Achraf · PFA CIR 2026–2027 · Encadrement par Pr. JAADOUNI Hatim

## Introduction générale
Les organisations déplacent leurs applications vers le Cloud, ce qui élargit leur surface d'attaque : identités compromises, stockage exposé, clés divulguées, conteneurs vulnérables, minage et exfiltration. Les ressources étant éphémères et pilotées par API, la défense repose sur la collecte et l'analyse continues des journaux. Ce rapport présente la conception et la réalisation d'une plateforme de supervision et de détection sur AWS. Il suit la démarche du projet : cadrage, état de l'art, conception, réalisation, validation, puis limites et perspectives.



## 1. Cahier des charges
### Contexte
La migration vers le Cloud élargit la surface d'attaque (identités IAM, stockage public, clés exposées, conteneurs, cryptominage, exfiltration). Les ressources éphémères imposent une supervision centrée sur les journaux et les API.

### Problématique
Comment concevoir et déployer une plateforme capable de superviser une infrastructure Cloud, de détecter les menaces en quasi temps réel et de faciliter la réponse aux incidents ?

### Exigences fonctionnelles
| ID | Exigence | Critère d'acceptation |
|---|---|---|
| F1 | Collecter CloudTrail, VPC Flow Logs, journaux système et runtime | Chaque source visible dans le dashboard |
| F2 | Au moins 15 règles mappées ATT&CK | 35 règles documentées |
| F3 | Corréler des événements répétés | 6 règles de corrélation |
| F4 | Alerter les événements de niveau ≥ 10 | Ticket créé et notification Telegram reçue |
| F5 | Automatiser le confinement | 4 actions, mode simulation par défaut |
| F6 | Valider par des attaques contrôlées | Tableau de résultats mesurés |

### Exigences non fonctionnelles
Infrastructure reproductible par code, accès d'administration restreint à une IP, moindre privilège, données fictives et secrets hors Git. La soutenance impose une dépense de 0. Le déploiement AWS de référence nécessite une vérification distincte du budget et des ressources autorisées.

### Périmètre
Inclus : AWS (VPC, EC2, S3, DynamoDB, IAM, CloudTrail), un nœud k3s, Wazuh, Falco.
Également inclus : Suricata, Prometheus et Grafana, détection comportementale, Isolation Forest, TheHive (optionnel).
Hors périmètre : haute disponibilité, multi-comptes, Azure/GCP, MISP, Zeek, Shuffle, Cortex.

### Choix de la plateforme Cloud
AWS : CloudTrail offre une traçabilité détaillée des appels API, et des outils d'émulation d'attaque matures existent (Stratus Red Team, CloudGoat). Proxmox éviterait le coût mais n'offre pas de plan de contrôle IAM comparable.

La soutenance utilise un laboratoire local sur Python et SQLite pour démontrer les règles CloudTrail, la corrélation, les tickets et trois playbooks sans compte cloud. Pour une recette AWS distincte, l’équipe vérifie le plan AWS, les crédits et l’éligibilité des ressources EC2, EBS, S3 et VPC Flow Logs avant tout déploiement. Elle consigne la validation du cahier des charges et les points hebdomadaires avec l’encadrant. [Options sans dépense personnelle](10_remise.md#accès-aws-sans-dépense-personnelle)

### Planning
| Phase | Semaines | Jalon |
|---|---|---|
| 0 Cadrage | 1-2 | Cahier des charges, état de l'art |
| 1 Infrastructure | 3-4 | terraform apply reproductible |
| 2 Collecte | 5-6 | Journaux centralisés |
| 3 Détection | 7-9 | Règles testées |
| 4 Attaques | 10-11 | Résultats mesurés |
| 5 Réponse | 12-13 | Démonstration de bout en bout |
| 6 Finalisation | 14 | Rapport, soutenance |

### Risques
| Risque | Parade |
|---|---|
| Dépassement de budget | Alerte budget, destroy après séance |
| Latence CloudTrail | La mesurer et l'annoncer comme limite |
| Faux positifs | Phase d'observation avant d'activer le confinement |
| Confinement d'un compte légitime | Mode simulation, liste d'utilisateurs protégés |


## 2. État de l'art
### 1. Introduction
Le Cloud remplace des serveurs stables par des ressources créées et détruites à la demande, pilotées par des API. Le périmètre réseau ne suffit plus à définir la frontière de sécurité : une identité disposant de droits sur l'API peut créer, lire ou détruire des ressources depuis n'importe quel réseau. La supervision doit donc porter sur les identités, la configuration et les charges de travail, autant que sur le trafic. Cet état de l'art présente les modèles de responsabilité, les menaces, les sources de journaux, les familles d'outils, les méthodes de détection et de réponse, puis justifie les choix du projet.

### 2. Modèles de service et responsabilité partagée
Trois modèles de service sont usuels. En **IaaS**, le client gère le système d'exploitation, les applications, les données et la configuration du réseau virtuel. En **PaaS**, le fournisseur gère aussi le système et l'environnement d'exécution. En **SaaS**, le client gère principalement les utilisateurs, les droits et les données.

| Élément | IaaS | PaaS | SaaS |
|---|---|---|---|
| Données et classification | Client | Client | Client |
| Identités et droits | Client | Client | Client |
| Application | Client | Client | Fournisseur |
| Système d'exploitation | Client | Fournisseur | Fournisseur |
| Réseau virtuel | Client | Partagé | Fournisseur |
| Matériel et centres de données | Fournisseur | Fournisseur | Fournisseur |

Le tableau est une simplification : la frontière exacte dépend de chaque service. Deux responsabilités restent toujours au client, les données et les identités. Ce sont les axes prioritaires de la détection.

### 3. Spécificités de sécurité du Cloud
- **Éphémérité.** Une instance ou un conteneur peut disparaître avant toute investigation : les journaux doivent être exportés en continu.
- **Plan de contrôle.** Les actions d'administration sont des appels API. Un attaquant qui obtient une clé agit sans exploiter de vulnérabilité logicielle.
- **Identités non humaines.** Rôles, comptes de service et clés d'application sont nombreux et souvent trop permissifs.
- **Infrastructure as Code.** Une erreur dans un modèle se reproduit à chaque déploiement, mais la revue de code permet aussi de la corriger à la source.
- **Coût.** Le détournement de ressources a un effet financier direct.

### 4. Paysage des menaces
#### 4.1 CSA Top Threats 2026
L'enquête 2026 de la Cloud Security Alliance, menée auprès de plus de 500 professionnels, place en tête la gestion insuffisante des identités et des accès, suivie des attaques assistées par l'IA, des ressources tierces non sécurisées, des interfaces et API non sécurisées, puis des erreurs de configuration et du contrôle des changements (premier en 2024). Figurent ensuite la compromission de systèmes d'IA, les menaces persistantes avancées, l'absence de stratégie de sécurité Cloud, le développement logiciel non sécurisé et l'exposition accidentelle de données. Ce classement mesure la perception des praticiens et non une fréquence d'incidents observée.

#### 4.2 OWASP Cloud-Native Application Security Top 10
Ce classement, publié dans une version préliminaire, vise les applications cloud-native :

| ID | Risque | Couverture dans le projet |
|---|---|---|
| CNAS-1 | Configuration Cloud, conteneur ou orchestration non sécurisée | Règles S3, réseau, Falco ; audit Prowler |
| CNAS-2 | Injections | Non couvert |
| CNAS-3 | Authentification et autorisation inadéquates | Règles IAM |
| CNAS-4 | Failles CI/CD et chaîne d'approvisionnement | Non couvert |
| CNAS-5 | Stockage non sécurisé des secrets | Détection des lectures massives |
| CNAS-6 | Politiques réseau trop permissives | Règle security group |
| CNAS-7 | Composants vulnérables | Partiel (inventaire et vulnérabilités Wazuh) |
| CNAS-8 | Gestion des actifs insuffisante | Tableau d'inventaire |
| CNAS-9 | Quotas de ressources insuffisants | Détection du minage |
| CNAS-10 | Journalisation et supervision insuffisantes | Objet principal du projet |

#### 4.3 Scénarios d'attaque représentatifs
Une chaîne typique commence par la divulgation d'une clé (dépôt public, poste compromis) ou le vol des identifiants temporaires d'une instance. L'attaquant énumère ensuite les utilisateurs, rôles et buckets, élève ses privilèges (nouvelle version de politique, attachement d'une politique d'administration), installe une persistance (utilisateur, clé, rôle de confiance), réduit la visibilité (arrêt de CloudTrail) et agit : exfiltration, partage d'instantanés ou minage. Chaque étape laisse une trace dans les journaux, ce qui permet une détection en profondeur plutôt qu'à un point unique.

### 5. MITRE ATT&CK pour le Cloud
ATT&CK classe les comportements adverses en tactiques (objectifs) et techniques (moyens), avec une matrice Cloud couvrant notamment l'IaaS et le SaaS. La version 19 (avril 2026) a scindé *Defense Evasion* en *Stealth* et *Defense Impairment*. La désactivation des journaux Cloud (auparavant T1562.008) porte désormais l'identifiant T1685.002, et la modification du pare-feu Cloud (T1562.007) l'identifiant T1686.001. Les outils d'émulation et de détection n'ont pas tous migré : la correspondance doit être documentée. ATT&CK est un vocabulaire et non une mesure de sécurité : couvrir une technique par une règle ne signifie pas détecter toutes ses variantes.

### 6. Sources de journaux
| Source | Contenu | Limite |
|---|---|---|
| CloudTrail, événements de gestion | Appels au plan de contrôle | Livraison différée de quelques minutes |
| CloudTrail, événements de données | Accès aux objets S3 | Volume et coût |
| VPC Flow Logs | Métadonnées des flux | Pas de contenu applicatif |
| CloudWatch | Métriques et journaux applicatifs | À configurer |
| GuardDuty | Détections managées | Payant, logique non modifiable |
| Journaux système et agent | Authentifications, processus, intégrité | Exige un agent |
| Runtime conteneur (Falco) | Appels système | Bruit sans réglage |
| Suricata / Zeek | Analyse réseau | Visibilité limitée au point de capture |

La **normalisation** associe à chaque format des champs communs (schéma ECS d'Elastic, ou champs décodés de Wazuh). Elle conditionne la corrélation. La rétention doit arbitrer entre besoin d'investigation et coût ; NIST SP 800-92 traite de la gestion des journaux.

### 7. Familles de solutions
| Famille | Fonction | Exemples | Limite |
|---|---|---|---|
| SIEM | Centralisation, corrélation, recherche | Wazuh, Elastic Security, Splunk | Dépend des règles |
| XDR | Détection et réponse multi-sources intégrées | Offres d'éditeurs | Couplage à l'écosystème |
| CSPM | Évaluation de la configuration | Prowler, ScoutSuite, Cloud Custodian | Vision statique |
| CWPP | Protection des charges de travail | Falco, agents | Ignore le plan de contrôle |
| SOAR | Orchestration de la réponse | Shuffle, n8n | Automatisation risquée si mal réglée |
| Gestion d'incidents | Dossiers, suivi, collaboration | TheHive | Ne détecte pas |

Les offres CNAPP regroupent CSPM, CWPP et d'autres fonctions. Pour un laboratoire, combiner des outils libres permet de comprendre chaque maillon.

### 8. Comparaison des socles de supervision
| Critère | Wazuh | Elastic Security | Loki et Grafana |
|---|---|---|---|
| Collecte AWS | Module intégré | Intégrations Elastic Agent | À construire |
| Agent hôte | Inclus | Elastic Agent | Alloy ou autre collecteur |
| Détection | Règles XML, corrélation | Moteur riche, langage de séquences, ML selon licence | Alertes sur requêtes |
| Ressources | Modérées en mono-nœud | Plus élevées | Faibles |
| Orientation | Sécurité | Recherche et sécurité | Observabilité |
Wazuh est retenu pour son caractère libre, son agent intégré et son déploiement mono-nœud. Ses limites : une corrélation moins expressive qu'un langage de séquences et un format de règles propre.

### 9. Méthodes de détection
**Par signatures et règles.** Explicables et testables, mais aveugles aux comportements non prévus. **Par seuils et corrélation.** Elles repèrent les rafales (énumération, téléchargements, échecs), au prix d'un réglage des seuils. **Comportementales.** Pays inhabituel, *impossible travel*, identifiants d'instance utilisés à l'extérieur ; la géolocalisation est approximative et les VPN créent des faux positifs. **Apprentissage automatique.** L'algorithme *Isolation Forest* isole les points rares par partitionnements aléatoires ; une anomalie statistique n'est pas nécessairement une attaque, et le modèle exige une base d'activité normale.

**Renseignement sur les menaces.** AbuseIPDB fournit un score de réputation d'adresse, OTX des *pulses* d'indicateurs, MISP permet de partager et gérer des événements. Les adresses changent vite : cet enrichissement aide à prioriser, il ne prouve rien.

**Sigma** décrit les règles dans un format YAML indépendant du SIEM. La conversion vers un moteur donné demande de vérifier le mapping des champs.

### 10. Ingénierie de détection et purple teaming
La détection se gère comme du code : hypothèse, règle versionnée, test unitaire, émulation, mesure, réglage. Le *purple teaming* réunit attaque et défense. Stratus Red Team déclenche des techniques AWS et nettoie les ressources créées ; CloudGoat propose des environnements vulnérables ; Pacu sert à l'exploitation AWS ; Atomic Red Team couvre des tests unitaires par technique. Les indicateurs utiles sont le taux de détection, le délai de détection (MTTD), le taux de faux positifs et le délai de réponse (MTTR).

### 11. Réponse à incident et automatisation
NIST SP 800-61 structure la réponse : préparation, détection et analyse, confinement, éradication, reprise, retour d'expérience. La révision 3 (2025) l'aligne sur le Cybersecurity Framework 2.0. Un playbook précise déclencheur, qualification, actions et critères de clôture. L'automatisation convient aux actions réversibles (relancer un trail, désactiver une clé sans la supprimer). Elle exige des garde-fous : mode simulation, comptes protégés, journal des actions. Un attaquant peut chercher à provoquer un confinement abusif.

### 12. Référentiels de configuration
Les CIS Benchmarks (AWS, Kubernetes) donnent des contrôles vérifiables : MFA, absence de clés du compte root, journalisation activée, chiffrement, restriction des accès publics. NIST SP 800-144 traite de la sécurité du Cloud public. Ces contrôles préviennent ; la supervision détecte ce que la prévention n'a pas empêché.

### 13. Positionnement et limites
Le projet associe un SIEM libre, un détecteur runtime, des règles versionnées, une émulation d'attaques et une réponse prudente. Il ne remplace pas une solution de production : un seul compte, un seul nœud, pas de haute disponibilité, latence liée à la livraison de CloudTrail, couverture partielle d'ATT&CK. Les pistes sont la collecte événementielle (EventBridge), le multi-comptes et l'analyse comportementale par identité.

### Références
- Cloud Security Alliance. [Top Threats to Cloud Computing 2026](https://cloudsecurityalliance.org/artifacts/top-threats-to-cloud-computing-2026).
- OWASP. [Cloud-Native Application Security Top 10](https://owasp.org/projects/cloud-native-application-security-top-10).
- MITRE ATT&CK. [Matrice Cloud](https://attack.mitre.org/matrices/enterprise/cloud/) et [notes de la version 19](https://attack.mitre.org/resources/updates/updates-april-2026/).
- NIST. [SP 800-61 Rev. 3, réponse à incident](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [SP 800-92, gestion des journaux](https://csrc.nist.gov/pubs/sp/800/92/final) et [SP 800-144, sécurité du Cloud public](https://csrc.nist.gov/pubs/sp/800/144/final).
- Center for Internet Security. [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks).
- AWS. [Modèle de responsabilité partagée](https://aws.amazon.com/compliance/shared-responsibility-model/) et [guide CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html).
- Documentation de [Wazuh](https://documentation.wazuh.com/), [Falco](https://falco.org/docs/) et [Suricata](https://docs.suricata.io/).
- [SigmaHQ](https://github.com/SigmaHQ/sigma) et [Stratus Red Team](https://stratus-red-team.cloud/).


## 3. Conception
### Démonstration locale à coût zéro

```mermaid
flowchart LR
  U[Navigateur] -->|Scénario prédéfini| C[Collecte de journaux synthétiques]
  C --> D[23 règles CloudTrail et 6 corrélations]
  D --> R[Planificateur de réponse SOAR]
  R --> S[(SQLite sur la machine de démonstration)]
  S -->|Journaux, alertes, tickets, états et mesures| U
```

Un serveur HTTP Python écoute sur la boucle locale. SQLite stocke les événements, alertes, tickets, notifications et ressources fictives associés au rejeu. Chaque étape est exécutée et enregistrée dans une transaction distincte. Les corrélations utilisent l’heure des événements et la même adresse source. Les définitions CloudTrail, le détecteur comportemental et le planificateur de réponse sont partagés avec le code Wazuh. Un catalogue synthétique local illustre l’enrichissement. Le contrôle Wazuh optionnel déclenche un flux distinct dans Docker et lit ses preuves dans l’indexeur. Les deux parcours utilisent des signaux synthétiques et ne consomment aucune API cloud.

### Architecture AWS de référence

### Schéma réseau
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

### Chaîne de traitement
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

### Les cinq couches
| Couche | Composants |
|---|---|
| Supervisée | 2 à 3 EC2, k3s, S3, DynamoDB, IAM, VPC |
| Collecte | CloudTrail multi-région (gestion, objets du bucket du laboratoire et données de la table DynamoDB), VPC Flow Logs, agent Wazuh, journal k3s, Falco, Suricata |
| Stockage | Wazuh indexer (OpenSearch) ; S3 avec expiration à 30 jours |
| Analyse | Règles Wazuh et Sigma, corrélation, détecteur comportemental, Isolation Forest, AbuseIPDB, OTX |
| Alerte et réponse | Dashboards Wazuh, Grafana, tickets, TheHive, Telegram, boto3 |

### Décisions et justifications
| Choix | Justification | Contrepartie |
|---|---|---|
| AWS | Traçabilité CloudTrail, émulation d'attaques mature | Coût |
| Wazuh mono-nœud | Simplicité | Pas de haute disponibilité |
| Script d'intégration plutôt que Shuffle | Léger et testable | Pas d'éditeur visuel |
| Ticket local et TheHive optionnel | La chaîne fonctionne sans troisième VM | Deux modes à connaître |
| Rôle d'instance, IMDSv2 | Aucune clé sur le serveur | — |

Le manager utilise 4 vCPU, 8 Gio de mémoire et 50 Gio de disque pour le déploiement Wazuh mono-nœud. [Dimensionnement Wazuh](https://documentation.wazuh.com/current/quickstart.html)

### Sécurité de la plateforme
Les accès administratifs sont limités à un IPv4 /32. Les disques sont chiffrés. Le rôle de collecte lit les deux buckets de journaux. Une politique de confinement optionnelle limite les écritures au trail, aux buckets et à l'identité déclarés et à l'instance cible. Le budget signale les coûts. L'état Terraform est local et les composants Wazuh installent des certificats propres au laboratoire.

Les buckets de logs expirent après 30 jours. Le tableau d'inventaire affiche les événements indexés en tant qu'alertes, dont la règle de télémétrie CloudTrail 100100. Sur le nœud de 50 Gio, mesurer le volume journalier et la taille des index avant de fixer une politique ISM. La recette vérifie ensuite cette politique sur l'indexeur et la rotation locale des journaux.

La séparation des buckets évite qu'une politique appliquée par la livraison VPC Flow Logs écrase celle de CloudTrail. [Documentation AWS sur la livraison S3 de VPC Flow Logs](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html)


## 4. Réalisation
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



## 5. Tests et résultats
Le rapport ci-dessous présente les résultats locaux et le protocole de mesure à exécuter dans le compte AWS du laboratoire.


### Recette de la console à coût zéro

Suite de référence et scénario comportemental vérifiés dans Microsoft Edge sur une base SQLite vierge le 19 décembre 2026.

| Scénario | Journaux | Règle observée | Réponse locale |
|---|---:|---|---|
| Privilèges IAM | 1 | 100109 · T1098.003 | Ticket, notification dans la console, clé inactive (PB1) |
| Bucket exposé | 1 | 100121 · T1530 | Ticket, notification, blocage public (PB2) |
| Journalisation interrompue | 1 | 100104 · T1685.002 | Ticket, notification, journalisation rétablie (PB3) |
| Lectures S3 groupées | 20 | 100205 · T1530 sur le 20e journal | Ticket, notification, clé inactive (PB1) |
| Activité de référence autorisée | 4 | 100111 sur un changement de politique S3 autorisé | Ticket de triage, aucune action de confinement |
| Déplacement impossible | 2 | 100402 · T1078.004 sur la seconde connexion | Enrichissement par catalogue synthétique local et ticket de triage |

Résultat des six scénarios. 29 journaux, cinq détections attendues sur cinq essais et un faux positif sur quatre événements autorisés. Le délai de la console mesure le traitement local par alerte et exclut les pauses entre les étapes. Le test navigateur a vérifié la reprise après rechargement, les exports JSON et CSV et trois effets locaux. La lecture anonyme et l’authentification de test sont refusées après confinement. Le trail rétabli inscrit un événement témoin. L’échantillon synthétique ne mesure pas les performances sur du trafic cloud réel.

### Résultats locaux

Les neuf tests Python vérifient la sélection des alertes, les cibles autorisées et la géolocalisation avec des données fournies. Chacun des quatre playbooks crée un ticket et journalise l’action prévue en mode simulation. Les appels de confinement sont testés avec un client AWS simulé. Le moteur Wazuh 4.14.5 a traité 49 événements synthétiques dans un conteneur isolé du réseau.

Dans la pile Wazuh locale complète le 19 décembre 2026, le bouton de la console a déclenché les règles `100104`, `100109` et `100121`. Il a vérifié les identifiants de journaux dans les alertes indexées, leur champ ATT&CK, les tickets et les réponses SOAR en simulation. Le délai observé entre injection et réponse allait de 1,53 à 1,77 seconde pour cet essai. Le rapport utilise les identifiants ATT&CK actuels. Wazuh 4.14 utilise les identifiants historiques `T1562.008` pour `T1685.002` et `T1562.007` pour `T1686.001`. [Preuves du SIEM local](../output/demo/verification-wazuh.json)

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

### Protocole de recette AWS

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

### Mesures à relever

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


## 6. Limites et perspectives
Latence de livraison de CloudTrail ; dépendance à un service de géolocalisation approximatif ; seuils à régler ; un seul compte et un seul nœud ; MISP, Zeek, Shuffle et Cortex non intégrés. Perspectives : EventBridge, multi-comptes, profils comportementaux par identité.



## Conclusion
L’architecture relie des sources AWS et Linux à une bibliothèque de 35 règles et quatre playbooks. Le rejeu local valide des chemins de détection, dont une corrélation S3. La console permet de démontrer trois playbooks dans le navigateur. La recette AWS reste nécessaire pour mesurer les délais réels, les faux positifs et l’effet du confinement sur des ressources cloud.


## Annexe A. Couverture ATT&CK
| ID règle | Détection | Technique | Niveau | Faux positifs attendus |
|---|---|---|---|---|
| 100101 | Root account activity | T1078.004 | 12 | Rare legitimate billing or account tasks |
| 100102 | Console login without MFA | T1078.004 | 10 | SSO logins report MFAUsed=No |
| 100103 | Failed console login | T1110.001 | 5 | Mistyped password |
| 100104 | CloudTrail stopped or deleted | T1685.002 | 14 | terraform destroy |
| 100105 | CloudTrail configuration changed | T1685.002 | 10 | Planned IaC change |
| 100106 | VPC Flow Logs deleted | T1685.002 | 12 | terraform destroy |
| 100107 | IAM user created | T1136.003 | 8 | Onboarding |
| 100108 | IAM access key or login profile created | T1098.001 | 10 | Planned key rotation |
| 100109 | AdministratorAccess attached | T1098.003 | 13 | Approved admin provisioning |
| 100110 | IAM role trust policy modified | T1098.003 | 10 | IaC deployment |
| 100111 | S3 bucket policy or ACL changed | T1530 | 10 | IaC deployment |
| 100112 | S3 public access block removed | T1530 | 12 | Static website setup |
| 100113 | Snapshot or AMI permissions modified | T1537 | 12 | Cross-account backup |
| 100114 | Secret or SecureString retrieved | T1555.006 | 6 | Application reading its secrets |
| 100115 | Discovery API call | T1580 | 3 | Normal console browsing; only the correlation alerts |
| 100116 | API access denied | T1526 | 4 | Missing permission in an application |
| 100117 | EC2 instance launched | T1578.002 | 5 | Normal deployment; only the correlation alerts |
| 100118 | Security group opened | T1686.001 | 10 | Public web server |
| 100119 | Successful console login | T1078.004 | 4 | Normal logins; feeds anomaly detection |
| 100120 | Object read from the monitored data bucket | T1530 | 3 | Normal application access; only the correlation alerts |
| 100121 | S3 bucket made public by policy | T1530 | 13 | Intentional static website |
| 100122 | IAM policy or group change (possible escalation) | T1098.003 | 10 | IaC deployment |
| 100123 | API call from an offensive tool user agent | T1078.004 | 12 | Authorised testing from Kali |
| 100201 | Console password guessing (5 évts / 300 s) | T1110.001 | 12 | User forgetting password |
| 100202 | Burst of discovery calls (20 évts / 120 s) | T1580 | 10 | Audit tools such as Prowler |
| 100203 | Burst of denied API calls (10 évts / 120 s) | T1526 | 11 | Broken application permissions |
| 100204 | Mass instance creation (possible mining) (4 évts / 300 s) | T1496.001 | 13 | Autoscaling |
| 100205 | Bulk download from the data bucket (possible exfiltration) (20 évts / 120 s) | T1530 | 12 | Backup job |
| 100206 | Bulk secret retrieval (10 évts / 120 s) | T1555.006 | 11 | Application start-up |
| 100301 | Brute force SSH | T1110.001 | 12 | Scripts avec mauvais mot de passe |
| 100302 | Processus de cryptominage | T1496.001 | 13 | Benchmark autorisé |
| 100303 | Évasion de conteneur | T1611 | 14 | Conteneur d’administration privilégié |
| 100401 | Activity from an unusual country | T1078.004 | 11 | Travel or VPN |
| 100402 | Impossible travel for one identity | T1078.004 | 13 | VPN exit change |
| 100403 | EC2 role credentials used outside the instance | T1552.005 | 14 | Instance public IP changed and not declared |


## Annexe B. Bibliothèque de règles
Fiches générées depuis `detection/rules.py`.

### 100101 — Root account activity
- **Technique** : T1078.004 · **Niveau** : 12 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `userIdentity.type` ~ `^Root$`
- **Faux positifs** : Rare legitimate billing or account tasks
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100102 — Console login without MFA
- **Technique** : T1078.004 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^ConsoleLogin$` ET `additionalEventData.MFAUsed` ~ `^No$` ET `responseElements.ConsoleLogin` ~ `^Success$`
- **Faux positifs** : SSO logins report MFAUsed=No
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100103 — Failed console login
- **Technique** : T1110.001 · **Niveau** : 5 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^ConsoleLogin$` ET `responseElements.ConsoleLogin` ~ `^Failure$`
- **Faux positifs** : Mistyped password
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100104 — CloudTrail stopped or deleted
- **Technique** : T1685.002 · **Niveau** : 14 · **Playbook** : PB3
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(StopLogging\|DeleteTrail)$`
- **Faux positifs** : terraform destroy
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100105 — CloudTrail configuration changed
- **Technique** : T1685.002 · **Niveau** : 10 · **Playbook** : PB3
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(UpdateTrail\|PutEventSelectors)$`
- **Faux positifs** : Planned IaC change
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100106 — VPC Flow Logs deleted
- **Technique** : T1685.002 · **Niveau** : 12 · **Playbook** : PB3
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^DeleteFlowLogs$`
- **Faux positifs** : terraform destroy
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100107 — IAM user created
- **Technique** : T1136.003 · **Niveau** : 8 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^CreateUser$`
- **Faux positifs** : Onboarding
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100108 — IAM access key or login profile created
- **Technique** : T1098.001 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(CreateAccessKey\|CreateLoginProfile\|UpdateLoginProfile)$`
- **Faux positifs** : Planned key rotation
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100109 — AdministratorAccess attached
- **Technique** : T1098.003 · **Niveau** : 13 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^Attach(User\|Role\|Group)Policy$` ET `requestParameters.policyArn` ~ `AdministratorAccess$`
- **Faux positifs** : Approved admin provisioning
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100110 — IAM role trust policy modified
- **Technique** : T1098.003 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^UpdateAssumeRolePolicy$`
- **Faux positifs** : IaC deployment
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100111 — S3 bucket policy or ACL changed
- **Technique** : T1530 · **Niveau** : 10 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(PutBucketPolicy\|PutBucketAcl)$`
- **Faux positifs** : IaC deployment
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100112 — S3 public access block removed
- **Technique** : T1530 · **Niveau** : 12 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(DeleteBucketPublicAccessBlock\|DeleteAccountPublicAccessBlock)$`
- **Faux positifs** : Static website setup
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100113 — Snapshot or AMI permissions modified
- **Technique** : T1537 · **Niveau** : 12 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(ModifySnapshotAttribute\|ModifyImageAttribute\|ModifyDBSnapshotAttribute)$`
- **Faux positifs** : Cross-account backup
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100114 — Secret or SecureString retrieved
- **Technique** : T1555.006 · **Niveau** : 6 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(GetSecretValue\|BatchGetSecretValue\|GetPasswordData)$`
- **Faux positifs** : Application reading its secrets
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100115 — Discovery API call
- **Technique** : T1580 · **Niveau** : 3 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(ListUsers\|ListRoles\|ListBuckets\|DescribeInstances\|GetAccountAuthorizationDetails)$`
- **Faux positifs** : Normal console browsing; only the correlation alerts
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100116 — API access denied
- **Technique** : T1526 · **Niveau** : 4 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `errorCode` ~ `^(AccessDenied\|UnauthorizedOperation\|Client\.UnauthorizedOperation)$`
- **Faux positifs** : Missing permission in an application
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100117 — EC2 instance launched
- **Technique** : T1578.002 · **Niveau** : 5 · **Playbook** : PB4
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^RunInstances$`
- **Faux positifs** : Normal deployment; only the correlation alerts
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100118 — Security group opened
- **Technique** : T1686.001 · **Niveau** : 10 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^AuthorizeSecurityGroupIngress$` ET événement ~ `0\.0\.0\.0/0`
- **Faux positifs** : Public web server
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100119 — Successful console login
- **Technique** : T1078.004 · **Niveau** : 4 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^ConsoleLogin$` ET `responseElements.ConsoleLogin` ~ `^Success$`
- **Faux positifs** : Normal logins; feeds anomaly detection
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100120 — Object read from the monitored data bucket
- **Technique** : T1530 · **Niveau** : 3 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^GetObject$` ET `requestParameters.bucketName` ~ `^pfa-data-`
- **Faux positifs** : Normal application access; only the correlation alerts
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100121 — S3 bucket made public by policy
- **Technique** : T1530 · **Niveau** : 13 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^PutBucketPolicy$` ET événement ~ `(Principal\|AWS)\\?"\s*:\s*\\?"\*`
- **Faux positifs** : Intentional static website
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100122 — IAM policy or group change (possible escalation)
- **Technique** : T1098.003 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(PutUserPolicy\|PutRolePolicy\|PutGroupPolicy\|CreatePolicyVersion\|SetDefaultPolicyVersion\|AddUserToGroup\|AttachGroupPolicy)$`
- **Faux positifs** : IaC deployment
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100123 — API call from an offensive tool user agent
- **Technique** : T1078.004 · **Niveau** : 12 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `userAgent` ~ `(?i)(pacu\|kali)`
- **Faux positifs** : Authorised testing from Kali
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100201 — Console password guessing
- **Technique** : T1110.001 · **Niveau** : 12 · **Playbook** : PB1
- **Source** : Corrélation CloudTrail
- **Logique** : 5 déclenchements de la règle 100103 depuis la même IP en 300 s
- **Faux positifs** : User forgetting password
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100202 — Burst of discovery calls
- **Technique** : T1580 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : Corrélation CloudTrail
- **Logique** : 20 déclenchements de la règle 100115 depuis la même IP en 120 s
- **Faux positifs** : Audit tools such as Prowler
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100203 — Burst of denied API calls
- **Technique** : T1526 · **Niveau** : 11 · **Playbook** : PB1
- **Source** : Corrélation CloudTrail
- **Logique** : 10 déclenchements de la règle 100116 depuis la même IP en 120 s
- **Faux positifs** : Broken application permissions
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100204 — Mass instance creation (possible mining)
- **Technique** : T1496.001 · **Niveau** : 13 · **Playbook** : PB4
- **Source** : Corrélation CloudTrail
- **Logique** : 4 déclenchements de la règle 100117 depuis la même IP en 300 s
- **Faux positifs** : Autoscaling
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100205 — Bulk download from the data bucket (possible exfiltration)
- **Technique** : T1530 · **Niveau** : 12 · **Playbook** : PB2
- **Source** : Corrélation CloudTrail
- **Logique** : 20 déclenchements de la règle 100120 depuis la même IP en 120 s
- **Faux positifs** : Backup job
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100206 — Bulk secret retrieval
- **Technique** : T1555.006 · **Niveau** : 11 · **Playbook** : PB1
- **Source** : Corrélation CloudTrail
- **Logique** : 10 déclenchements de la règle 100114 depuis la même IP en 120 s
- **Faux positifs** : Application start-up
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100401 — Activity from an unusual country
- **Technique** : T1078.004 · **Niveau** : 11 · **Playbook** : PB1
- **Source** : Détecteur comportemental (custom-soar.py)
- **Logique** : anomalie `unusual_country`
- **Faux positifs** : Travel or VPN
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100402 — Impossible travel for one identity
- **Technique** : T1078.004 · **Niveau** : 13 · **Playbook** : PB1
- **Source** : Détecteur comportemental (custom-soar.py)
- **Logique** : anomalie `impossible_travel`
- **Faux positifs** : VPN exit change
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100403 — EC2 role credentials used outside the instance
- **Technique** : T1552.005 · **Niveau** : 14 · **Playbook** : PB1
- **Source** : Détecteur comportemental (custom-soar.py)
- **Logique** : anomalie `instance_creds_external`
- **Faux positifs** : Instance public IP changed and not declared
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100301 — Brute force SSH
- **Technique** : T1110.001 · **Niveau** : 12 · **Playbook** : PB1
- **Source** : auth.log (agent Wazuh)
- **Logique** : règle parente 5712 ou 5763
- **Faux positifs** : Script avec mauvais identifiants
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100302 — Cryptominage
- **Technique** : T1496.001 · **Niveau** : 13 · **Playbook** : PB4
- **Source** : Falco
- **Logique** : processus de minage ou stratum+tcp
- **Faux positifs** : Benchmark autorisé
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

### 100303 — Évasion de conteneur
- **Technique** : T1611 · **Niveau** : 14 · **Playbook** : PB4
- **Source** : Falco
- **Logique** : nsenter ou lecture de /host/etc depuis un conteneur
- **Faux positifs** : Conteneur d’administration
- **Vérification** : rejouer un événement journalisé avec `wazuh-logtest`

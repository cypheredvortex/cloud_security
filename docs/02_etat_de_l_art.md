# État de l'art

## 1. Introduction
Le Cloud remplace des serveurs stables par des ressources créées et détruites à la demande, pilotées par des API. Le périmètre réseau ne suffit plus à définir la frontière de sécurité : une identité disposant de droits sur l'API peut créer, lire ou détruire des ressources depuis n'importe quel réseau. La supervision doit donc porter sur les identités, la configuration et les charges de travail, autant que sur le trafic. Cet état de l'art présente les modèles de responsabilité, les menaces, les sources de journaux, les familles d'outils, les méthodes de détection et de réponse, puis justifie les choix du projet.

## 2. Modèles de service et responsabilité partagée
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

## 3. Spécificités de sécurité du Cloud
- **Éphémérité.** Une instance ou un conteneur peut disparaître avant toute investigation : les journaux doivent être exportés en continu.
- **Plan de contrôle.** Les actions d'administration sont des appels API. Un attaquant qui obtient une clé agit sans exploiter de vulnérabilité logicielle.
- **Identités non humaines.** Rôles, comptes de service et clés d'application sont nombreux et souvent trop permissifs.
- **Infrastructure as Code.** Une erreur dans un modèle se reproduit à chaque déploiement, mais la revue de code permet aussi de la corriger à la source.
- **Coût.** Le détournement de ressources a un effet financier direct.

## 4. Paysage des menaces
### 4.1 CSA Top Threats 2026
L'enquête 2026 de la Cloud Security Alliance, menée auprès de plus de 500 professionnels, place en tête la gestion insuffisante des identités et des accès, suivie des attaques assistées par l'IA, des ressources tierces non sécurisées, des interfaces et API non sécurisées, puis des erreurs de configuration et du contrôle des changements (premier en 2024). Figurent ensuite la compromission de systèmes d'IA, les menaces persistantes avancées, l'absence de stratégie de sécurité Cloud, le développement logiciel non sécurisé et l'exposition accidentelle de données. Ce classement mesure la perception des praticiens et non une fréquence d'incidents observée.

### 4.2 OWASP Cloud-Native Application Security Top 10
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

### 4.3 Scénarios d'attaque représentatifs
Une chaîne typique commence par la divulgation d'une clé (dépôt public, poste compromis) ou le vol des identifiants temporaires d'une instance. L'attaquant énumère ensuite les utilisateurs, rôles et buckets, élève ses privilèges (nouvelle version de politique, attachement d'une politique d'administration), installe une persistance (utilisateur, clé, rôle de confiance), réduit la visibilité (arrêt de CloudTrail) et agit : exfiltration, partage d'instantanés ou minage. Chaque étape laisse une trace dans les journaux, ce qui permet une détection en profondeur plutôt qu'à un point unique.

## 5. MITRE ATT&CK pour le Cloud
ATT&CK classe les comportements adverses en tactiques (objectifs) et techniques (moyens), avec une matrice Cloud couvrant notamment l'IaaS et le SaaS. La version 19 (avril 2026) a scindé *Defense Evasion* en *Stealth* et *Defense Impairment*. La désactivation des journaux Cloud (auparavant T1562.008) porte désormais l'identifiant T1685.002, et la modification du pare-feu Cloud (T1562.007) l'identifiant T1686.001. Les outils d'émulation et de détection n'ont pas tous migré : la correspondance doit être documentée. ATT&CK est un vocabulaire et non une mesure de sécurité : couvrir une technique par une règle ne signifie pas détecter toutes ses variantes.

## 6. Sources de journaux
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

## 7. Familles de solutions
| Famille | Fonction | Exemples | Limite |
|---|---|---|---|
| SIEM | Centralisation, corrélation, recherche | Wazuh, Elastic Security, Splunk | Dépend des règles |
| XDR | Détection et réponse multi-sources intégrées | Offres d'éditeurs | Couplage à l'écosystème |
| CSPM | Évaluation de la configuration | Prowler, ScoutSuite, Cloud Custodian | Vision statique |
| CWPP | Protection des charges de travail | Falco, agents | Ignore le plan de contrôle |
| SOAR | Orchestration de la réponse | Shuffle, n8n | Automatisation risquée si mal réglée |
| Gestion d'incidents | Dossiers, suivi, collaboration | TheHive | Ne détecte pas |

Les offres CNAPP regroupent CSPM, CWPP et d'autres fonctions. Pour un laboratoire, combiner des outils libres permet de comprendre chaque maillon.

## 8. Comparaison des socles de supervision
| Critère | Wazuh | Elastic Security | Loki et Grafana |
|---|---|---|---|
| Collecte AWS | Module intégré | Intégrations Elastic Agent | À construire |
| Agent hôte | Inclus | Elastic Agent | Alloy ou autre collecteur |
| Détection | Règles XML, corrélation | Moteur riche, langage de séquences, ML selon licence | Alertes sur requêtes |
| Ressources | Modérées en mono-nœud | Plus élevées | Faibles |
| Orientation | Sécurité | Recherche et sécurité | Observabilité |
Wazuh est retenu pour son caractère libre, son agent intégré et son déploiement mono-nœud. Ses limites : une corrélation moins expressive qu'un langage de séquences et un format de règles propre.

## 9. Méthodes de détection
**Par signatures et règles.** Explicables et testables, mais aveugles aux comportements non prévus. **Par seuils et corrélation.** Elles repèrent les rafales (énumération, téléchargements, échecs), au prix d'un réglage des seuils. **Comportementales.** Pays inhabituel, *impossible travel*, identifiants d'instance utilisés à l'extérieur ; la géolocalisation est approximative et les VPN créent des faux positifs. **Apprentissage automatique.** L'algorithme *Isolation Forest* isole les points rares par partitionnements aléatoires ; une anomalie statistique n'est pas nécessairement une attaque, et le modèle exige une base d'activité normale.

**Renseignement sur les menaces.** AbuseIPDB fournit un score de réputation d'adresse, OTX des *pulses* d'indicateurs, MISP permet de partager et gérer des événements. Les adresses changent vite : cet enrichissement aide à prioriser, il ne prouve rien.

**Sigma** décrit les règles dans un format YAML indépendant du SIEM. La conversion vers un moteur donné demande de vérifier le mapping des champs.

## 10. Ingénierie de détection et purple teaming
La détection se gère comme du code : hypothèse, règle versionnée, test unitaire, émulation, mesure, réglage. Le *purple teaming* réunit attaque et défense. Stratus Red Team déclenche des techniques AWS et nettoie les ressources créées ; CloudGoat propose des environnements vulnérables ; Pacu sert à l'exploitation AWS ; Atomic Red Team couvre des tests unitaires par technique. Les indicateurs utiles sont le taux de détection, le délai de détection (MTTD), le taux de faux positifs et le délai de réponse (MTTR).

## 11. Réponse à incident et automatisation
NIST SP 800-61 structure la réponse : préparation, détection et analyse, confinement, éradication, reprise, retour d'expérience. La révision 3 (2025) l'aligne sur le Cybersecurity Framework 2.0. Un playbook précise déclencheur, qualification, actions et critères de clôture. L'automatisation convient aux actions réversibles (relancer un trail, désactiver une clé sans la supprimer). Elle exige des garde-fous : mode simulation, comptes protégés, journal des actions. Un attaquant peut chercher à provoquer un confinement abusif.

## 12. Référentiels de configuration
Les CIS Benchmarks (AWS, Kubernetes) donnent des contrôles vérifiables : MFA, absence de clés du compte root, journalisation activée, chiffrement, restriction des accès publics. NIST SP 800-144 traite de la sécurité du Cloud public. Ces contrôles préviennent ; la supervision détecte ce que la prévention n'a pas empêché.

## 13. Positionnement et limites
Le projet associe un SIEM libre, un détecteur runtime, des règles versionnées, une émulation d'attaques et une réponse prudente. Il ne remplace pas une solution de production : un seul compte, un seul nœud, pas de haute disponibilité, latence liée à la livraison de CloudTrail, couverture partielle d'ATT&CK. Les pistes sont la collecte événementielle (EventBridge), le multi-comptes et l'analyse comportementale par identité.

## Références
- Cloud Security Alliance. [Top Threats to Cloud Computing 2026](https://cloudsecurityalliance.org/artifacts/top-threats-to-cloud-computing-2026).
- OWASP. [Cloud-Native Application Security Top 10](https://owasp.org/projects/cloud-native-application-security-top-10).
- MITRE ATT&CK. [Matrice Cloud](https://attack.mitre.org/matrices/enterprise/cloud/) et [notes de la version 19](https://attack.mitre.org/resources/updates/updates-april-2026/).
- NIST. [SP 800-61 Rev. 3, réponse à incident](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [SP 800-92, gestion des journaux](https://csrc.nist.gov/pubs/sp/800/92/final) et [SP 800-144, sécurité du Cloud public](https://csrc.nist.gov/pubs/sp/800/144/final).
- Center for Internet Security. [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks).
- AWS. [Modèle de responsabilité partagée](https://aws.amazon.com/compliance/shared-responsibility-model/) et [guide CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html).
- Documentation de [Wazuh](https://documentation.wazuh.com/), [Falco](https://falco.org/docs/) et [Suricata](https://docs.suricata.io/).
- [SigmaHQ](https://github.com/SigmaHQ/sigma) et [Stratus Red Team](https://stratus-red-team.cloud/).

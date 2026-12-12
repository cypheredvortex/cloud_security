# État de l'art

## 1. Responsabilité partagée
Le fournisseur sécurise le Cloud (centres de données, matériel, hyperviseur) ; le client sécurise ce qu'il y place (identités, configuration, données, systèmes invités). La frontière dépend du modèle : en IaaS le client gère l'OS, en SaaS essentiellement les accès et les données. Les mauvaises configurations côté client sont donc une cible centrale de la détection.

## 2. Menaces
La Cloud Security Alliance (*Top Threats to Cloud Computing*) place les problèmes d'identité, de configuration et d'interfaces non sécurisées parmi les risques majeurs. Scénarios typiques : clé d'accès divulguée puis énumération, élévation de privilèges IAM, bucket rendu public, désactivation de la journalisation, détournement de ressources pour le minage, évasion de conteneur.

## 3. Familles d'outils
| Famille | Rôle | Limite |
|---|---|---|
| SIEM | Centralise et corrèle les journaux | Dépend de la qualité des règles |
| XDR | Détection et réponse reliant plusieurs sources | Souvent lié à un éditeur |
| CSPM | Audit de la configuration (Prowler, ScoutSuite) | Ne voit pas le comportement |
| CWPP | Protection des charges (runtime, Falco) | Ne voit pas le plan de contrôle |
| SOAR | Orchestration de la réponse (Shuffle) | Risque d'actions erronées |
Ces familles sont complémentaires : la plateforme combine SIEM (Wazuh), CWPP (Falco) et une réponse automatisée légère. Le CSPM peut s'ajouter avec Prowler.

## 4. Comparaison des socles SIEM
| Critère | Wazuh | Elastic Security | Loki + Grafana |
|---|---|---|---|
| Module AWS | Intégré | Intégrations Elastic | À construire |
| Agent hôte | Inclus | Elastic Agent | Collecteur séparé |
| Règles de sécurité | XML, prêtes à l'emploi | Moteur de détection riche | Alertes sur requêtes |
| Déploiement mono-nœud | Simple | Moyen | Simple mais peu orienté sécurité |
Wazuh est retenu : libre, installation mono-nœud, agent et SIEM réunis.

## 5. MITRE ATT&CK
La version 19 (avril 2026) a scindé la tactique *Defense Evasion* en *Stealth* et *Defense Impairment*. L'ancienne technique T1562.008 (journaux Cloud) devient T1685.002, et T1562.007 (pare-feu Cloud) devient T1686.001. Beaucoup d'outils utilisent encore les anciens identifiants.

## 6. Ingénierie de détection
Sigma décrit des règles indépendantes du SIEM. Cycle suivi : hypothèse de menace, règle, test unitaire, émulation, mesure, ajustement. Le *purple teaming* associe l'attaque et la vérification de la détection.

## 7. Réponse à incident
NIST SP 800-61 structure la réponse (préparation, détection, confinement, éradication, reprise, retour d'expérience). La révision 3 (2025) l'aligne sur le Cybersecurity Framework 2.0.

## 8. Limites identifiées
Latence de livraison des journaux natifs, faux positifs des règles statiques, absence de contexte métier.

## Références
CSA, *Top Threats to Cloud Computing* · attack.mitre.org · NIST SP 800-61, 800-92, 800-144 · documentation Wazuh, Falco, AWS CloudTrail · github.com/SigmaHQ/sigma · stratus-red-team.cloud

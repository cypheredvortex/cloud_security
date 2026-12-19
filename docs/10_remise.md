# Dossier de remise du PFA CIR 2026–2027

**Conception d’une plateforme de supervision et de détection des menaces dans le Cloud**

Réalisé par Sghiri Achraf

Encadrement par Pr. JAADOUNI Hatim

La démonstration sans dépense se lance avec `python -m demo`. Elle couvre la chaîne journal synthétique, détection, notification locale, ticket et confinement d’une ressource fictive. Les preuves AWS ci-dessous concernent une recette distincte qui reste à réaliser. [Guide de démonstration](08_guide_demo.md#soutenance-à-coût-zéro) · [Audit des exigences](09_audit_exigences.md)

| Livrable du sujet | Pièce à consulter | Preuve attendue pour la remise |
|---|---|---|
| 1. Cahier des charges et état de l’art | [Cadrage et planning](01_cahier_des_charges.md) · [État de l’art en PDF](../output/pdf/etat-de-l-art.pdf) | Validation du périmètre par l’encadrant et comptes rendus des points hebdomadaires |
| 2. Dossier d’architecture | [Schémas réseau et fonctionnel, dimensionnement et choix](03_architecture.md) | Schéma mis à jour si la topologie déployée diffère |
| 3. Infrastructure versionnée et déployée | [Terraform](../terraform) · [Ansible](../ansible) | SHA Git, plan contrôlé, déploiement réussi et inventaire expurgé du laboratoire |
| 4. Supervision opérationnelle | [Architecture](03_architecture.md) · [Dashboards](../dashboards) | Un exemple indexé par source, agent actif, captures Wazuh et Grafana, volume journalier et rétention constatés |
| 5. Règles et couverture MITRE ATT&CK | [35 règles](04_bibliotheque_regles.md) · [Matrice de couverture](05_matrice_attack.md) | Résultats de rejeu sur le moteur Wazuh et observations de la recette |
| 6. Rapport de tests | [Rapport et méthode de mesure](06_rapport_de_tests.md) | Technique, alerte, délai et résultat par essai, taux de détection et faux positifs mesurés sur une fenêtre d’activité normale |
| 7. Réponse à incident | [Quatre playbooks](playbooks) | Notification, ticket et résultat d’action pour au moins trois playbooks, avec vérification du retour à l’état normal |
| 8. Rapport, présentation et démonstration | [Rapport en PDF](../output/pdf/rapport-pfa.pdf) · [Présentation HTML](SOUTENANCE.html) · [Présentation en PDF](../output/pdf/soutenance.pdf) · [Vidéo de la console gratuite](../output/demo/demo-console-gratuite.mp4) · [Guide de démonstration](08_guide_demo.md) | Démonstration en direct. Recette AWS à vérifier séparément |

## Accès AWS sans dépense personnelle

Le plan **Free** s’adresse aux nouveaux clients éligibles. Il prend fin après six mois ou à l’épuisement des crédits. Vérifier dans la console que le plan est **Free** avant toute création de ressources. Conserver ce plan pendant la recette. [Conditions AWS Free Tier](https://aws.amazon.com/free/free-tier-faqs/)

Après connexion locale, ces commandes vérifient l’identité et le type de plan. Le second contrôle doit afficher `FREE` pour un compte Free Tier individuel.

```powershell
aws sts get-caller-identity --profile pfa-lab
aws freetier get-account-plan-state --profile pfa-lab --region us-east-1 --query accountPlanType --output text
```

[Connexion AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html) · [Commande de vérification du plan](https://docs.aws.amazon.com/cli/latest/reference/freetier/get-account-plan-state.html)

La configuration Terraform de référence utilise `c6i.xlarge` pour le manager. Ce type ne figure pas dans la liste EC2 Free Tier publiée par AWS. `m7i-flex.large` y figure avec 2 vCPU et 8 Gio. Toute variante utilisant ce type nécessite une validation de la pile Wazuh sous charge, dans la région et la zone choisies. Le plan AWS Academy Learner Lab peut aussi convenir si l’établissement y donne accès et si les services et autorisations requis sont disponibles. [Instances EC2 Free Tier](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-free-tier-usage.html) · [Caractéristiques EC2](https://docs.aws.amazon.com/ec2/latest/instancetypes/gp.html) · [AWS Academy](https://aws.amazon.com/training/awsacademy/faq/)

## Recette du laboratoire

1. Vérifier la connexion au compte AWS étudiant depuis le terminal de déploiement. Renseigner l’IP d’administration, la clé publique et l’adresse d’alerte de budget dans la configuration locale. Examiner le plan avant application. [Procédure du dépôt](../README.md)
2. Après le déploiement Ansible, relever le premier et le dernier événement reçus pour CloudTrail gestion, S3, DynamoDB, VPC Flow Logs, système, k3s, Falco et Suricata. Consigner pour chaque source sa période d’observation, un identifiant d’événement expurgé et le délai constaté. Vérifier les deux cibles Prometheus et l’ouverture des tableaux de bord.
3. Consigner séparément les résultats du rejeu synthétique et les mesures de la recette AWS. Faire valider par l’encadrant le protocole de recette et les modalités de mesure attendues pour la soutenance.
4. Relever le résultat de trois playbooks au minimum. Pour chaque preuve, faire correspondre l’identifiant d’alerte Wazuh au ticket, à la notification et à l’action observée. Indiquer le mode d’exécution dans le rapport.
5. Enregistrer la répétition avec les mêmes vues et preuves que la démonstration en direct. Expurger les secrets, identifiants AWS et adresses du laboratoire avant de partager la vidéo ou les captures.

## Point hebdomadaire avec l’encadrant

Pour chaque point, consigner la date, les participants, le SHA présenté, les décisions et les actions convenues. La validation du cahier des charges figure dans le compte rendu correspondant. Joindre les comptes rendus et la référence de la vidéo à la remise.

[Brouillon du message à l’encadrant](MESSAGE_REMISE.md)

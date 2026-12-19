# Plateforme de supervision et de détection des menaces dans le Cloud (AWS + Wazuh)
PFA CIR 2026-2027 — Encadrant : Pr. JAADOUNI Hatim

## Contenu
`terraform/` infrastructure · `ansible/` déploiement · `detection/` 35 règles documentées · `dashboards/` visualisation · `response/` automatisation · `tests/` vérifications

[Audit des exigences](docs/09_audit_exigences.md) · [Rapport final](docs/RAPPORT_FINAL.md) · [Présentation](docs/SOUTENANCE.html)

[Dossier de remise et état de la recette](docs/10_remise.md) · [État de l’art en PDF](output/pdf/etat-de-l-art.pdf)

## Démonstration gratuite dans le navigateur

Depuis la racine du dépôt, avec Python 3.10 ou ultérieur et un navigateur installé :

```powershell
python -m demo
```

Ouvrir `http://127.0.0.1:8080` si le navigateur ne s’ouvre pas. Préparer **Bucket exposé** et suivre le bouton d’action du pipeline pour collecter les journaux, analyser l’alerte, créer le ticket, appliquer le playbook et vérifier le résultat. Le **Mode présentation** agrandit les résultats à projeter. Les actions modifient uniquement des ressources fictives dans SQLite. La console fonctionne hors ligne, sans dépendance Python supplémentaire, Docker ni compte cloud. `Ctrl+C` arrête le serveur. Utiliser `--port 8081` si le port est occupé. [Guide de démonstration](docs/08_guide_demo.md)

La section **SIEM Wazuh** permet aussi de tester le collecteur, le moteur, l’indexeur et les tickets du SIEM local, avec Docker et la pile gratuite 4.14.5 configurée une fois. Le tableau de recette précise le périmètre qui reste ouvert. [Démarrage Wazuh local](docs/08_guide_demo.md#contrôle-wazuh-dans-le-navigateur) · [Audit du brief](docs/09_audit_exigences.md)

## Déploiement AWS de référence et coûts

La démonstration gratuite ci-dessus ne déploie aucune ressource AWS. Les commandes ci-dessous concernent uniquement la recette de l’architecture AWS, qui peut entraîner des frais.

- Pour un budget personnel de zéro, vérifier le type de compte AWS et les ressources disponibles avant toute création. [Options d’accès sans dépense personnelle](docs/10_remise.md#accès-aws-sans-dépense-personnelle)
- Les deux VM (c6i.xlarge + t3.small) génèrent des frais hors crédits. Vérifiez la tarification EC2, des volumes, des adresses publiques et des journaux avant de déployer. Contrôlez les ressources restantes après chaque séance.
- Utilisez un compte AWS dédié au laboratoire, avec MFA. Ne commitez jamais de secrets.

## Démarrage AWS (Linux ou WSL)
Prérequis pour le déploiement. Terraform 1.6 ou ultérieur, Ansible Core 2.13 ou ultérieur, AWS CLI configuré pour le compte du laboratoire et une clé SSH ed25519. Sous WSL, vérifiez l’identité AWS depuis le même terminal que Terraform.

1. `cd terraform && cp terraform.tfvars.example terraform.tfvars` (mettre votre IP /32 et e-mail)
2. `aws sts get-caller-identity`, puis `terraform init && terraform plan -out=pfa.tfplan`. Après revue de la région, des ressources, du budget et des accès, lancer `terraform apply pfa.tfplan`.
3. `cd ../ansible && cp inventory.ini.example inventory.ini && cp secrets.yml.example secrets.yml` puis reporter les sorties `terraform output`. Utiliser un mot de passe Grafana propre au laboratoire. Les noms de groupes dans l’inventaire restent `manager` et `target`.
4. `ansible-playbook -i inventory.ini site.yml`, puis `ansible-playbook -i inventory.ini monitoring.yml` pour Grafana.
5. Mot de passe du dashboard : sur le manager, `sudo tar -O -xvf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt` puis ouvrir `https://<manager_ip>`

## Validation (dans cet ordre)
1. Depuis la racine, `python -m unittest discover -s tests` et `python tests/check_wazuh.py` avec Docker.
2. Sur le manager, vérifier la collecte des deux buckets dans `/var/ossec/logs/ossec.log`. Confirmer la visibilité de CloudTrail, des flux VPC, de DynamoDB et des alertes de la cible, puis vérifier les deux hôtes dans Grafana.
3. Consigner les données de recette avec le [protocole de validation](docs/06_rapport_de_tests.md). Analyser l'export avec `python attacks/measure.py results.csv alerts.json`.
4. Vérifier la création des tickets et les résultats dans `/var/ossec/logs/pfa_soar.jsonl`. Le confinement réel exige à la fois `enable_containment = true` côté Terraform et `response_dry_run: "false"` côté Ansible.

Les journaux CloudTrail arrivent dans S3 avec plusieurs minutes de délai : attendez avant de conclure à un échec.

Régénérer les règles : modifier `detection/rules.py` puis `python detection/build.py`.

## Compléments
- Import Wazuh avec saisie du mot de passe : `bash dashboards/import.sh <manager_ip>`
- Grafana utilise `target_private_ip` et `grafana_password` (port 3000).
- L'enrichissement utilise AbuseIPDB ou OTX quand leurs clés sont configurées. `geolocation_enabled: true` autorise les requêtes HTTPS à ipapi.co pour le pays inhabituel et le déplacement impossible.
- TheHive (optionnel) : `-var enable_thehive=true`, ajouter le groupe `[soar]`, lancer `thehive.yml`, puis sur l'hôte `cd /opt/strangebee/testing && bash scripts/init.sh && docker compose up -d`. Créer une clé API et renseigner `thehive_url`, `thehive_key`, puis relancer `site.yml`.
- Audit CSPM : `attacks/audit_cspm.sh` · ML : `python detection/ml/isolation_forest.py alerts.json`
- Rapport : `python docs/build_report.py`
- Sans TheHive, les tickets sont dans `/var/ossec/logs/pfa_tickets/`.

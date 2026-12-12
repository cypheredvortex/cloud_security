# Plateforme de supervision et de détection des menaces dans le Cloud (AWS + Wazuh)
PFA CIR 2026-2027 — Encadrant : Pr. JAADOUNI Hatim

## Contenu
`terraform/` infrastructure · `ansible/` déploiement · `detection/` 35 règles (Wazuh, Sigma, Falco, ML) · `dashboards/` · `response/` automatisation · `attacks/` simulations · `tests/` · `docs/` livrables écrits

## Coût et sécurité (à lire avant)
- Les deux VM (t3.large + t3.small) sont **payantes** hors crédits. Vérifiez la page de tarification AWS et lancez `terraform destroy` après chaque séance.
- Utilisez un compte AWS dédié au laboratoire, avec MFA. Ne commitez jamais de secrets.

## Démarrage (Linux ou WSL)
Prérequis : Terraform, Ansible, AWS CLI configuré, Stratus Red Team, une clé SSH ed25519.

1. `cd terraform && cp terraform.tfvars.example terraform.tfvars` (mettre votre IP /32 et e-mail)
2. `terraform init && terraform apply`
3. `cd ../ansible && cp inventory.ini.example inventory.ini && cp secrets.yml.example secrets.yml` puis reporter les `terraform output`
4. `ansible-playbook -i inventory.ini site.yml`
5. Mot de passe du dashboard : sur le manager, `sudo tar -O -xvf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt` puis ouvrir `https://<manager_ip>`

## Validation (dans cet ordre)
1. `python -m unittest discover -s tests` (logique, hors ligne)
2. Sur le manager : `sudo /var/ossec/bin/wazuh-logtest` avec un événement réel, pour vérifier que la règle 1001xx l'emporte sur les règles AWS intégrées
3. `sudo tail -f /var/ossec/logs/ossec.log` : aucune erreur `aws-s3`
4. `cd attacks && ./run.sh` ; puis copier `/var/ossec/logs/alerts/alerts.json` depuis le manager et lancer `python measure.py results.csv alerts.json`
5. Réponse : laisser `response_dry_run: "true"` tant que `/var/ossec/logs/pfa_soar.jsonl` n'est pas vérifié

Les journaux CloudTrail arrivent dans S3 avec plusieurs minutes de délai : attendez avant de conclure à un échec.

Régénérer les règles : modifier `detection/rules.py` puis `python detection/build.py`.

## Compléments
- Dashboards : `./dashboards/import.sh <manager_ip> <mot_de_passe_admin>`
- Grafana : renseigner `target_private_ip` et `grafana_password`, puis `ansible-playbook -i inventory.ini monitoring.yml` (port 3000)
- Laboratoire vulnérable : `terraform apply -var enable_vulnerable=true` ; pod : `attacks/k8s_vulnerable.yaml`
- TheHive (optionnel) : `-var enable_thehive=true`, ajouter le groupe `[soar]`, lancer `thehive.yml`, puis sur l'hôte `cd /opt/strangebee/testing && bash scripts/init.sh && docker compose up -d`. Créer une clé API et renseigner `thehive_url`, `thehive_key`, puis relancer `site.yml`.
- Audit CSPM : `attacks/audit_cspm.sh` · ML : `python detection/ml/isolation_forest.py alerts.json`
- Rapport : `python docs/build_report.py`
- Sans TheHive, les tickets sont dans `/var/ossec/logs/pfa_tickets/`.

# Guide de démonstration et vidéo de secours
1. La veille : déployer, vérifier les dashboards, laisser tourner une activité normale.
2. Montrer le dashboard « PFA - Détection » et Grafana.
3. Lancer `stratus detonate aws.defense-evasion.cloudtrail-stop`.
4. Pendant la latence CloudTrail, lancer `ssh_bruteforce.sh` (détection rapide).
5. Montrer l'alerte, le ticket `INC-*`, la notification, puis le trail relancé (`response_dry_run: "false"`).
6. `stratus cleanup`, puis `terraform destroy`.
Enregistrer ce déroulé en vidéo lors d'une répétition réussie.

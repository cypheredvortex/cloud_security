# Guide de démonstration

## Soutenance à coût zéro

Lancer `python -m demo` depuis la racine du dépôt avec Python 3.10 ou ultérieur. Ouvrir `http://127.0.0.1:8080` si nécessaire. Toute la soutenance se déroule ensuite dans le navigateur. Le serveur écoute sur `127.0.0.1` et les données synthétiques restent dans `demo/data/lab.sqlite3`. Pour une nouvelle session vierge, utiliser `python -m demo --db demo/data/soutenance.sqlite3` avec un nom de fichier neuf.

1. Cliquer sur **Rejouer la suite**. Sur une base vierge, vérifier les 27 journaux, les 5 alertes, les 4 actions locales, les 4 détections attendues et le faux positif sur 4 événements autorisés.
2. Ouvrir **Privilèges IAM**, déplier `AttachUserPolicy`, puis retrouver la règle `100109`, l’identifiant du ticket et la clé de démonstration passée à l’état *Inactive* (PB1).
3. Sélectionner **Bucket exposé** puis **Journalisation interrompue**. Montrer l’accès passé à *Bloqué* (PB2) et le trail repassé à *Actif* (PB3).
4. Ouvrir **Lectures S3 groupées**. La règle `100205` est liée au vingtième `GetObject` de la même adresse fictive.
5. Ouvrir **Activité de référence** et expliquer l’alerte `100111` sur une modification S3 autorisée. Revenir à un ticket, le marquer vérifié et télécharger la preuve JSON.
6. Filtrer les règles par `T1685.002`. Présenter les mesures comme celles d’un rejeu synthétique. Le délai couvre la collecte et l’évaluation locales.

Le confinement agit sur des ressources SQLite de démonstration. Les journaux sont des entrées synthétiques et les notifications sont visibles dans la console. La recette des sources AWS, du transport et des actions distantes est décrite séparément ci-dessous.

[Vidéo de secours de la console](../output/demo/demo-console-gratuite.mp4)

## Répétition locale avec Docker

Depuis la racine du projet, récupérer la pile officielle Wazuh 4.14.5 dans un répertoire voisin. Docker Compose doit prendre en charge `!reset` et `!override`. Le tableau de bord est accessible uniquement depuis la machine locale sur `https://127.0.0.1:8443`.

```bash
git clone --depth 1 --branch v4.14.5 https://github.com/wazuh/wazuh-docker.git ../pfa-wazuh-docker
docker compose -p pfa-local -f ../pfa-wazuh-docker/single-node/generate-indexer-certs.yml run --rm generator
docker compose -p pfa-local -f ../pfa-wazuh-docker/single-node/docker-compose.yml \
  -f tests/local-compose.yml up -d
python tests/check_local_stack.py ../pfa-wazuh-docker/single-node
bash dashboards/import.sh 127.0.0.1:8443
```

Le test ajoute trois journaux JSON de démonstration et vérifie pour chacun la correspondance entre l’alerte indexée, le ticket et l’action prévue en mode simulation. Les identifiants affichés à la fin du test permettent de retrouver les alertes dans Wazuh. Ouvrir le tableau de bord avec les identifiants de la pile officielle locale. Arrêter les conteneurs après la répétition avec les mêmes arguments Compose et la commande `stop`. [Déploiement Wazuh avec Docker](https://documentation.wazuh.com/current/deployment-options/docker/)

## Démonstration de la recette AWS

1. Ouvrir la [présentation de soutenance](SOUTENANCE.html) dans un navigateur. Présenter le périmètre AWS et le diagramme de la chaîne de collecte.
2. Dans le laboratoire déployé, montrer l'agent actif dans Wazuh, les alertes AWS et les métriques de la cible dans Grafana.
3. Présenter un événement déjà collecté ou rejouer une entrée synthétique avec `wazuh-logtest`. Relever l'identifiant de règle et expliquer la technique ATT&CK. Le replay de règles s'exécute en session de test.
4. Sur une alerte reçue par le manager, montrer le ticket `INC-*`, la notification configurée et le résultat de l'intégration dans `pfa_soar.jsonl`. Pour une action réelle, montrer l'état de la ressource du laboratoire avant et après et confirmer la reprise.
5. Afficher les mesures de la recette en précisant la durée de la période normale, les alertes confirmées et les essais encore à qualifier.

La vidéo de validation locale présente le rejeu Wazuh et le résultat des tests de réponse en simulation. Pour la soutenance, enregistrer aussi la répétition AWS avec les étapes ci-dessus. Expurger les identifiants, adresses et secrets du laboratoire. [Vidéo de validation locale](../output/demo/demonstration-locale.mp4)

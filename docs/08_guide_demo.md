# Guide de démonstration

## Soutenance à coût zéro

Lancer `python -m demo` depuis la racine du dépôt avec Python 3.10 ou ultérieur. Ouvrir `http://127.0.0.1:8080` si nécessaire. Toute la soutenance se déroule ensuite dans le navigateur. Le serveur écoute sur `127.0.0.1` et les données synthétiques restent dans `demo/data/lab.sqlite3`. Pour une nouvelle session vierge, utiliser `python -m demo --db demo/data/soutenance.sqlite3` avec un nom de fichier neuf.

1. Activer **Mode présentation**. Dans **Bucket exposé**, cliquer sur **Préparer**. Montrer les cinq étapes et expliquer que chacune attend une action.
2. Cliquer sur **Collecter les journaux**. Déplier `PutBucketPolicy` pour montrer le journal synthétique, puis cliquer sur **Analyser les journaux**. Afficher la règle `100121` et sa condition de détection.
3. Cliquer sur **Créer le ticket et notifier**. Montrer la notification locale et la cible du playbook. L’accès est encore public à cette étape.
4. Cliquer sur **PB2 · Bloquer l’accès public**. Montrer le passage d’*Accès public* à *Accès bloqué*. Cliquer sur **Vérifier le résultat** puis **Exporter la preuve JSON**. Les étapes terminées restent consultables depuis la barre du pipeline.
5. Reprendre le parcours avec **Privilèges IAM** pour désactiver la clé fictive (PB1) et **Journalisation interrompue** pour rétablir le trail fictif (PB3). Avec **Lectures S3 groupées**, montrer la règle `100205` sur le vingtième journal de la même adresse. Avec **Activité de référence**, classer l’alerte `100111` comme faux positif avant de vérifier le ticket.
6. Préparer **Déplacement impossible** pour montrer deux connexions de la même identité, la règle `100402` et l’indicateur du catalogue synthétique local. Cette fiche utilise une géolocalisation fixe d’exercice et ne contacte aucun fournisseur externe.
7. Quitter le mode présentation pour consulter l’historique et la bibliothèque de règles. **Tester les 5 scénarios** exécute la suite de référence sans pause. Sur une base vierge, elle produit 27 journaux, 5 alertes, 4 actions locales, 4 détections attendues et un faux positif sur 4 événements autorisés. Le délai affiché mesure le traitement par le moteur local. Il exclut les pauses du présentateur. Ouvrir **Résultats par scénario** pour exporter le CSV.

Le confinement agit sur des ressources SQLite de démonstration. La vérification exerce une opération témoin pour chaque playbook. La clé inactive refuse l’authentification simulée, le bucket bloqué refuse la lecture anonyme simulée et le trail rétabli inscrit un événement témoin dans le journal local. Les notifications sont enregistrées dans la console. La recette des sources AWS, du transport et des actions distantes est décrite séparément ci-dessous.

[Vidéo de secours de la console](../output/demo/demo-console-gratuite.mp4)

## Contrôle Wazuh dans le navigateur

Depuis la racine du projet, récupérer la pile officielle Wazuh 4.14.5 dans un répertoire voisin. Docker Compose doit prendre en charge `!reset` et `!override`. Ces commandes se lancent dans PowerShell ou Bash sur une seule ligne chacune. Le tableau de bord est accessible sur `https://127.0.0.1:8443`.

```bash
git clone --depth 1 --branch v4.14.5 https://github.com/wazuh/wazuh-docker.git ../pfa-wazuh-docker
docker compose -p pfa-local -f ../pfa-wazuh-docker/single-node/generate-indexer-certs.yml run --rm generator
docker compose -p pfa-local -f ../pfa-wazuh-docker/single-node/docker-compose.yml -f tests/local-compose.yml up -d
python -m demo --wazuh-stack ../pfa-wazuh-docker/single-node
```

Dans la console, ouvrir **SIEM Wazuh** puis **Vérifier le pipeline Wazuh**. Le backend ajoute trois journaux de démonstration et vérifie la correspondance entre l’identifiant du journal, l’alerte réellement indexée, le ticket et l’action SOAR consignée en simulation. L’export JSON et le lien vers Wazuh sont disponibles après réussite. Se connecter au tableau de bord avec les identifiants locaux de la pile. Dans Bash, `bash dashboards/import.sh 127.0.0.1:8443` importe les tableaux préconfigurés. Pour arrêter les conteneurs après la répétition, reprendre la commande Compose en remplaçant `up -d` par `stop`. [Déploiement Wazuh avec Docker](https://documentation.wazuh.com/current/deployment-options/docker/)

## Démonstration de la recette AWS

1. Ouvrir la [présentation de soutenance](SOUTENANCE.html) dans un navigateur. Présenter le périmètre AWS et le diagramme de la chaîne de collecte.
2. Dans le laboratoire déployé, montrer l'agent actif dans Wazuh, les alertes AWS et les métriques de la cible dans Grafana.
3. Présenter un événement déjà collecté ou rejouer une entrée synthétique avec `wazuh-logtest`. Relever l'identifiant de règle et expliquer la technique ATT&CK. Le replay de règles s'exécute en session de test.
4. Sur une alerte reçue par le manager, montrer le ticket `INC-*`, la notification configurée et le résultat de l'intégration dans `pfa_soar.jsonl`. Pour une action réelle, montrer l'état de la ressource du laboratoire avant et après et confirmer la reprise.
5. Afficher les mesures de la recette en précisant la durée de la période normale, les alertes confirmées et les essais encore à qualifier.

La vidéo de validation locale présente le rejeu Wazuh et le résultat des tests de réponse en simulation. Pour la soutenance, enregistrer aussi la répétition AWS avec les étapes ci-dessus. Expurger les identifiants, adresses et secrets du laboratoire. [Vidéo de validation locale](../output/demo/demonstration-locale.mp4)

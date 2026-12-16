# Guide de démonstration

1. Ouvrir la [présentation de soutenance](SOUTENANCE.html) dans un navigateur. Présenter le périmètre AWS et le diagramme de la chaîne de collecte.
2. Dans le laboratoire déployé, montrer l'agent actif dans Wazuh, les alertes AWS et les métriques de la cible dans Grafana.
3. Présenter un événement déjà collecté ou rejouer une entrée synthétique avec `wazuh-logtest`. Relever l'identifiant de règle et expliquer la technique ATT&CK. Le replay de règles s'exécute en session de test.
4. Sur une alerte reçue par le manager, montrer le ticket `INC-*`, la notification configurée et le résultat de l'intégration dans `pfa_soar.jsonl`. Pour une action réelle, montrer l'état de la ressource du laboratoire avant et après et confirmer la reprise.
5. Afficher les mesures de la recette en précisant la durée de la période normale, les alertes confirmées et les essais encore à qualifier.

La vidéo de validation locale présente le rejeu Wazuh et le résultat des tests de réponse en simulation. Pour la soutenance, enregistrer aussi la répétition AWS avec les étapes ci-dessus. Expurger les identifiants, adresses et secrets du laboratoire. [Vidéo de validation locale](../output/demo/demonstration-locale.mp4)

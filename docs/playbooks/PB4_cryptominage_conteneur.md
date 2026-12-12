# PB4 — Cryptominage ou évasion de conteneur
**Déclencheurs** : 100302, 100303, 100204
1. **Qualifier** : processus, conteneur, image, instances créées.
2. **Confiner** : isolation de l'hôte dans le groupe de sécurité sans règle (100302/100303). Les connexions déjà suivies peuvent persister : arrêter l'instance si nécessaire.
3. **Préserver** : snapshot du volume avant toute suppression.
4. **Éradiquer et reprendre** : reconstruire la VM, changer les secrets.

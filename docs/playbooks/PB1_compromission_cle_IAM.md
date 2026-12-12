# PB1 — Identifiants IAM compromis
**Déclencheurs** : 100108, 100109, 100110, 100122, 100123, 100201, 100203, 100206, 100401, 100402, 100403
1. **Qualifier** : utilisateur, clé, IP, user-agent ; action prévue ou non ?
2. **Confiner** : désactiver la clé (automatique pour 100109/100203/100205, utilisateurs IAM uniquement). Rôle assumé : révoquer les sessions depuis la console IAM.
3. **Éradiquer** : supprimer utilisateurs, clés, profils de connexion et politiques ajoutés.
4. **Reprendre** : nouvelle clé, MFA, moindre privilège.
5. **Retour d'expérience** : origine de la fuite, chronologie CloudTrail.

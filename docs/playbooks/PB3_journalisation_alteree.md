# PB3 — Altération de la journalisation
**Déclencheurs** : 100104, 100105, 100106
1. **Qualifier** : auteur, heure, changement planifié ?
2. **Confiner** : relancer le trail du laboratoire si un événement `StopLogging` le désigne.
3. **Éradiquer** : un trail supprimé ou des Flow Logs supprimés se recréent par `terraform apply` ; traiter ensuite l'identité avec PB1.
4. **Vérifier** : intégrité (`aws cloudtrail validate-logs`) et période aveugle.

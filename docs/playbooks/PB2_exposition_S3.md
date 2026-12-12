# PB2 — Exposition d'un bucket S3
**Déclencheurs** : 100111, 100112, 100113, 100118, 100121, 100205
1. **Qualifier** : lire la politique et l'ACL ; principal externe ou public ?
2. **Confiner** : Block Public Access (automatique pour 100112 et 100121). Ne bloque PAS un accès accordé à un compte AWS tiers : retirer manuellement la déclaration.
3. **Évaluer** : événements de données (GetObject) pour estimer ce qui a été lu.
4. **Reprendre** : réappliquer Terraform.
5. **Retour d'expérience** : envisager un Block Public Access au niveau du compte.

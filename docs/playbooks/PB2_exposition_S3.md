# PB2 — Exposition d'un bucket S3
**Déclencheurs** : 100111, 100112, 100113, 100118, 100121, 100205
1. **Qualifier** : lire la politique et l'ACL ; principal externe ou public ?
2. **Confiner** : appliquer Block Public Access au bucket déclaré du laboratoire pour 100112 et 100121. Pour un accès accordé à un compte AWS tiers, revoir la déclaration IAM ou S3 correspondante.
3. **Évaluer** : événements de données (GetObject) pour estimer ce qui a été lu.
4. **Reprendre** : réappliquer Terraform.
5. **Retour d'expérience** : envisager un Block Public Access au niveau du compte.

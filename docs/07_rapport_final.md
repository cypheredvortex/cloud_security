# Rapport final — Plateforme de supervision et de détection des menaces dans le Cloud
Réalisé par : [noms] · Encadrant : Pr. JAADOUNI Hatim · EMSI 2026-2027

## Remerciements
[À rédiger]

## Résumé
Ce projet conçoit une plateforme de supervision d'une infrastructure AWS fondée sur Wazuh et Falco, déployée par Terraform et Ansible. Elle propose 25 règles mappées sur MITRE ATT&CK et une réponse semi-automatisée. [Ajouter les résultats mesurés.]

## Introduction
Reprendre le contexte et la problématique (01_cahier_des_charges.md).

## Chapitre 1 — Cadrage et état de l'art
Intégrer 01 et 02.

## Chapitre 2 — Conception
Intégrer 03, avec le schéma.

## Chapitre 3 — Réalisation
3.1 Infrastructure as Code (extraits de terraform/) · 3.2 Collecte (captures du dashboard) · 3.3 Détection (05_matrice_attack.md, deux règles commentées) · 3.4 Réponse (custom-soar.py, playbooks) · 3.5 Difficultés rencontrées [vos problèmes réels]

## Chapitre 4 — Tests et résultats
Intégrer 06. Discuter taux de détection, délais, faux positifs, détections manquées.

## Chapitre 5 — Limites et perspectives
Latence CloudTrail (piste : EventBridge) ; règles statiques (piste : détection d'anomalies) ; pas de règles réseau ni de voyage impossible ; mono-compte ; CSPM, MISP et SOAR complet à intégrer.

## Conclusion
[À rédiger après les tests]

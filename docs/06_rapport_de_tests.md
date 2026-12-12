# Rapport de tests d'attaque
> À compléter avec VOS mesures. Ne rien inventer : `attacks/measure.py` génère le tableau.

## Protocole
Compte AWS dédié ; émulation Stratus Red Team (`run.sh`) et simulations hôte ; délai = alerte moins heure de détonation (préparation comprise, donc majorant) ; fenêtre de 20 min.

## Résultats cloud
_(coller la sortie de measure.py)_

## Résultats hôte et conteneur
| Scénario | Règle | Détecté | Délai | Observation |
|---|---|---|---|---|
| Brute force SSH | 100301 | | | |
| Processus xmrig simulé | 100302 | | | |
| Pod avec montage hôte | 100303 | | | |

## Faux positifs
Laisser tourner une période d'usage normal (ex. 2 h), puis compter :
| Règle | Alertes | Vrais | Faux | Cause | Ajustement |
|---|---|---|---|---|---|
| | | | | | |

## Démonstration de réponse
| Playbook | Résultat en simulation | Résultat réel | Capture |
|---|---|---|---|
| PB1 | | | |
| PB2 | | | |
| PB3 | | | |
| PB4 | | | |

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

## Couverture des scénarios demandés
| Scénario | Test | Règle attendue |
|---|---|---|
| Vol de clés ou d'identifiants | Stratus ec2-steal-instance-credentials | 100403 |
| Énumération IAM | run.sh | 100202 |
| Exfiltration S3 | run.sh (30 téléchargements) | 100205 |
| Cryptominer | host_tests.sh miner | 100302 |
| Évasion de conteneur | host_tests.sh escape | 100303 |
| Brute force SSH | ssh_bruteforce.sh | 100301 |
| Pays inhabituel / impossible travel | Connexion console via VPN, depuis deux pays | 100401, 100402 |

## Indicateurs à calculer
Taux de détection ; délai moyen ; faux positifs par jour ; délai entre alerte et action.

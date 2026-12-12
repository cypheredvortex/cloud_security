# Matrice de couverture (MITRE ATT&CK v19+)

| ID règle | Détection | Technique | Niveau | Faux positifs attendus |
|---|---|---|---|---|
| 100101 | Root account activity | T1078.004 | 12 | Rare legitimate billing or account tasks |
| 100102 | Console login without MFA | T1078.004 | 10 | SSO logins report MFAUsed=No |
| 100103 | Failed console login | T1110.001 | 5 | Mistyped password |
| 100104 | CloudTrail stopped or deleted | T1685.002 | 14 | terraform destroy |
| 100105 | CloudTrail configuration changed | T1685.002 | 10 | Planned IaC change |
| 100106 | VPC Flow Logs deleted | T1685.002 | 12 | terraform destroy |
| 100107 | IAM user created | T1136.003 | 8 | Onboarding |
| 100108 | IAM access key or login profile created | T1098.001 | 10 | Planned key rotation |
| 100109 | AdministratorAccess attached | T1098.003 | 13 | Approved admin provisioning |
| 100110 | IAM role trust policy modified | T1098.003 | 10 | IaC deployment |
| 100111 | S3 bucket policy or ACL changed | T1530 | 10 | IaC deployment |
| 100112 | S3 public access block removed | T1530 | 12 | Static website setup |
| 100113 | Snapshot or AMI permissions modified | T1537 | 12 | Cross-account backup |
| 100114 | Secret or SecureString retrieved | T1555.006 | 6 | Application reading its secrets |
| 100115 | Discovery API call | T1580 | 3 | Normal console browsing; only the correlation alerts |
| 100116 | API access denied | T1526 | 4 | Missing permission in an application |
| 100117 | EC2 instance launched | T1578.002 | 5 | Normal deployment; only the correlation alerts |
| 100118 | Security group opened | T1686.001 | 10 | Public web server |
| 100119 | Successful console login | T1078.004 | 3 | Normal logins; feeds anomaly detection |
| 100120 | Object read from the monitored data bucket | T1530 | 3 | Normal application access; only the correlation alerts |
| 100121 | S3 bucket made public by policy | T1530 | 13 | Intentional static website |
| 100122 | IAM policy or group change (possible escalation) | T1098.003 | 10 | IaC deployment |
| 100123 | API call from an offensive tool user agent | T1078.004 | 12 | Authorised testing from Kali |
| 100201 | Console password guessing (5 évts / 300 s) | T1110.001 | 12 | User forgetting password |
| 100202 | Burst of discovery calls (20 évts / 120 s) | T1580 | 10 | Audit tools such as Prowler |
| 100203 | Burst of denied API calls (10 évts / 120 s) | T1526 | 11 | Broken application permissions |
| 100204 | Mass instance creation (possible mining) (4 évts / 300 s) | T1496.001 | 13 | Autoscaling |
| 100205 | Bulk download from the data bucket (possible exfiltration) (20 évts / 120 s) | T1530 | 12 | Backup job |
| 100206 | Bulk secret retrieval (10 évts / 120 s) | T1555.006 | 11 | Application start-up |
| 100301 | Brute force SSH | T1110.001 | 12 | Scripts avec mauvais mot de passe |
| 100302 | Processus de cryptominage | T1496.001 | 13 | Benchmark autorisé |
| 100303 | Évasion de conteneur | T1611 | 14 | Conteneur d’administration privilégié |
| 100401 | Activity from an unusual country | T1078.004 | 11 | Travel or VPN |
| 100402 | Impossible travel for one identity | T1078.004 | 13 | VPN exit change |
| 100403 | EC2 role credentials used outside the instance | T1552.005 | 14 | Instance public IP changed and not declared |

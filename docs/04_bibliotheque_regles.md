# Bibliothèque des règles de détection

Fiches générées depuis `detection/rules.py`.

## 100101 — Root account activity
- **Technique** : T1078.004 · **Niveau** : 12 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `userIdentity.type` ~ `^Root$`
- **Faux positifs** : Rare legitimate billing or account tasks
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100102 — Console login without MFA
- **Technique** : T1078.004 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^ConsoleLogin$` ET `additionalEventData.MFAUsed` ~ `^No$` ET `responseElements.ConsoleLogin` ~ `^Success$`
- **Faux positifs** : SSO logins report MFAUsed=No
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100103 — Failed console login
- **Technique** : T1110.001 · **Niveau** : 5 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^ConsoleLogin$` ET `responseElements.ConsoleLogin` ~ `^Failure$`
- **Faux positifs** : Mistyped password
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100104 — CloudTrail stopped or deleted
- **Technique** : T1685.002 · **Niveau** : 14 · **Playbook** : PB3
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(StopLogging\|DeleteTrail)$`
- **Faux positifs** : terraform destroy
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100105 — CloudTrail configuration changed
- **Technique** : T1685.002 · **Niveau** : 10 · **Playbook** : PB3
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(UpdateTrail\|PutEventSelectors)$`
- **Faux positifs** : Planned IaC change
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100106 — VPC Flow Logs deleted
- **Technique** : T1685.002 · **Niveau** : 12 · **Playbook** : PB3
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^DeleteFlowLogs$`
- **Faux positifs** : terraform destroy
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100107 — IAM user created
- **Technique** : T1136.003 · **Niveau** : 8 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^CreateUser$`
- **Faux positifs** : Onboarding
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100108 — IAM access key or login profile created
- **Technique** : T1098.001 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(CreateAccessKey\|CreateLoginProfile\|UpdateLoginProfile)$`
- **Faux positifs** : Planned key rotation
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100109 — AdministratorAccess attached
- **Technique** : T1098.003 · **Niveau** : 13 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^Attach(User\|Role\|Group)Policy$` ET `requestParameters.policyArn` ~ `AdministratorAccess$`
- **Faux positifs** : Approved admin provisioning
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100110 — IAM role trust policy modified
- **Technique** : T1098.003 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^UpdateAssumeRolePolicy$`
- **Faux positifs** : IaC deployment
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100111 — S3 bucket policy or ACL changed
- **Technique** : T1530 · **Niveau** : 10 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(PutBucketPolicy\|PutBucketAcl)$`
- **Faux positifs** : IaC deployment
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100112 — S3 public access block removed
- **Technique** : T1530 · **Niveau** : 12 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(DeleteBucketPublicAccessBlock\|DeleteAccountPublicAccessBlock)$`
- **Faux positifs** : Static website setup
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100113 — Snapshot or AMI permissions modified
- **Technique** : T1537 · **Niveau** : 12 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(ModifySnapshotAttribute\|ModifyImageAttribute\|ModifyDBSnapshotAttribute)$`
- **Faux positifs** : Cross-account backup
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100114 — Secret or SecureString retrieved
- **Technique** : T1555.006 · **Niveau** : 6 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(GetSecretValue\|BatchGetSecretValue\|GetPasswordData)$`
- **Faux positifs** : Application reading its secrets
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100115 — Discovery API call
- **Technique** : T1580 · **Niveau** : 3 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(ListUsers\|ListRoles\|ListBuckets\|DescribeInstances\|GetAccountAuthorizationDetails)$`
- **Faux positifs** : Normal console browsing; only the correlation alerts
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100116 — API access denied
- **Technique** : T1526 · **Niveau** : 4 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `errorCode` ~ `^(AccessDenied\|UnauthorizedOperation\|Client\.UnauthorizedOperation)$`
- **Faux positifs** : Missing permission in an application
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100117 — EC2 instance launched
- **Technique** : T1578.002 · **Niveau** : 5 · **Playbook** : PB4
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^RunInstances$`
- **Faux positifs** : Normal deployment; only the correlation alerts
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100118 — Security group opened
- **Technique** : T1686.001 · **Niveau** : 10 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^AuthorizeSecurityGroupIngress$` ET événement ~ `0\.0\.0\.0/0`
- **Faux positifs** : Public web server
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100119 — Successful console login
- **Technique** : T1078.004 · **Niveau** : 3 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^ConsoleLogin$` ET `responseElements.ConsoleLogin` ~ `^Success$`
- **Faux positifs** : Normal logins; feeds anomaly detection
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100120 — Object read from the monitored data bucket
- **Technique** : T1530 · **Niveau** : 3 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^GetObject$` ET `requestParameters.bucketName` ~ `^pfa-data-`
- **Faux positifs** : Normal application access; only the correlation alerts
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100121 — S3 bucket made public by policy
- **Technique** : T1530 · **Niveau** : 13 · **Playbook** : PB2
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^PutBucketPolicy$` ET événement ~ `(Principal\|AWS)\\?"\s*:\s*\\?"\*`
- **Faux positifs** : Intentional static website
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100122 — IAM policy or group change (possible escalation)
- **Technique** : T1098.003 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `eventName` ~ `^(PutUserPolicy\|PutRolePolicy\|PutGroupPolicy\|CreatePolicyVersion\|SetDefaultPolicyVersion\|AddUserToGroup\|AttachGroupPolicy)$`
- **Faux positifs** : IaC deployment
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100123 — API call from an offensive tool user agent
- **Technique** : T1078.004 · **Niveau** : 12 · **Playbook** : PB1
- **Source** : AWS CloudTrail
- **Logique** : `userAgent` ~ `(?i)(pacu\|kali)`
- **Faux positifs** : Authorised testing from Kali
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100201 — Console password guessing
- **Technique** : T1110.001 · **Niveau** : 12 · **Playbook** : PB1
- **Source** : Corrélation CloudTrail
- **Logique** : 5 déclenchements de la règle 100103 depuis la même IP en 300 s
- **Faux positifs** : User forgetting password
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100202 — Burst of discovery calls
- **Technique** : T1580 · **Niveau** : 10 · **Playbook** : PB1
- **Source** : Corrélation CloudTrail
- **Logique** : 20 déclenchements de la règle 100115 depuis la même IP en 120 s
- **Faux positifs** : Audit tools such as Prowler
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100203 — Burst of denied API calls
- **Technique** : T1526 · **Niveau** : 11 · **Playbook** : PB1
- **Source** : Corrélation CloudTrail
- **Logique** : 10 déclenchements de la règle 100116 depuis la même IP en 120 s
- **Faux positifs** : Broken application permissions
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100204 — Mass instance creation (possible mining)
- **Technique** : T1496.001 · **Niveau** : 13 · **Playbook** : PB4
- **Source** : Corrélation CloudTrail
- **Logique** : 4 déclenchements de la règle 100117 depuis la même IP en 300 s
- **Faux positifs** : Autoscaling
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100205 — Bulk download from the data bucket (possible exfiltration)
- **Technique** : T1530 · **Niveau** : 12 · **Playbook** : PB2
- **Source** : Corrélation CloudTrail
- **Logique** : 20 déclenchements de la règle 100120 depuis la même IP en 120 s
- **Faux positifs** : Backup job
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100206 — Bulk secret retrieval
- **Technique** : T1555.006 · **Niveau** : 11 · **Playbook** : PB1
- **Source** : Corrélation CloudTrail
- **Logique** : 10 déclenchements de la règle 100114 depuis la même IP en 120 s
- **Faux positifs** : Application start-up
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100401 — Activity from an unusual country
- **Technique** : T1078.004 · **Niveau** : 11 · **Playbook** : PB1
- **Source** : Détecteur comportemental (custom-soar.py)
- **Logique** : anomalie `unusual_country`
- **Faux positifs** : Travel or VPN
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100402 — Impossible travel for one identity
- **Technique** : T1078.004 · **Niveau** : 13 · **Playbook** : PB1
- **Source** : Détecteur comportemental (custom-soar.py)
- **Logique** : anomalie `impossible_travel`
- **Faux positifs** : VPN exit change
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100403 — EC2 role credentials used outside the instance
- **Technique** : T1552.005 · **Niveau** : 14 · **Playbook** : PB1
- **Source** : Détecteur comportemental (custom-soar.py)
- **Logique** : anomalie `instance_creds_external`
- **Faux positifs** : Instance public IP changed and not declared
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100301 — Brute force SSH
- **Technique** : T1110.001 · **Niveau** : 12 · **Playbook** : PB1
- **Source** : auth.log (agent Wazuh)
- **Logique** : règle parente 5712 ou 5763
- **Faux positifs** : Script avec mauvais identifiants
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100302 — Cryptominage
- **Technique** : T1496.001 · **Niveau** : 13 · **Playbook** : PB4
- **Source** : Falco
- **Logique** : processus de minage ou stratum+tcp
- **Faux positifs** : Benchmark autorisé
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

## 100303 — Évasion de conteneur
- **Technique** : T1611 · **Niveau** : 14 · **Playbook** : PB4
- **Source** : Falco
- **Logique** : nsenter ou lecture de /host/etc depuis un conteneur
- **Faux positifs** : Conteneur d’administration
- **Vérification** : rejouer un événement avec `wazuh-logtest`, puis le scénario d'attaque correspondant

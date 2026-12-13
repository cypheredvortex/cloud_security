"""Single source of truth for CloudTrail rules. Run build.py to regenerate Wazuh, Sigma and the matrix."""
# (id, key, title, level, technique, tactic, {event field: regex}, false-positive note)
CLOUDTRAIL = [
 (100101,"root_use","Root account activity",12,"T1078.004","Initial Access / Privilege Escalation",{"userIdentity.type":"^Root$"},"Rare legitimate billing or account tasks"),
 (100102,"login_no_mfa","Console login without MFA",10,"T1078.004","Initial Access",{"eventName":"^ConsoleLogin$","additionalEventData.MFAUsed":"^No$","responseElements.ConsoleLogin":"^Success$"},"SSO logins report MFAUsed=No"),
 (100103,"login_fail","Failed console login",5,"T1110.001","Credential Access",{"eventName":"^ConsoleLogin$","responseElements.ConsoleLogin":"^Failure$"},"Mistyped password"),
 (100104,"trail_stop","CloudTrail stopped or deleted",14,"T1685.002","Defense Impairment",{"eventName":"^(StopLogging|DeleteTrail)$"},"terraform destroy"),
 (100105,"trail_change","CloudTrail configuration changed",10,"T1685.002","Defense Impairment",{"eventName":"^(UpdateTrail|PutEventSelectors)$"},"Planned IaC change"),
 (100106,"flowlog_del","VPC Flow Logs deleted",12,"T1685.002","Defense Impairment",{"eventName":"^DeleteFlowLogs$"},"terraform destroy"),
 (100107,"user_create","IAM user created",8,"T1136.003","Persistence",{"eventName":"^CreateUser$"},"Onboarding"),
 (100108,"key_create","IAM access key or login profile created",10,"T1098.001","Persistence",{"eventName":"^(CreateAccessKey|CreateLoginProfile|UpdateLoginProfile)$"},"Planned key rotation"),
 (100109,"admin_attach","AdministratorAccess attached",13,"T1098.003","Privilege Escalation",{"eventName":"^Attach(User|Role|Group)Policy$","requestParameters.policyArn":"AdministratorAccess$"},"Approved admin provisioning"),
 (100110,"trust_change","IAM role trust policy modified",10,"T1098.003","Persistence",{"eventName":"^UpdateAssumeRolePolicy$"},"IaC deployment"),
 (100111,"bucket_policy","S3 bucket policy or ACL changed",10,"T1530","Collection",{"eventName":"^(PutBucketPolicy|PutBucketAcl)$"},"IaC deployment"),
 (100112,"public_block_off","S3 public access block removed",12,"T1530","Collection",{"eventName":"^(DeleteBucketPublicAccessBlock|DeleteAccountPublicAccessBlock)$"},"Static website setup"),
 (100113,"snapshot_share","Snapshot or AMI permissions modified",12,"T1537","Exfiltration",{"eventName":"^(ModifySnapshotAttribute|ModifyImageAttribute|ModifyDBSnapshotAttribute)$"},"Cross-account backup"),
 (100114,"secret_read","Secret or SecureString retrieved",6,"T1555.006","Credential Access",{"eventName":"^(GetSecretValue|BatchGetSecretValue|GetPasswordData)$"},"Application reading its secrets"),
 (100115,"enum","Discovery API call",3,"T1580","Discovery",{"eventName":"^(ListUsers|ListRoles|ListBuckets|DescribeInstances|GetAccountAuthorizationDetails)$"},"Normal console browsing; only the correlation alerts"),
 (100116,"denied","API access denied",4,"T1526","Discovery",{"errorCode":"^(AccessDenied|UnauthorizedOperation|Client\\.UnauthorizedOperation)$"},"Missing permission in an application"),
 (100117,"run_instance","EC2 instance launched",5,"T1578.002","Defense Impairment / Impact",{"eventName":"^RunInstances$"},"Normal deployment; only the correlation alerts"),
 (100118,"sg_open","Security group opened",10,"T1686.001","Defense Impairment",{"eventName":"^AuthorizeSecurityGroupIngress$"},"Public web server"),
]
# (id, title, level, technique, base rule id, count, seconds, false-positive note)
CORRELATION = [
 (100201,"Console password guessing",12,"T1110.001",100103,5,300,"User forgetting password"),
 (100202,"Burst of discovery calls",10,"T1580",100115,20,120,"Audit tools such as Prowler"),
 (100203,"Burst of denied API calls",11,"T1526",100116,10,120,"Broken application permissions"),
 (100204,"Mass instance creation (possible mining)",13,"T1496.001",100117,4,300,"Autoscaling"),
]

CLOUDTRAIL += [
 (100119,"login_ok","Successful console login",4,"T1078.004","Initial Access",{"eventName":"^ConsoleLogin$","responseElements.ConsoleLogin":"^Success$"},"Normal logins; feeds anomaly detection"),
 (100120,"data_read","Object read from the monitored data bucket",3,"T1530","Collection",{"eventName":"^GetObject$","requestParameters.bucketName":"^pfa-data-"},"Normal application access; only the correlation alerts"),
 (100121,"bucket_public","S3 bucket made public by policy",13,"T1530","Collection",{"eventName":"^PutBucketPolicy$"},"Intentional static website"),
 (100122,"iam_privesc","IAM policy or group change (possible escalation)",10,"T1098.003","Privilege Escalation",{"eventName":"^(PutUserPolicy|PutRolePolicy|PutGroupPolicy|CreatePolicyVersion|SetDefaultPolicyVersion|AddUserToGroup|AttachGroupPolicy)$"},"IaC deployment"),
 (100123,"attack_tool","API call from an offensive tool user agent",12,"T1078.004","Initial Access",{"userAgent":"(?i)(pacu|kali)"},"Authorised testing from Kali"),
]
CORRELATION += [
 (100205,"Bulk download from the data bucket (possible exfiltration)",12,"T1530",100120,20,120,"Backup job"),
 (100206,"Bulk secret retrieval",11,"T1555.006",100114,10,120,"Application start-up"),
]
# Full-event regex used in addition to the fields above
SPECIAL = {"sg_open": r"0\.0\.0\.0/0", "bucket_public": r'(Principal|AWS)\\?"\s*:\s*\\?"\*'}
# Produced by the SOAR script: (id, anomaly name, title, level, technique, false positive)
ANOMALY = [
 (100401,"unusual_country","Activity from an unusual country",11,"T1078.004","Travel or VPN"),
 (100402,"impossible_travel","Impossible travel for one identity",13,"T1078.004","VPN exit change"),
 (100403,"instance_creds_external","EC2 role credentials used outside the instance",14,"T1552.005","Instance public IP changed and not declared"),
]

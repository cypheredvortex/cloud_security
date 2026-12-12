resource "aws_iam_user" "ops" {
  name          = "pfa-ops"
  force_destroy = true
}

# ---------- Deliberately vulnerable objects (off by default; fake data only) ----------
resource "aws_iam_user" "weak" {
  count         = var.enable_vulnerable ? 1 : 0
  name          = "pfa-weak"
  force_destroy = true
}
resource "aws_iam_policy" "weak" {
  count = var.enable_vulnerable ? 1 : 0
  name  = "pfa-weak-policy"
  # Privilege escalation flaw: the user may rewrite its own policy.
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["iam:CreatePolicyVersion", "iam:ListPolicies"], Resource = "*" }]
  })
}
resource "aws_iam_user_policy_attachment" "weak" {
  count      = var.enable_vulnerable ? 1 : 0
  user       = aws_iam_user.weak[0].name
  policy_arn = aws_iam_policy.weak[0].arn
}
resource "aws_s3_bucket" "exposed" {
  count         = var.enable_vulnerable ? 1 : 0
  bucket        = "pfa-exposed-${random_id.s.hex}"
  force_destroy = true
}
resource "aws_s3_bucket_public_access_block" "exposed" {
  count                   = var.enable_vulnerable ? 1 : 0
  bucket                  = aws_s3_bucket.exposed[0].id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# ---------- Optional ticketing server (TheHive) ----------
resource "aws_security_group" "soar" {
  count  = var.enable_thehive ? 1 : 0
  name   = "pfa-soar"
  vpc_id = aws_vpc.lab.id
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    cidr_blocks     = [var.admin_cidr]
    security_groups = [aws_security_group.manager.id]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "soar" {
  count                  = var.enable_thehive ? 1 : 0
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.xlarge"
  subnet_id              = aws_subnet.pub.id
  vpc_security_group_ids = [aws_security_group.soar[0].id]
  key_name               = aws_key_pair.k.key_name
  metadata_options { http_tokens = "required" }
  root_block_device {
    volume_size = 40
    encrypted   = true
  }
  tags = { Name = "pfa-soar" }
}
output "soar_ip" { value = one(aws_instance.soar[*].public_ip) }
output "soar_private_ip" { value = one(aws_instance.soar[*].private_ip) }

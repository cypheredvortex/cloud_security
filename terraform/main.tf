terraform {
  required_version = ">= 1.6"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.0" }
    random = { source = "hashicorp/random", version = "~> 3.0" }
  }
}

provider "aws" {
  region = var.region
  default_tags { tags = { Project = "pfa-cloud-detection" } }
}

data "aws_caller_identity" "me" {}
data "aws_availability_zones" "az" { state = "available" }
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}
resource "random_id" "s" { byte_length = 4 }

locals {
  logs  = "pfa-logs-${random_id.s.hex}"
  flows = "pfa-flows-${random_id.s.hex}"
  data  = "pfa-data-${random_id.s.hex}"
  trail = "pfa-trail"
  arn   = "arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.me.account_id}:trail/pfa-trail"
}

# ---------- Network ----------
resource "aws_vpc" "lab" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_hostnames = true
}
resource "aws_internet_gateway" "igw" { vpc_id = aws_vpc.lab.id }
resource "aws_subnet" "pub" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.20.1.0/24"
  availability_zone       = data.aws_availability_zones.az.names[0]
  map_public_ip_on_launch = true
}
resource "aws_route_table" "rt" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}
resource "aws_route_table_association" "a" {
  subnet_id      = aws_subnet.pub.id
  route_table_id = aws_route_table.rt.id
}

# Inbound access ONLY from your own public IP.
resource "aws_security_group" "manager" {
  name   = "pfa-manager"
  vpc_id = aws_vpc.lab.id
  dynamic "ingress" {
    for_each = [22, 443, 3000]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = [var.admin_cidr]
    }
  }
  ingress {
    from_port       = 1514
    to_port         = 1515
    protocol        = "tcp"
    security_groups = [aws_security_group.target.id]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "target" {
  name   = "pfa-target"
  vpc_id = aws_vpc.lab.id
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
  ingress {
    from_port   = 9100
    to_port     = 9100
    protocol    = "tcp"
    cidr_blocks = ["10.20.1.0/24"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
# No rules at all: used by the isolation playbook.
resource "aws_security_group" "quarantine" {
  name   = "pfa-quarantine"
  vpc_id = aws_vpc.lab.id
  egress = []
}

# ---------- Logs ----------
resource "aws_s3_bucket" "logs" {
  bucket        = local.logs
  force_destroy = true
}
resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration { days = 30 }
  }
}
resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.logs.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.arn } }
      },
      {
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logs.arn}/AWSLogs/${data.aws_caller_identity.me.account_id}/*"
        Condition = { StringEquals = { "aws:SourceArn" = local.arn, "s3:x-amz-acl" = "bucket-owner-full-control" } }
      }
    ]
  })
}
resource "aws_cloudtrail" "t" {
  name                          = local.trail
  s3_bucket_name                = aws_s3_bucket.logs.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.data.arn}/"]
    }
    data_resource {
      type   = "AWS::DynamoDB::Table"
      values = [aws_dynamodb_table.db.arn]
    }
  }
  depends_on = [aws_s3_bucket_policy.logs]
}
resource "aws_flow_log" "vpc" {
  vpc_id               = aws_vpc.lab.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = aws_s3_bucket.flows.arn
  depends_on           = [aws_s3_bucket_public_access_block.flows]
}

resource "aws_s3_bucket" "flows" {
  bucket        = local.flows
  force_destroy = true
}
resource "aws_s3_bucket_public_access_block" "flows" {
  bucket                  = aws_s3_bucket.flows.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_lifecycle_configuration" "flows" {
  bucket = aws_s3_bucket.flows.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration { days = 30 }
  }
}

# ---------- Monitored data (fake) ----------
resource "aws_s3_bucket" "data" {
  bucket        = local.data
  force_destroy = true
}
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_object" "fake" {
  bucket  = aws_s3_bucket.data.id
  key     = "clients/fake_clients.csv"
  content = "id,name,email\n1,Test User,test@example.com\n"
}
resource "aws_dynamodb_table" "db" {
  name         = "pfa-clients"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

# ---------- IAM ----------
# Lab identity with no access key in Terraform state; create keys manually for tests.
resource "aws_iam_user" "dev" {
  name          = "pfa-dev"
  force_destroy = true
}
resource "aws_iam_role" "manager" {
  name = "pfa-manager"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy" "manager" {
  role = aws_iam_role.manager.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:ListBucket", "s3:GetBucketLocation"], Resource = [aws_s3_bucket.logs.arn, aws_s3_bucket.flows.arn] },
      { Effect = "Allow", Action = "s3:GetObject", Resource = ["${aws_s3_bucket.logs.arn}/*", "${aws_s3_bucket.flows.arn}/*"] },
      { Effect = "Allow", Action = "ec2:DescribeFlowLogs", Resource = "*" }
    ]
  })
}
resource "aws_iam_role_policy" "containment" {
  count = var.enable_containment ? 1 : 0
  role  = aws_iam_role.manager.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "cloudtrail:StartLogging", Resource = aws_cloudtrail.t.arn },
      { Effect = "Allow", Action = "iam:UpdateAccessKey", Resource = aws_iam_user.dev.arn },
      { Effect = "Allow", Action = "s3:PutBucketPublicAccessBlock", Resource = concat([aws_s3_bucket.data.arn], aws_s3_bucket.exposed[*].arn) },
      { Effect = "Allow", Action = "ec2:ModifyInstanceAttribute", Resource = aws_instance.target.arn }
    ]
  })
}
resource "aws_iam_instance_profile" "manager" {
  name = "pfa-manager"
  role = aws_iam_role.manager.name
}

# ---------- Compute ----------
resource "aws_key_pair" "k" {
  key_name   = "pfa-key"
  public_key = file(pathexpand(var.public_key_path))
}
resource "aws_instance" "manager" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.manager_type
  subnet_id              = aws_subnet.pub.id
  vpc_security_group_ids = [aws_security_group.manager.id]
  key_name               = aws_key_pair.k.key_name
  iam_instance_profile   = aws_iam_instance_profile.manager.name
  metadata_options { http_tokens = "required" }
  root_block_device {
    volume_size = 50
    volume_type = "gp3"
    encrypted   = true
  }
  tags = { Name = "pfa-manager" }
}
resource "aws_instance" "target" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.target_type
  subnet_id              = aws_subnet.pub.id
  vpc_security_group_ids = [aws_security_group.target.id]
  key_name               = aws_key_pair.k.key_name
  metadata_options { http_tokens = "required" }
  root_block_device {
    volume_size = 20
    encrypted   = true
  }
  tags = { Name = "pfa-target" }
}

resource "aws_budgets_budget" "b" {
  name         = "pfa-budget"
  budget_type  = "COST"
  limit_amount = var.budget_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }
}

output "manager_ip" { value = aws_instance.manager.public_ip }
output "target_ip" { value = aws_instance.target.public_ip }
output "target_private_ip" { value = aws_instance.target.private_ip }
output "target_instance_id" { value = aws_instance.target.id }
output "manager_private_ip" { value = aws_instance.manager.private_ip }
output "logs_bucket" { value = aws_s3_bucket.logs.id }
output "flow_logs_bucket" { value = aws_s3_bucket.flows.id }
output "aws_region" { value = var.region }
output "aws_account_id" { value = data.aws_caller_identity.me.account_id }
output "trail_name" { value = aws_cloudtrail.t.name }
output "data_bucket" { value = aws_s3_bucket.data.id }
output "exposed_bucket" { value = one(aws_s3_bucket.exposed[*].id) }
output "quarantine_sg" { value = aws_security_group.quarantine.id }

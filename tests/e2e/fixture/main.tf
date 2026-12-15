terraform {
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.80" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

variable "endpoint" {
  type    = string
  default = "http://localhost:5555"
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  s3_use_path_style           = true
  endpoints {
    ec2            = var.endpoint
    iam            = var.endpoint
    s3             = var.endpoint
    sts            = var.endpoint
    ssm            = var.endpoint
    secretsmanager = var.endpoint
    kms            = var.endpoint
    logs           = var.endpoint
    sns            = var.endpoint
    sqs            = var.endpoint
  }
  default_tags {
    tags = { "managed-by" = "terraform", env = "e2e" }
  }
}

resource "aws_vpc" "main" {
  cidr_block = "10.42.0.0/16"
  tags       = { Name = "e2e-main" }
}

resource "aws_subnet" "private" {
  for_each   = { a = "10.42.1.0/24", b = "10.42.2.0/24" }
  vpc_id     = aws_vpc.main.id
  cidr_block = each.value
  tags       = { Name = "e2e-private-${each.key}" }
}

resource "aws_internet_gateway" "gw" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "e2e-gw" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "e2e-private" }
}

resource "aws_route_table_association" "private" {
  for_each       = aws_subnet.private
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private.id
}

resource "aws_security_group" "app" {
  name        = "e2e-app"
  description = "e2e app"
  vpc_id      = aws_vpc.main.id
}

resource "aws_security_group_rule" "https" {
  type              = "ingress"
  security_group_id = aws_security_group.app.id
  protocol          = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_blocks       = ["10.0.0.0/8"]
}

resource "aws_kms_key" "data" {
  description = "e2e data key"
}

resource "aws_kms_alias" "data" {
  name          = "alias/e2e-data"
  target_key_id = aws_kms_key.data.key_id
}

resource "aws_s3_bucket" "logs" {
  bucket = "e2e-terrafound-logs"
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# The plan doesn't know a prefixed bucket's name, so neither the rule nor the policy below can resolve until
# the lookup finds the bucket by prefix and tags.
resource "aws_s3_bucket" "assets" {
  bucket_prefix = "e2e-assets-"
  tags          = { Name = "e2e-assets" }
}

resource "aws_s3_bucket_policy" "assets" {
  bucket = aws_s3_bucket.assets.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = "${aws_s3_bucket.assets.arn}/*"
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/e2e/app"
  retention_in_days = 14
}

resource "aws_sns_topic" "alerts" {
  name = "e2e-alerts"
}

resource "aws_sqs_queue" "jobs" {
  name = "e2e-jobs"
  # repeats a default_tags key
  tags = { env = "e2e", team = "jobs" }
}

resource "random_password" "api" {
  length           = 24
  special          = true
  override_special = "!#%-_"
}

resource "aws_ssm_parameter" "api" {
  name  = "/e2e/API_URL"
  type  = "SecureString"
  value = "https://svc:${urlencode(random_password.api.result)}@api.internal/v1"
}

resource "random_id" "seal" {
  byte_length = 32
}

resource "aws_secretsmanager_secret" "seal" {
  name = "e2e/SEAL_KEY"
}

resource "aws_secretsmanager_secret_version" "seal" {
  secret_id     = aws_secretsmanager_secret.seal.id
  secret_string = random_id.seal.b64_url
}

module "app" {
  source = "./modules/app"
  name   = "e2e-app"
}

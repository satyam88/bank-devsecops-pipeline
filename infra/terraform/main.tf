# ---------------------------------------------------------------------------
# AWS resources the pipeline needs (optional - the lab also runs on GHCR):
#   1. ECR repository - immutable tags, scan on push, KMS-encrypted
#   2. GitHub OIDC provider + IAM role - NO long-lived AWS keys in GitHub
# Checkov scans this folder on every PR (IaC security gate).
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
  # Banks keep state remote, encrypted and locked, e.g.:
  # backend "s3" { bucket = "tfstate-bank" key = "securebank/ecr.tfstate" region = "ap-south-1" encrypt = true use_lockfile = true }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Application = "securebank-transfer-api"
      Owner       = "platform-team"
      DataClass   = "confidential"
      ManagedBy   = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

# --- KMS key for ECR encryption (customer-managed, rotation on) -------------
resource "aws_kms_key" "ecr" {
  description             = "CMK for SecureBank ECR images"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdmin"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

# --- ECR repository ----------------------------------------------------------
resource "aws_ecr_repository" "app" {
  name                 = var.repository_name
  image_tag_mutability = "IMMUTABLE" # a pushed tag can never be overwritten

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.ecr.arn
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Expire untagged images after 14 days"
      selection    = { tagStatus = "untagged", countType = "sinceImagePushed", countUnit = "days", countNumber = 14 }
      action       = { type = "expire" }
    }]
  })
}

# --- GitHub Actions OIDC trust ---------------------------------------------
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# Only workflows from THIS repo, running in the named GitHub Environments,
# can assume the role. A fork or another branch gets nothing.
data "aws_iam_policy_document" "github_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [for env in var.github_environments : "repo:${var.github_repo}:environment:${env}"]
    }
  }
}

resource "aws_iam_role" "github_deploy" {
  name                 = "github-securebank-deploy"
  assume_role_policy   = data.aws_iam_policy_document.github_trust.json
  max_session_duration = 3600
}

# Least privilege: push/pull to this ONE repository only
data "aws_iam_policy_document" "ecr_push" {
  statement {
    sid       = "EcrAuth"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # this API does not support resource-level permissions
  }
  statement {
    sid = "EcrPushPull"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:CompleteLayerUpload",
      "ecr:GetDownloadUrlForLayer",
      "ecr:InitiateLayerUpload",
      "ecr:PutImage",
      "ecr:UploadLayerPart",
    ]
    resources = [aws_ecr_repository.app.arn]
  }
  statement {
    sid       = "KmsForEcr"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.ecr.arn]
  }
}

resource "aws_iam_role_policy" "ecr_push" {
  name   = "ecr-push-securebank"
  role   = aws_iam_role.github_deploy.id
  policy = data.aws_iam_policy_document.ecr_push.json
}

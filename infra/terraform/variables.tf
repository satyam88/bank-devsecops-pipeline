variable "aws_region" {
  description = "AWS region (ap-south-1 = Mumbai, for RBI data-localisation)"
  type        = string
  default     = "ap-south-1"
}

variable "repository_name" {
  description = "ECR repository name"
  type        = string
  default     = "securebank-transfer-api"
}

variable "github_repo" {
  description = "GitHub repository allowed to assume the deploy role, as owner/name"
  type        = string
}

variable "github_environments" {
  description = "GitHub Environments allowed to assume the role"
  type        = list(string)
  default     = ["sit", "production"]
}

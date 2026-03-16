variable "aws_region" {
  description = "AWS region for deployment"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Project name prefix"
  type        = string
  default     = "aws-ai-threat-detection-platform"
}

variable "alert_email" {
  description = "Email address for SNS threat alerts"
  type        = string
  default     = "security-alerts@example.com"
}

variable "findings_table_name" {
  description = "DynamoDB table name for storing GuardDuty findings"
  type        = string
  default     = "aws-ai-threat-detection-findings"
}
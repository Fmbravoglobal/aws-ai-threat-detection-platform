output "lambda_function_name" {
  description = "Name of the deployed AWS Lambda threat processor"
  value       = aws_lambda_function.threat_processor.function_name
}

output "dynamodb_table_name" {
  description = "Name of the DynamoDB table storing threat findings"
  value       = aws_dynamodb_table.findings.name
}

output "sns_topic_arn" {
  description = "ARN of the SNS topic used for security alerts"
  value       = aws_sns_topic.alerts.arn
}

output "eventbridge_rule_name" {
  description = "Name of the EventBridge rule capturing GuardDuty findings"
  value       = aws_cloudwatch_event_rule.guardduty_findings.name
}
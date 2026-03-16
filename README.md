# AWS AI Threat Detection Platform

## Overview

This project demonstrates an AI-assisted threat detection and alerting architecture on Amazon Web Services (AWS). It is designed to ingest GuardDuty findings, apply risk-scoring logic to suspicious events, store findings for security analysis, and generate real-time alerts when high-risk activities are identified.

The platform uses AWS Lambda as the event-driven processing engine, DynamoDB for persistent findings storage, SNS for alerting, and EventBridge for routing GuardDuty events to the detection workflow. Infrastructure resources are provisioned with Terraform to ensure repeatable, version-controlled deployment aligned with Infrastructure as Code (IaC) best practices.

This architecture reflects modern cloud security engineering principles by combining serverless security monitoring, automated threat analysis, event-driven response, and DevSecOps workflow design into a practical cloud-native security platform.

## Architecture Components

- AWS GuardDuty
- AWS Lambda
- Amazon EventBridge
- Amazon DynamoDB
- Amazon SNS
- Terraform
- GitHub Actions

## Security Workflow

1. GuardDuty produces a security finding
2. EventBridge forwards the finding to Lambda
3. Lambda applies risk scoring logic
4. Findings are stored in DynamoDB
5. High-risk findings trigger SNS alert notifications

## Repository Structure

```text
aws-ai-threat-detection-platform
│
├── app
│   ├── main.py
│   └── requirements.txt
│
├── terraform
│   ├── main.tf
│   ├── variables.tf
│   └── outputs.tf
│
├── .github
│   └── workflows
│       └── security-pipeline.yml
│
└── README.md

###
Technologies Used
AWS Lambda
Amazon GuardDuty
Amazon EventBridge
Amazon DynamoDB
Amazon SNS
Terraform
Python
GitHub Actions
Use Case
This project demonstrates how AWS-native security telemetry can be transformed into an event-driven threat detection workflow that supports automated analysis, alerting, and security operations in cloud environments.
Author
Oluwafemi Okunlola
Cloud Security Engineer | DevSecOps Engineer
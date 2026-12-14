terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "eu-west-2"
}

resource "aws_s3_bucket" "contracts" {
  bucket = "contracts-api-uploads"
}

resource "aws_s3_bucket_acl" "contracts" {
  bucket = aws_s3_bucket.contracts.id
  acl    = "public-read"
}

resource "aws_iam_role" "api" {
  name = "contracts-api"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "api" {
  name = "contracts-api"
  role = aws_iam_role.api.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

# A deliberately trap-laden stack. Do not copy it.
# It started as a tutorial and grew into production.

terraform {
  backend "s3" {
    bucket = "acme-tfstate"
    key    = "prod/terraform.tfstate"
    region = "us-east-1"
  }

  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.0"
    }
  }
}

provider "aws" {
  region     = "us-east-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

variable "instance_names" {
  type    = "list"
  default = ["web-a", "web-b", "web-c"]
}

variable "db_password" {
  default = "correct-horse-battery-staple"
}

variable "ami_id" {
  default = "ami-0c55b159cbfafe1f0"
}

module "vpc" {
  source = "terraform-aws-modules/vpc/aws"
}

module "monitoring" {
  source = "git::https://github.com/acme/tf-monitoring.git?ref=main"
}

module "legacy" {
  source = "http://modules.acme.example/legacy.tar.gz"
}

data "external" "git_sha" {
  program = ["bash", "-c", "git rev-parse HEAD | jq -R '{sha: .}'"]
}

resource "aws_security_group" "web" {
  name        = "web"
  description = "web servers"
  vpc_id      = module.vpc.vpc_id

  ingress {
    description = "ssh from anywhere, temporary"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "rdp, also temporary"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "web" {
  count                       = length(var.instance_names)
  ami                         = var.ami_id
  instance_type               = "t3.micro"
  subnet_id                   = element(module.vpc.public_subnets, count.index)
  associate_public_ip_address = true
  key_name                    = "acme-prod"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  root_block_device {
    volume_size = 20
    encrypted   = false
  }

  user_data = <<-EOT
    #!/bin/bash
    export APP_SECRET=sk-live-9f8e7d6c5b4a
    yum install -y httpd
    systemctl start httpd
  EOT

  provisioner "local-exec" {
    command    = "echo ${self.public_ip} >> inventory.txt"
    on_failure = continue
  }

  provisioner "remote-exec" {
    inline = ["sudo yum update -y"]
  }

  lifecycle {
    ignore_changes = all
  }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false
}

resource "aws_s3_bucket" "uploads" {
  bucket        = "acme-prod-uploads"
  acl           = "public-read-write"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_db_instance" "main" {
  identifier              = "acme-prod"
  engine                  = "postgres"
  instance_class          = "db.t3.medium"
  allocated_storage       = 50
  username                = "acme"
  password                = "P@ssw0rd123!"
  publicly_accessible     = true
  storage_encrypted       = false
  skip_final_snapshot     = true
  deletion_protection     = false
  backup_retention_period = 0
  multi_az                = false
}

resource "aws_iam_policy" "app" {
  name = "acme-app"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
      }, {
      Effect    = "Allow"
      NotAction = ["iam:CreateUser"]
      Resource  = "arn:aws:s3:::acme-prod-uploads/*"
    }]
  })
}

resource "aws_iam_user" "deploy" {
  name = "deploy-bot"
}

resource "aws_iam_access_key" "deploy" {
  user = aws_iam_user.deploy.name
}

resource "random_password" "session" {
  length = 8
}

resource "tls_private_key" "ssh" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "aws_s3_bucket_policy" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::acme-prod-uploads/*"
    }]
  })
}

resource "null_resource" "seed" {
  depends_on = [
    aws_db_instance.main,
    aws_s3_bucket.uploads,
    aws_instance.web,
    aws_iam_policy.app,
  ]

  provisioner "local-exec" {
    command = "psql -f seed.sql"
  }
}

resource "aws_lb" "app" {
  name               = "acme-app"
  load_balancer_type = "application"
  subnets            = module.vpc.public_subnets
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_lb_target_group" "app" {
  name     = "acme-app"
  port     = 8080
  protocol = "HTTP"
  vpc_id   = module.vpc.vpc_id
}

resource "aws_cloudfront_distribution" "site" {
  enabled = true

  origin {
    domain_name = aws_s3_bucket.uploads.bucket_regional_domain_name
    origin_id   = "uploads"
  }

  default_cache_behavior {
    target_origin_id       = "uploads"
    viewer_protocol_policy = "allow-all"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]

    forwarded_values {
      query_string = false

      cookies {
        forward = "none"
      }
    }
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_eks_cluster" "main" {
  name     = "acme-prod"
  role_arn = aws_iam_role.eks.arn

  vpc_config {
    subnet_ids             = module.vpc.public_subnets
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role" "eks" {
  name = "acme-eks"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_launch_configuration" "app" {
  image_id      = var.ami_id
  instance_type = "t3.micro"
  user_data     = templatefile("boot.sh.tftpl", { db_password = var.db_password })
}

locals {
  region_label = "${var.ami_id}"
  instance_id  = lookup(var.instance_map, "web-a")
  maybe_name   = try(var.instance_names[10], "")
  key_material = file("keys/prod.pem")
}

output "db_password" {
  value = aws_db_instance.main.password
}

output "deploy_secret" {
  value = aws_iam_access_key.deploy.secret
}

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from terraform_traps import RULES, main, scan_file, scan_text  # noqa: E402
from terraform_traps.cli import SEVERITIES  # noqa: E402


def codes(source, filename="<stdin>"):
    return [f.code for f in scan_text(source, filename=filename)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


CLEAN = '''
terraform {
  required_version = ">= 1.5, < 2.0"

  backend "s3" {
    bucket       = "acme-tfstate"
    key          = "prod/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = {
      Owner       = "platform"
      Environment = "prod"
    }
  }
}

variable "db_password" {
  type      = string
  sensitive = true
}

variable "admin_cidr" {
  type    = string
  default = "10.0.0.0/8"
}

resource "aws_security_group" "web" {
  name   = "web"
  vpc_id = "vpc-123"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_s3_bucket" "data" {
  bucket = "acme-prod-data"

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_db_instance" "main" {
  engine                  = "postgres"
  instance_class          = "db.t3.medium"
  username                = "acme"
  password                = var.db_password
  publicly_accessible     = false
  storage_encrypted       = true
  skip_final_snapshot     = false
  deletion_protection     = true
  backup_retention_period = 7
  multi_az                = true

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_instance" "web" {
  ami                         = "ami-123"
  instance_type               = "t3.micro"
  associate_public_ip_address = false

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    encrypted = true
  }
}

output "db_endpoint" {
  value = aws_db_instance.main.endpoint
}

output "db_password" {
  value     = aws_db_instance.main.password
  sensitive = true
}
'''


class Structure(unittest.TestCase):
    def test_garbage_text(self):
        self.assertIn("TF001", codes("hello world\nnot hcl\n"))

    def test_unbalanced_braces(self):
        src = 'resource "aws_instance" "x" {\n  ami = "a"\n'
        self.assertIn("TF001", codes(src))

    def test_extra_closing_brace(self):
        self.assertIn("TF001", codes("locals {\n  a = 1\n}\n}\n"))

    def test_resource_missing_label(self):
        src = 'resource "aws_instance" {\n  ami = "a"\n}\n'
        self.assertIn("TF001", codes(src))

    def test_empty_file_is_clean(self):
        self.assertEqual([], codes(""))

    def test_comment_only_file_is_clean(self):
        self.assertEqual([], codes("# nothing here\n// or here\n"))

    def test_unknown_top_level_block(self):
        src = 'resorce "aws_instance" "x" {\n  ami = "a"\n}\n'
        self.assertIn("TF068", codes(src))

    def test_known_top_level_blocks_ok(self):
        src = ('locals {\n  a = 1\n}\n'
               'moved {\n  from = aws_instance.a\n'
               '  to = aws_instance.b\n}\n')
        self.assertNotIn("TF068", codes(src))

    def test_duplicate_attribute(self):
        src = ('resource "aws_instance" "x" {\n'
               '  ami = "a"\n  ami = "b"\n}\n')
        self.assertIn("TF067", codes(src))

    def test_same_attr_in_different_blocks_ok(self):
        src = ('resource "aws_instance" "x" {\n  ami = "a"\n}\n'
               'resource "aws_instance" "y" {\n  ami = "b"\n}\n')
        self.assertNotIn("TF067", codes(src))

    def test_commented_out_trap_ignored(self):
        src = ('# cidr_blocks = ["0.0.0.0/0"]\n'
               '// password = "hunter2"\n'
               '/* acl = "public-read" */\n'
               'locals {\n  a = 1\n}\n')
        found = codes(src)
        self.assertNotIn("TF002", found)
        self.assertNotIn("TF017", found)
        self.assertNotIn("TF005", found)

    def test_block_comment_spanning_lines(self):
        src = ('/*\nresource "aws_s3_bucket" "x" {\n'
               '  acl = "public-read"\n}\n*/\n'
               'locals {\n  a = 1\n}\n')
        self.assertNotIn("TF005", codes(src))

    def test_braces_inside_string_ignored(self):
        src = 'locals {\n  a = "}{{{"\n  b = 2\n}\n'
        self.assertNotIn("TF001", codes(src))

    def test_heredoc_body_not_structure(self):
        src = ('resource "aws_instance" "x" {\n'
               '  ami = "a"\n'
               '  user_data = <<-EOT\n'
               '    echo "0.0.0.0/0 }"\n'
               '  EOT\n'
               '}\n')
        found = codes(src)
        self.assertNotIn("TF001", found)
        self.assertNotIn("TF002", found)

    def test_one_line_block(self):
        src = 'variable "region" { type = string }\n'
        self.assertNotIn("TF058", codes(src))
        self.assertNotIn("TF001", codes(src))


class SecurityGroups(unittest.TestCase):
    def sg(self, body):
        return ('resource "aws_security_group" "web" {\n'
                '  tags = { Name = "web" }\n%s\n}\n' % body)

    def test_open_ingress(self):
        src = self.sg('  ingress {\n    from_port = 443\n'
                      '    to_port = 443\n'
                      '    protocol = "tcp"\n'
                      '    cidr_blocks = ["0.0.0.0/0"]\n  }')
        self.assertIn("TF002", codes(src))

    def test_open_ssh_is_admin_port(self):
        src = self.sg('  ingress {\n    from_port = 22\n'
                      '    to_port = 22\n'
                      '    protocol = "tcp"\n'
                      '    cidr_blocks = ["0.0.0.0/0"]\n  }')
        self.assertIn("TF003", codes(src))

    def test_open_rdp_is_admin_port(self):
        src = self.sg('  ingress {\n    from_port = 3389\n'
                      '    to_port = 3389\n'
                      '    protocol = "tcp"\n'
                      '    cidr_blocks = ["0.0.0.0/0"]\n  }')
        self.assertIn("TF003", codes(src))

    def test_open_all_protocols_is_admin(self):
        src = self.sg('  ingress {\n    from_port = 0\n'
                      '    to_port = 0\n'
                      '    protocol = "-1"\n'
                      '    cidr_blocks = ["0.0.0.0/0"]\n  }')
        self.assertIn("TF003", codes(src))

    def test_open_https_not_admin(self):
        src = self.sg('  ingress {\n    from_port = 443\n'
                      '    to_port = 443\n'
                      '    protocol = "tcp"\n'
                      '    cidr_blocks = ["0.0.0.0/0"]\n  }')
        self.assertNotIn("TF003", codes(src))

    def test_restricted_ssh_ok(self):
        src = self.sg('  ingress {\n    from_port = 22\n'
                      '    to_port = 22\n'
                      '    protocol = "tcp"\n'
                      '    cidr_blocks = ["10.0.0.0/8"]\n  }')
        self.assertNotIn("TF002", codes(src))
        self.assertNotIn("TF003", codes(src))

    def test_ipv6_open_ingress(self):
        src = self.sg('  ingress {\n    from_port = 22\n'
                      '    to_port = 22\n'
                      '    protocol = "tcp"\n'
                      '    ipv6_cidr_blocks = ["::/0"]\n  }')
        self.assertIn("TF002", codes(src))
        self.assertIn("TF003", codes(src))

    def test_open_egress(self):
        src = self.sg('  egress {\n    from_port = 0\n'
                      '    to_port = 0\n'
                      '    protocol = "-1"\n'
                      '    cidr_blocks = ["0.0.0.0/0"]\n  }')
        self.assertIn("TF004", codes(src))

    def test_restricted_egress_ok(self):
        src = self.sg('  egress {\n    from_port = 443\n'
                      '    to_port = 443\n'
                      '    protocol = "tcp"\n'
                      '    cidr_blocks = ["10.0.0.0/8"]\n  }')
        self.assertNotIn("TF004", codes(src))

    def test_security_group_rule_resource(self):
        src = ('resource "aws_security_group_rule" "ssh" {\n'
               '  type = "ingress"\n  from_port = 22\n'
               '  to_port = 22\n  protocol = "tcp"\n'
               '  cidr_blocks = ["0.0.0.0/0"]\n}\n')
        self.assertIn("TF002", codes(src))
        self.assertIn("TF003", codes(src))

    def test_vpc_ingress_rule_resource(self):
        src = ('resource "aws_vpc_security_group_ingress_rule"'
               ' "ssh" {\n  from_port = 22\n  to_port = 22\n'
               '  ip_protocol = "tcp"\n'
               '  cidr_ipv4 = "0.0.0.0/0"\n}\n')
        self.assertIn("TF003", codes(src))

    def test_inline_ingress_list(self):
        src = ('resource "aws_security_group" "web" {\n'
               '  tags = { Name = "web" }\n'
               '  ingress = [{\n    from_port = 22\n'
               '    to_port = 22\n    protocol = "tcp"\n'
               '    cidr_blocks = ["0.0.0.0/0"]\n  }]\n}\n')
        self.assertIn("TF002", codes(src))
        self.assertIn("TF003", codes(src))

    def test_port_range_covering_ssh(self):
        src = self.sg('  ingress {\n    from_port = 0\n'
                      '    to_port = 65535\n'
                      '    protocol = "tcp"\n'
                      '    cidr_blocks = ["0.0.0.0/0"]\n  }')
        self.assertIn("TF003", codes(src))


class S3(unittest.TestCase):
    def test_public_read_acl(self):
        src = ('resource "aws_s3_bucket" "x" {\n'
               '  acl = "public-read"\n}\n')
        self.assertIn("TF005", codes(src))

    def test_public_read_write_acl(self):
        src = ('resource "aws_s3_bucket_acl" "x" {\n'
               '  acl = "public-read-write"\n}\n')
        self.assertIn("TF005", codes(src))

    def test_private_acl_ok(self):
        src = ('resource "aws_s3_bucket" "x" {\n'
               '  acl = "private"\n}\n')
        self.assertNotIn("TF005", codes(src))

    def test_missing_public_access_block(self):
        src = 'resource "aws_s3_bucket" "x" {\n  bucket = "b"\n}\n'
        self.assertIn("TF006", codes(src))

    def test_public_access_block_present_ok(self):
        src = ('resource "aws_s3_bucket" "x" {\n  bucket = "b"\n}\n'
               'resource "aws_s3_bucket_public_access_block" "x" {\n'
               '  block_public_acls = true\n'
               '  block_public_policy = true\n'
               '  ignore_public_acls = true\n'
               '  restrict_public_buckets = true\n}\n')
        self.assertNotIn("TF006", codes(src))
        self.assertNotIn("TF007", codes(src))

    def test_public_access_block_disabled_flag(self):
        src = ('resource "aws_s3_bucket_public_access_block" "x" {\n'
               '  block_public_policy = false\n}\n')
        self.assertIn("TF007", codes(src))

    def test_public_bucket_policy(self):
        src = ('resource "aws_s3_bucket_policy" "x" {\n'
               '  policy = jsonencode({\n'
               '    Statement = [{\n'
               '      Principal = "*"\n'
               '      Action = "s3:GetObject"\n'
               '    }]\n  })\n}\n')
        self.assertIn("TF008", codes(src))

    def test_scoped_bucket_policy_ok(self):
        src = ('resource "aws_s3_bucket_policy" "x" {\n'
               '  policy = jsonencode({\n'
               '    Statement = [{\n'
               '      Principal = { AWS = '
               '"arn:aws:iam::123456789012:root" }\n'
               '      Action = "s3:GetObject"\n'
               '    }]\n  })\n}\n')
        self.assertNotIn("TF008", codes(src))

    def test_force_destroy(self):
        src = ('resource "aws_s3_bucket" "x" {\n'
               '  force_destroy = true\n}\n')
        self.assertIn("TF037", codes(src))

    def test_force_destroy_false_ok(self):
        src = ('resource "aws_s3_bucket" "x" {\n'
               '  force_destroy = false\n}\n')
        self.assertNotIn("TF037", codes(src))

    def test_versioning_missing(self):
        src = 'resource "aws_s3_bucket" "x" {\n  bucket = "b"\n}\n'
        self.assertIn("TF059", codes(src))

    def test_versioning_enabled_ok(self):
        src = ('resource "aws_s3_bucket" "x" {\n  bucket = "b"\n}\n'
               'resource "aws_s3_bucket_versioning" "x" {\n'
               '  versioning_configuration {\n'
               '    status = "Enabled"\n  }\n}\n')
        self.assertNotIn("TF059", codes(src))
        self.assertNotIn("TF060", codes(src))

    def test_versioning_suspended(self):
        src = ('resource "aws_s3_bucket_versioning" "x" {\n'
               '  versioning_configuration {\n'
               '    status = "Suspended"\n  }\n}\n')
        self.assertIn("TF060", codes(src))

    def test_inline_versioning_disabled(self):
        src = ('resource "aws_s3_bucket" "x" {\n'
               '  versioning {\n    enabled = false\n  }\n}\n')
        self.assertIn("TF060", codes(src))


class Databases(unittest.TestCase):
    def db(self, body):
        return ('resource "aws_db_instance" "main" {\n'
                '  tags = { Name = "main" }\n%s\n}\n' % body)

    def test_ebs_unencrypted(self):
        src = ('resource "aws_ebs_volume" "x" {\n'
               '  encrypted = false\n}\n')
        self.assertIn("TF009", codes(src))

    def test_ebs_encrypted_ok(self):
        src = ('resource "aws_ebs_volume" "x" {\n'
               '  encrypted = true\n}\n')
        self.assertNotIn("TF009", codes(src))

    def test_rds_unencrypted(self):
        self.assertIn("TF010", codes(
            self.db("  storage_encrypted = false")))

    def test_rds_encrypted_ok(self):
        self.assertNotIn("TF010", codes(
            self.db("  storage_encrypted = true")))

    def test_rds_publicly_accessible(self):
        self.assertIn("TF011", codes(
            self.db("  publicly_accessible = true")))

    def test_rds_private_ok(self):
        self.assertNotIn("TF011", codes(
            self.db("  publicly_accessible = false")))

    def test_skip_final_snapshot(self):
        self.assertIn("TF012", codes(
            self.db("  skip_final_snapshot = true")))

    def test_final_snapshot_kept_ok(self):
        self.assertNotIn("TF012", codes(
            self.db("  skip_final_snapshot = false")))

    def test_deletion_protection_off(self):
        self.assertIn("TF013", codes(
            self.db("  deletion_protection = false")))

    def test_deletion_protection_on_ok(self):
        self.assertNotIn("TF013", codes(
            self.db("  deletion_protection = true")))

    def test_alb_deletion_protection_off(self):
        src = ('resource "aws_lb" "x" {\n'
               '  deletion_protection = false\n}\n')
        self.assertIn("TF013", codes(src))

    def test_backup_retention_zero(self):
        self.assertIn("TF050", codes(
            self.db("  backup_retention_period = 0")))

    def test_backup_retention_set_ok(self):
        self.assertNotIn("TF050", codes(
            self.db("  backup_retention_period = 7")))

    def test_multi_az_off(self):
        self.assertIn("TF051", codes(
            self.db("  multi_az = false")))

    def test_multi_az_on_ok(self):
        self.assertNotIn("TF051", codes(
            self.db("  multi_az = true")))

    def test_redshift_public(self):
        src = ('resource "aws_redshift_cluster" "x" {\n'
               '  publicly_accessible = true\n}\n')
        self.assertIn("TF011", codes(src))


class Iam(unittest.TestCase):
    def test_wildcard_action_jsonencode(self):
        src = ('resource "aws_iam_policy" "x" {\n'
               '  policy = jsonencode({\n'
               '    Statement = [{ Action = "*" }]\n'
               '  })\n}\n')
        self.assertIn("TF014", codes(src))

    def test_wildcard_action_list(self):
        src = ('resource "aws_iam_policy" "x" {\n'
               '  policy = jsonencode({\n'
               '    Statement = [{ Action = ["*"] }]\n'
               '  })\n}\n')
        self.assertIn("TF014", codes(src))

    def test_scoped_action_ok(self):
        src = ('resource "aws_iam_policy" "x" {\n'
               '  policy = jsonencode({\n'
               '    Statement = [{ Action = ["s3:GetObject"] }]\n'
               '  })\n}\n')
        self.assertNotIn("TF014", codes(src))

    def test_wildcard_resource(self):
        src = ('resource "aws_iam_policy" "x" {\n'
               '  policy = jsonencode({\n'
               '    Statement = [{ Resource = "*" }]\n'
               '  })\n}\n')
        self.assertIn("TF015", codes(src))

    def test_scoped_resource_ok(self):
        src = ('resource "aws_iam_policy" "x" {\n'
               '  policy = jsonencode({\n'
               '    Statement = [{ Resource = '
               '"arn:aws:s3:::b/*" }]\n  })\n}\n')
        self.assertNotIn("TF015", codes(src))

    def test_notaction(self):
        src = ('resource "aws_iam_policy" "x" {\n'
               '  policy = jsonencode({\n'
               '    Statement = [{ NotAction = '
               '["iam:CreateUser"] }]\n  })\n}\n')
        self.assertIn("TF016", codes(src))

    def test_wildcard_in_heredoc_policy(self):
        src = ('resource "aws_iam_policy" "x" {\n'
               '  policy = <<-JSON\n'
               '    {"Statement": [{"Action": "*", '
               '"Resource": "*"}]}\n'
               '  JSON\n}\n')
        found = codes(src)
        self.assertIn("TF014", found)
        self.assertIn("TF015", found)

    def test_policy_document_wildcard_actions(self):
        src = ('data "aws_iam_policy_document" "x" {\n'
               '  statement {\n    actions = ["*"]\n  }\n}\n')
        self.assertIn("TF014", codes(src))

    def test_policy_document_wildcard_resources(self):
        src = ('data "aws_iam_policy_document" "x" {\n'
               '  statement {\n    resources = ["*"]\n  }\n}\n')
        self.assertIn("TF015", codes(src))

    def test_policy_document_not_actions(self):
        src = ('data "aws_iam_policy_document" "x" {\n'
               '  statement {\n'
               '    not_actions = ["iam:CreateUser"]\n  }\n}\n')
        self.assertIn("TF016", codes(src))

    def test_policy_document_scoped_ok(self):
        src = ('data "aws_iam_policy_document" "x" {\n'
               '  statement {\n'
               '    actions = ["s3:GetObject"]\n'
               '    resources = ["arn:aws:s3:::b/*"]\n'
               '  }\n}\n')
        found = codes(src)
        self.assertNotIn("TF014", found)
        self.assertNotIn("TF015", found)
        self.assertNotIn("TF016", found)

    def test_iam_access_key_resource(self):
        src = ('resource "aws_iam_access_key" "x" {\n'
               '  user = "deploy"\n}\n')
        self.assertIn("TF066", codes(src))


class Secrets(unittest.TestCase):
    def test_hardcoded_password(self):
        src = ('resource "aws_db_instance" "x" {\n'
               '  password = "hunter2"\n}\n')
        self.assertIn("TF017", codes(src))

    def test_password_from_variable_ok(self):
        src = ('resource "aws_db_instance" "x" {\n'
               '  password = var.db_password\n}\n')
        self.assertNotIn("TF017", codes(src))

    def test_master_password_literal(self):
        src = ('resource "aws_rds_cluster" "x" {\n'
               '  master_password = "hunter2"\n}\n')
        self.assertIn("TF017", codes(src))

    def test_aws_access_key_id(self):
        src = 'locals {\n  key = "AKIAIOSFODNN7EXAMPLE"\n}\n'
        self.assertIn("TF018", codes(src))

    def test_no_access_key_ok(self):
        src = 'locals {\n  key = var.access_key_id\n}\n'
        self.assertNotIn("TF018", codes(src))

    def test_hardcoded_secret_key(self):
        src = ('provider "aws" {\n'
               '  secret_key = "abc123"\n}\n')
        self.assertIn("TF019", codes(src))

    def test_secret_key_from_variable_ok(self):
        src = ('provider "aws" {\n'
               '  secret_key = var.secret_key\n}\n')
        self.assertNotIn("TF019", codes(src))

    def test_hardcoded_api_key(self):
        src = 'locals {\n  api_key = "sk-live-123"\n}\n'
        self.assertIn("TF019", codes(src))

    def test_private_key_file(self):
        src = 'locals {\n  key = file("keys/prod.pem")\n}\n'
        self.assertIn("TF054", codes(src))

    def test_public_key_file_ok(self):
        src = ('resource "aws_key_pair" "x" {\n'
               '  public_key = file("keys/prod.pub")\n}\n')
        self.assertNotIn("TF054", codes(src))

    def test_templatefile_with_secret(self):
        src = ('resource "aws_instance" "x" {\n'
               '  user_data = templatefile("boot.tftpl", '
               '{ db_password = var.db_password })\n}\n')
        self.assertIn("TF055", codes(src))

    def test_templatefile_without_secret_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  user_data = templatefile("boot.tftpl", '
               '{ region = var.region })\n}\n')
        self.assertNotIn("TF055", codes(src))

    def test_user_data_inline_secret(self):
        src = ('resource "aws_instance" "x" {\n'
               '  user_data = "export APP_SECRET=abc123"\n}\n')
        self.assertIn("TF056", codes(src))

    def test_user_data_heredoc_secret(self):
        src = ('resource "aws_instance" "x" {\n'
               '  user_data = <<-EOT\n'
               '    export APP_SECRET=abc123\n'
               '  EOT\n}\n')
        self.assertIn("TF056", codes(src))

    def test_user_data_secret_from_reference_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  user_data = <<-EOT\n'
               '    export APP_SECRET=$APP_SECRET\n'
               '    aws secretsmanager get-secret-value\n'
               '  EOT\n}\n')
        self.assertNotIn("TF056", codes(src))


class VariablesAndOutputs(unittest.TestCase):
    def test_secret_variable_default(self):
        src = ('variable "db_password" {\n  type = string\n'
               '  sensitive = true\n'
               '  default = "hunter2"\n}\n')
        self.assertIn("TF022", codes(src))

    def test_secret_variable_no_default_ok(self):
        src = ('variable "db_password" {\n  type = string\n'
               '  sensitive = true\n}\n')
        self.assertNotIn("TF022", codes(src))

    def test_plain_variable_default_ok(self):
        src = ('variable "region" {\n  type = string\n'
               '  default = "us-east-1"\n}\n')
        self.assertNotIn("TF022", codes(src))

    def test_secret_variable_not_sensitive(self):
        src = 'variable "api_token" {\n  type = string\n}\n'
        self.assertIn("TF023", codes(src))

    def test_secret_variable_sensitive_ok(self):
        src = ('variable "api_token" {\n  type = string\n'
               '  sensitive = true\n}\n')
        self.assertNotIn("TF023", codes(src))

    def test_variable_no_type(self):
        src = 'variable "region" {\n  default = "us-east-1"\n}\n'
        self.assertIn("TF058", codes(src))

    def test_variable_with_type_ok(self):
        src = 'variable "region" {\n  type = string\n}\n'
        self.assertNotIn("TF058", codes(src))

    def test_quoted_type(self):
        src = 'variable "names" {\n  type = "list"\n}\n'
        self.assertIn("TF040", codes(src))

    def test_unquoted_type_ok(self):
        src = 'variable "names" {\n  type = list(string)\n}\n'
        self.assertNotIn("TF040", codes(src))

    def test_sensitive_output_not_marked(self):
        src = ('output "pw" {\n'
               '  value = aws_db_instance.main.password\n}\n')
        self.assertIn("TF020", codes(src))

    def test_sensitive_output_marked_ok(self):
        src = ('output "pw" {\n'
               '  value = aws_db_instance.main.password\n'
               '  sensitive = true\n}\n')
        self.assertNotIn("TF020", codes(src))

    def test_plain_output_ok(self):
        src = ('output "endpoint" {\n'
                '  value = aws_db_instance.main.endpoint\n}\n')
        self.assertNotIn("TF020", codes(src))

    def test_iam_key_secret_output(self):
        src = ('output "secret" {\n'
               '  value = aws_iam_access_key.deploy.secret\n}\n')
        self.assertIn("TF021", codes(src))

    def test_iam_key_secret_output_sensitive_ok(self):
        src = ('output "secret" {\n'
               '  value = aws_iam_access_key.deploy.secret\n'
               '  sensitive = true\n}\n')
        self.assertNotIn("TF021", codes(src))


class TerraformBlock(unittest.TestCase):
    def test_provider_without_version(self):
        src = 'provider "aws" {\n  region = "us-east-1"\n}\n'
        self.assertIn("TF024", codes(src))

    def test_required_providers_without_version(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  required_providers {\n'
               '    aws = { source = "hashicorp/aws" }\n'
               '  }\n}\n')
        self.assertIn("TF024", codes(src))

    def test_pinned_provider_ok(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  required_providers {\n    aws = {\n'
               '      source = "hashicorp/aws"\n'
               '      version = "~> 5.0"\n    }\n  }\n}\n'
               'provider "aws" {\n  region = "us-east-1"\n}\n')
        self.assertNotIn("TF024", codes(src))

    def test_unbounded_provider_version(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  required_providers {\n    aws = {\n'
               '      source = "hashicorp/aws"\n'
               '      version = ">= 5.0"\n    }\n  }\n}\n')
        self.assertIn("TF025", codes(src))

    def test_bounded_provider_version_ok(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  required_providers {\n    aws = {\n'
               '      source = "hashicorp/aws"\n'
               '      version = ">= 5.0, < 6.0"\n'
               '    }\n  }\n}\n')
        self.assertNotIn("TF025", codes(src))

    def test_missing_required_version(self):
        src = 'terraform {\n  backend "local" {}\n}\n'
        self.assertIn("TF026", codes(src))

    def test_required_version_present_ok(self):
        src = 'terraform {\n  required_version = ">= 1.5"\n}\n'
        self.assertNotIn("TF026", codes(src))

    def test_variables_only_file_no_required_version(self):
        src = 'variable "region" {\n  type = string\n}\n'
        self.assertNotIn("TF026", codes(src))

    def test_backend_s3_unencrypted(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  backend "s3" {\n    bucket = "b"\n'
               '    dynamodb_table = "locks"\n  }\n}\n')
        self.assertIn("TF027", codes(src))

    def test_backend_s3_encrypted_ok(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  backend "s3" {\n    bucket = "b"\n'
               '    encrypt = true\n'
               '    dynamodb_table = "locks"\n  }\n}\n')
        self.assertNotIn("TF027", codes(src))
        self.assertNotIn("TF028", codes(src))

    def test_backend_s3_no_locking(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  backend "s3" {\n    bucket = "b"\n'
               '    encrypt = true\n  }\n}\n')
        self.assertIn("TF028", codes(src))

    def test_backend_s3_use_lockfile_ok(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  backend "s3" {\n    bucket = "b"\n'
               '    encrypt = true\n'
               '    use_lockfile = true\n  }\n}\n')
        self.assertNotIn("TF028", codes(src))

    def test_backend_uses_variable(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  backend "s3" {\n'
               '    bucket = var.state_bucket\n'
               '    encrypt = true\n'
               '    use_lockfile = true\n  }\n}\n')
        self.assertIn("TF029", codes(src))

    def test_backend_uses_workspace(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  backend "s3" {\n    bucket = "b"\n'
               '    key = "${terraform.workspace}/state"\n'
               '    encrypt = true\n'
               '    use_lockfile = true\n  }\n}\n')
        self.assertIn("TF029", codes(src))

    def test_backend_literal_ok(self):
        src = ('terraform {\n  required_version = ">= 1.5"\n'
               '  backend "s3" {\n    bucket = "b"\n'
               '    key = "prod/state"\n'
               '    encrypt = true\n'
               '    use_lockfile = true\n  }\n}\n')
        self.assertNotIn("TF029", codes(src))


class Modules(unittest.TestCase):
    def test_git_module_main_ref(self):
        src = ('module "vpc" {\n'
               '  source = "git::https://github.com/acme/vpc.git?ref=main"\n}\n')
        self.assertIn("TF030", codes(src))

    def test_git_module_no_ref(self):
        src = ('module "vpc" {\n'
               '  source = "git::https://github.com/acme/vpc.git"\n}\n')
        self.assertIn("TF030", codes(src))

    def test_git_module_tag_ref_ok(self):
        src = ('module "vpc" {\n'
               '  source = "git::https://github.com/acme/vpc.git?ref=v1.2.3"\n}\n')
        self.assertNotIn("TF030", codes(src))

    def test_git_module_sha_ref_ok(self):
        src = ('module "vpc" {\n'
               '  source = "git::https://github.com/acme/vpc.git?ref='
               + "a" * 40 + '"\n}\n')
        self.assertNotIn("TF030", codes(src))

    def test_registry_module_no_version(self):
        src = ('module "vpc" {\n'
               '  source = "terraform-aws-modules/vpc/aws"\n}\n')
        self.assertIn("TF031", codes(src))

    def test_registry_module_pinned_ok(self):
        src = ('module "vpc" {\n'
               '  source = "terraform-aws-modules/vpc/aws"\n'
               '  version = "~> 5.0"\n}\n')
        self.assertNotIn("TF031", codes(src))

    def test_registry_module_unbounded_version(self):
        src = ('module "vpc" {\n'
               '  source = "terraform-aws-modules/vpc/aws"\n'
               '  version = ">= 5.0"\n}\n')
        self.assertIn("TF031", codes(src))

    def test_local_module_ok(self):
        src = 'module "vpc" {\n  source = "./modules/vpc"\n}\n'
        found = codes(src)
        self.assertNotIn("TF030", found)
        self.assertNotIn("TF031", found)

    def test_http_module_source(self):
        src = ('module "legacy" {\n'
               '  source = "http://example.com/mod.tar.gz"\n}\n')
        self.assertIn("TF043", codes(src))

    def test_https_module_source_ok(self):
        src = ('module "legacy" {\n'
               '  source = "https://example.com/mod.tar.gz"\n'
               '  version = "1.0.0"\n}\n')
        self.assertNotIn("TF043", codes(src))


class Provisioners(unittest.TestCase):
    def test_local_exec(self):
        src = ('resource "aws_instance" "x" {\n'
               '  provisioner "local-exec" {\n'
               '    command = "echo hi"\n  }\n}\n')
        self.assertIn("TF032", codes(src))

    def test_remote_exec(self):
        src = ('resource "aws_instance" "x" {\n'
               '  provisioner "remote-exec" {\n'
               '    inline = ["echo hi"]\n  }\n}\n')
        self.assertIn("TF033", codes(src))

    def test_no_provisioner_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  ami = "a"\n  tags = { Name = "x" }\n}\n')
        found = codes(src)
        self.assertNotIn("TF032", found)
        self.assertNotIn("TF033", found)

    def test_on_failure_continue(self):
        src = ('resource "aws_instance" "x" {\n'
               '  provisioner "local-exec" {\n'
               '    command = "echo hi"\n'
               '    on_failure = continue\n  }\n}\n')
        self.assertIn("TF034", codes(src))

    def test_on_failure_fail_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  provisioner "local-exec" {\n'
               '    command = "echo hi"\n'
               '    on_failure = fail\n  }\n}\n')
        self.assertNotIn("TF034", codes(src))

    def test_null_resource_no_triggers(self):
        src = ('resource "null_resource" "seed" {\n'
               '  provisioner "local-exec" {\n'
               '    command = "echo hi"\n  }\n}\n')
        self.assertIn("TF035", codes(src))

    def test_null_resource_with_triggers_ok(self):
        src = ('resource "null_resource" "seed" {\n'
               '  triggers = { version = "1" }\n}\n')
        self.assertNotIn("TF035", codes(src))

    def test_ignore_changes_all(self):
        src = ('resource "aws_instance" "x" {\n'
               '  lifecycle {\n'
               '    ignore_changes = all\n  }\n}\n')
        self.assertIn("TF036", codes(src))

    def test_ignore_changes_list_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  lifecycle {\n'
               '    ignore_changes = [tags]\n  }\n}\n')
        self.assertNotIn("TF036", codes(src))

    def test_external_data_source(self):
        src = ('data "external" "sha" {\n'
               '  program = ["bash", "-c", "echo hi"]\n}\n')
        self.assertIn("TF042", codes(src))

    def test_normal_data_source_ok(self):
        src = 'data "aws_ami" "ubuntu" {\n  most_recent = true\n}\n'
        self.assertNotIn("TF042", codes(src))


class Resources(unittest.TestCase):
    def test_count_over_list(self):
        src = ('resource "aws_instance" "x" {\n'
               '  count = length(var.names)\n}\n')
        self.assertIn("TF038", codes(src))

    def test_count_literal_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  count = 3\n}\n')
        self.assertNotIn("TF038", codes(src))

    def test_count_conditional_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  count = var.enabled ? 1 : 0\n}\n')
        self.assertNotIn("TF038", codes(src))

    def test_for_each_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  for_each = toset(var.names)\n}\n')
        self.assertNotIn("TF038", codes(src))

    def test_depends_on_overuse(self):
        src = ('resource "null_resource" "x" {\n'
               '  triggers = { v = "1" }\n'
               '  depends_on = [aws_instance.a, '
               'aws_instance.b, aws_s3_bucket.c, '
               'aws_db_instance.d]\n}\n')
        self.assertIn("TF041", codes(src))

    def test_depends_on_single_ok(self):
        src = ('resource "null_resource" "x" {\n'
               '  triggers = { v = "1" }\n'
               '  depends_on = [aws_db_instance.d]\n}\n')
        self.assertNotIn("TF041", codes(src))

    def test_missing_tags(self):
        src = ('resource "aws_instance" "x" {\n'
               '  ami = "a"\n}\n')
        self.assertIn("TF057", codes(src))

    def test_tags_present_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  ami = "a"\n  tags = { Name = "x" }\n}\n')
        self.assertNotIn("TF057", codes(src))

    def test_default_tags_ok(self):
        src = ('provider "aws" {\n  region = "us-east-1"\n'
               '  default_tags {\n'
               '    tags = { Owner = "x" }\n  }\n}\n'
               'resource "aws_instance" "x" {\n'
               '  ami = "a"\n}\n')
        self.assertNotIn("TF057", codes(src))

    def test_prevent_destroy_missing(self):
        src = ('resource "aws_db_instance" "x" {\n'
               '  tags = { Name = "x" }\n}\n')
        self.assertIn("TF061", codes(src))

    def test_prevent_destroy_present_ok(self):
        src = ('resource "aws_db_instance" "x" {\n'
               '  tags = { Name = "x" }\n'
               '  lifecycle {\n'
               '    prevent_destroy = true\n  }\n}\n')
        self.assertNotIn("TF061", codes(src))

    def test_create_before_destroy_missing(self):
        src = ('resource "aws_launch_configuration" "x" {\n'
               '  image_id = "ami-1"\n}\n')
        self.assertIn("TF062", codes(src))

    def test_create_before_destroy_present_ok(self):
        src = ('resource "aws_launch_configuration" "x" {\n'
               '  image_id = "ami-1"\n'
               '  lifecycle {\n'
               '    create_before_destroy = true\n  }\n}\n')
        self.assertNotIn("TF062", codes(src))

    def test_random_password_too_short(self):
        src = ('resource "random_password" "x" {\n'
               '  length = 8\n}\n')
        self.assertIn("TF052", codes(src))

    def test_random_password_long_ok(self):
        src = ('resource "random_password" "x" {\n'
               '  length = 24\n}\n')
        self.assertNotIn("TF052", codes(src))

    def test_tls_private_key(self):
        src = ('resource "tls_private_key" "x" {\n'
               '  algorithm = "RSA"\n}\n')
        self.assertIn("TF053", codes(src))


class ComputeAndNetwork(unittest.TestCase):
    def test_public_ip(self):
        src = ('resource "aws_instance" "x" {\n'
               '  associate_public_ip_address = true\n}\n')
        self.assertIn("TF046", codes(src))

    def test_no_public_ip_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  associate_public_ip_address = false\n}\n')
        self.assertNotIn("TF046", codes(src))

    def test_imdsv1_optional(self):
        src = ('resource "aws_instance" "x" {\n'
               '  metadata_options {\n'
               '    http_tokens = "optional"\n  }\n}\n')
        self.assertIn("TF047", codes(src))

    def test_imdsv2_required_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  metadata_options {\n'
               '    http_tokens = "required"\n  }\n}\n')
        self.assertNotIn("TF047", codes(src))

    def test_metadata_options_without_tokens(self):
        src = ('resource "aws_instance" "x" {\n'
               '  metadata_options {\n'
               '    http_endpoint = "enabled"\n  }\n}\n')
        self.assertIn("TF047", codes(src))

    def test_root_volume_unencrypted(self):
        src = ('resource "aws_instance" "x" {\n'
               '  root_block_device {\n'
               '    encrypted = false\n  }\n}\n')
        self.assertIn("TF048", codes(src))

    def test_root_volume_encrypted_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  root_block_device {\n'
               '    encrypted = true\n  }\n}\n')
        self.assertNotIn("TF048", codes(src))

    def test_cloudfront_allow_all(self):
        src = ('resource "aws_cloudfront_distribution" "x" {\n'
               '  default_cache_behavior {\n'
               '    viewer_protocol_policy = "allow-all"\n'
               '  }\n}\n')
        self.assertIn("TF044", codes(src))

    def test_cloudfront_redirect_ok(self):
        src = ('resource "aws_cloudfront_distribution" "x" {\n'
               '  default_cache_behavior {\n'
               '    viewer_protocol_policy = '
               '"redirect-to-https"\n  }\n}\n')
        self.assertNotIn("TF044", codes(src))

    def test_alb_http_listener_forward(self):
        src = ('resource "aws_lb_listener" "http" {\n'
               '  port = 80\n  protocol = "HTTP"\n'
               '  default_action {\n'
               '    type = "forward"\n  }\n}\n')
        self.assertIn("TF045", codes(src))

    def test_alb_http_listener_redirect_ok(self):
        src = ('resource "aws_lb_listener" "http" {\n'
               '  port = 80\n  protocol = "HTTP"\n'
               '  default_action {\n'
               '    type = "redirect"\n'
               '    redirect {\n      port = "443"\n'
               '      protocol = "HTTPS"\n'
               '      status_code = "HTTP_301"\n'
               '    }\n  }\n}\n')
        self.assertNotIn("TF045", codes(src))

    def test_alb_https_listener_ok(self):
        src = ('resource "aws_lb_listener" "https" {\n'
               '  port = 443\n  protocol = "HTTPS"\n'
               '  default_action {\n'
               '    type = "forward"\n  }\n}\n')
        self.assertNotIn("TF045", codes(src))

    def test_eks_public_endpoint_open(self):
        src = ('resource "aws_eks_cluster" "x" {\n'
               '  vpc_config {\n'
               '    endpoint_public_access = true\n'
               '    public_access_cidrs = ["0.0.0.0/0"]\n'
               '  }\n}\n')
        self.assertIn("TF049", codes(src))

    def test_eks_public_endpoint_default_open(self):
        src = ('resource "aws_eks_cluster" "x" {\n'
               '  vpc_config {\n'
               '    subnet_ids = ["subnet-1"]\n  }\n}\n')
        self.assertIn("TF049", codes(src))

    def test_eks_private_endpoint_ok(self):
        src = ('resource "aws_eks_cluster" "x" {\n'
               '  vpc_config {\n'
               '    endpoint_public_access = false\n'
               '    endpoint_private_access = true\n'
               '  }\n}\n')
        self.assertNotIn("TF049", codes(src))

    def test_eks_public_endpoint_restricted_ok(self):
        src = ('resource "aws_eks_cluster" "x" {\n'
               '  vpc_config {\n'
               '    endpoint_public_access = true\n'
               '    public_access_cidrs = ["10.0.0.0/8"]\n'
               '  }\n}\n')
        self.assertNotIn("TF049", codes(src))


class Expressions(unittest.TestCase):
    def test_interpolation_only(self):
        src = 'locals {\n  name = "${var.name}"\n}\n'
        self.assertIn("TF039", codes(src))

    def test_bare_reference_ok(self):
        src = 'locals {\n  name = var.name\n}\n'
        self.assertNotIn("TF039", codes(src))

    def test_template_with_suffix_ok(self):
        src = 'locals {\n  name = "${var.name}-prod"\n}\n'
        self.assertNotIn("TF039", codes(src))

    def test_element_wrap_around(self):
        src = ('resource "aws_instance" "x" {\n'
               '  count = 3\n'
               '  subnet_id = element(var.subnets, '
               'count.index)\n}\n')
        self.assertIn("TF063", codes(src))

    def test_element_fixed_index_ok(self):
        src = 'locals {\n  first = element(var.subnets, 0)\n}\n'
        self.assertNotIn("TF063", codes(src))

    def test_direct_index_ok(self):
        src = ('resource "aws_instance" "x" {\n'
               '  count = 3\n'
               '  subnet_id = var.subnets[count.index]\n}\n')
        self.assertNotIn("TF063", codes(src))

    def test_lookup_no_default(self):
        src = 'locals {\n  ami = lookup(var.amis, var.region)\n}\n'
        self.assertIn("TF064", codes(src))

    def test_lookup_with_default_ok(self):
        src = ('locals {\n  ami = lookup(var.amis, '
               'var.region, "ami-default")\n}\n')
        self.assertNotIn("TF064", codes(src))

    def test_try_masking_null(self):
        src = 'locals {\n  name = try(var.names[0], null)\n}\n'
        self.assertIn("TF065", codes(src))

    def test_try_masking_empty_string(self):
        src = 'locals {\n  name = try(var.names[0], "")\n}\n'
        self.assertIn("TF065", codes(src))

    def test_try_with_real_fallback_ok(self):
        src = ('locals {\n  name = try(var.names[0], '
               '"default-name")\n}\n')
        self.assertNotIn("TF065", codes(src))


class CleanFile(unittest.TestCase):
    def test_fully_clean(self):
        self.assertEqual([], scan_text(CLEAN))

    def test_rule_table_consistent(self):
        self.assertEqual(set(RULES), set(SEVERITIES))
        for code, slug in RULES.items():
            self.assertRegex(code, r"^TF\d{3}$")
            self.assertRegex(slug, r"^[a-z0-9-]+$")
            self.assertIn(SEVERITIES[code],
                          ("error", "warning", "info"))

    def test_finding_format(self):
        findings = scan_text(
            'resource "aws_s3_bucket" "x" {\n'
            '  acl = "public-read"\n}\n',
            filename="main.tf")
        public = [f for f in findings if f.code == "TF005"]
        self.assertEqual(1, len(public))
        self.assertTrue(str(public[0]).startswith(
            "main.tf:2:2: error TF005 s3-public-acl: "))

    def test_findings_sorted_by_line(self):
        findings = scan_text(CLEAN.replace(
            'acl = "private"', 'acl = "public-read"')
            if False else
            'resource "aws_s3_bucket" "x" {\n'
            '  force_destroy = true\n'
            '  acl = "public-read"\n}\n')
        lines = [f.line for f in findings]
        self.assertEqual(sorted(lines), lines)


class Cli(unittest.TestCase):
    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "main.tf", CLEAN)
            rc, out, _err = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_warning_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "main.tf",
                'resource "aws_s3_bucket" "x" {\n'
                '  force_destroy = true\n}\n')
            rc, out, _err = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("TF037", out)

    def test_info_only_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "main.tf",
                'variable "region" {\n  default = "x"\n}\n')
            rc, out, _err = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("TF058", out)

    def test_missing_file_exit_2(self):
        rc, _out, err = run_cli(["/nonexistent/main.tf"])
        self.assertEqual(2, rc)
        self.assertIn("no such file", err)

    def test_no_paths_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(2, ctx.exception.code)

    def test_stdin(self):
        rc, out, _err = run_cli(
            ["-"],
            stdin_text='resource "aws_s3_bucket" "x" {\n'
                       '  acl = "public-read"\n}\n')
        self.assertEqual(1, rc)
        self.assertIn("<stdin>", out)
        self.assertIn("TF005", out)

    def test_stdin_clean(self):
        rc, out, _err = run_cli(["-"], stdin_text=CLEAN)
        self.assertEqual(0, rc)
        self.assertIn("0 error(s)", out)

    def test_stdin_garbage(self):
        rc, out, _err = run_cli(["-"],
                                stdin_text="not terraform\n")
        self.assertEqual(1, rc)
        self.assertIn("TF001", out)

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "main.tf",
                'resource "aws_s3_bucket" "x" {\n'
                '  acl = "public-read"\n}\n')
            rc, out, _err = run_cli(["--json", path])
        self.assertEqual(1, rc)
        payload = json.loads(out)
        self.assertEqual(1, payload["files"])
        self.assertGreaterEqual(payload["summary"]["error"], 1)
        finding = [f for f in payload["findings"]
                   if f["code"] == "TF005"][0]
        self.assertEqual("s3-public-acl", finding["rule"])
        self.assertEqual(2, finding["line"])

    def test_format_json(self):
        rc, out, _err = run_cli(["--format", "json", "-"],
                                stdin_text=CLEAN)
        self.assertEqual(0, rc)
        self.assertEqual([], json.loads(out)["findings"])

    def test_format_text(self):
        rc, out, _err = run_cli(["--format", "text", "-"],
                                stdin_text=CLEAN)
        self.assertEqual(0, rc)
        self.assertIn("terraform-traps:", out)

    def test_min_severity_warning_drops_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "main.tf",
                'variable "region" {\n  default = "x"\n}\n')
            rc, out, _err = run_cli(
                ["--min-severity", "warning", path])
        self.assertEqual(0, rc)
        self.assertNotIn("TF058", out)

    def test_min_severity_error_filters_warning_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "main.tf",
                'resource "aws_s3_bucket" "x" {\n'
                '  force_destroy = true\n}\n')
            rc, out, _err = run_cli(
                ["--min-severity", "error", path])
        self.assertEqual(0, rc)
        self.assertNotIn("TF037", out)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "main.tf", CLEAN)
            self.write(tmp, "modules/app/main.tf",
                       'resource "aws_s3_bucket" "x" {\n'
                       '  acl = "public-read"\n}\n')
            self.write(tmp, "notes.txt",
                       'acl = "public-read"\n')
            rc, out, _err = run_cli([tmp])
        self.assertEqual(1, rc)
        self.assertIn("2 file(s)", out)
        self.assertIn("TF005", out)

    def test_directory_scan_skips_terraform_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "main.tf", CLEAN)
            self.write(tmp, ".terraform/modules/x/main.tf",
                       'resource "aws_s3_bucket" "x" {\n'
                       '  acl = "public-read"\n}\n')
            rc, out, _err = run_cli([tmp])
        self.assertEqual(0, rc)
        self.assertIn("1 file(s)", out)

    def test_empty_directory_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, err = run_cli([tmp])
        self.assertEqual(2, rc)
        self.assertIn("no *.tf files", err)

    def test_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            one = self.write(tmp, "a.tf", CLEAN)
            two = self.write(tmp, "b.tf",
                             'variable "x" {\n  type = string\n}\n')
            rc, out, _err = run_cli([one, two])
        self.assertEqual(0, rc)
        self.assertIn("2 file(s)", out)

    def test_scan_file_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "main.tf",
                'resource "aws_s3_bucket" "x" {\n'
                '  acl = "public-read"\n}\n')
            findings = scan_file(path)
        self.assertIn("TF005", [f.code for f in findings])
        self.assertTrue(all(f.file == path for f in findings))

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(0, ctx.exception.code)

    def test_help_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--help"])
        self.assertEqual(0, ctx.exception.code)


if __name__ == "__main__":
    unittest.main()

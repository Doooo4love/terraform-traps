"""Scan Terraform files for traps that nothing complains about.

A ``.tf`` file looks declarative and safe, and the failures
live in what the defaults and the addressing scheme quietly
do. A security group with ``cidr_blocks = ["0.0.0.0/0"]`` and
port 22 is valid HCL, passes ``terraform validate``, applies
cleanly, and puts SSH on the public internet for every
scanner on earth to find within the hour. ``acl =
"public-read"`` on a bucket is one line that publishes its
contents. ``count = length(var.names)`` numbers instances by
position, so removing the first name from the list renumbers
every instance after it, and the next apply destroys and
recreates machines that did not change. A password typed
into a ``.tf`` file is in git history forever and in the
state file in plain text, because state records attribute
values as they are. ``skip_final_snapshot = true`` and
``deletion_protection = false`` together mean one mistaken
destroy takes the database and its last snapshot with it.
None of these make the configuration invalid. Most make the
plan look routine. Several only matter on the worst day.

terraform-traps reads HCL line by line, tracking blocks and
attributes (comments and heredoc bodies are handled, strings
are not mistaken for structure), and flags the shapes that
produce those bugs, explaining in plain English what
Terraform or the cloud actually does with the configuration
and what to write instead: restrict the CIDR, block public
access, use ``for_each`` over a map, mark the output
sensitive, pin the provider. Point it at files, a directory,
or stdin. Standard-library Python 3.9+, no dependencies, and
in particular no HCL parser library: the scanner is
block-aware and deliberately narrow, which the limitations
in the README are honest about.

It complements Checkov, tfsec/trivy and tflint; it does not
replace them. Those tools parse HCL properly, evaluate
variables and modules, and carry large policy libraries. If
you can run them, run them. What this gives you is a
zero-install pass that runs anywhere Python runs, with no
downloads and no configuration, that puts the security traps
and the correctness traps in one list: the open security
group and the public bucket next to the ``count``
renumbering, the interpolation-only expression, the quoted
type constraint, the duplicate attribute Terraform rejects.
Detection is shape-based and per-file, so a value that
arrives through a variable, a module output or another file
in the same directory can be missed, and a safeguard defined
in a sibling file (a public access block, say) is not seen.
Restricted CIDRs, ``encrypted = true``, ``sensitive = true``
outputs and pinned provider versions are left alone, because
all of those are fine.
"""

import argparse
import json
import os
import re
import sys
from typing import NamedTuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Stable rule codes. The slug is the human-readable name; the
# code never changes once shipped, so CI baselines can key
# on it.
RULES = {
    "TF001": "invalid-terraform-structure",
    "TF002": "sg-ingress-open-world",
    "TF003": "sg-admin-port-open-world",
    "TF004": "sg-egress-open-world",
    "TF005": "s3-public-acl",
    "TF006": "s3-public-access-block-missing",
    "TF007": "s3-public-access-block-disabled",
    "TF008": "s3-public-bucket-policy",
    "TF009": "ebs-volume-unencrypted",
    "TF010": "rds-storage-unencrypted",
    "TF011": "rds-publicly-accessible",
    "TF012": "skip-final-snapshot",
    "TF013": "deletion-protection-disabled",
    "TF014": "iam-policy-wildcard-action",
    "TF015": "iam-policy-wildcard-resource",
    "TF016": "iam-policy-notaction",
    "TF017": "hardcoded-password",
    "TF018": "hardcoded-aws-access-key",
    "TF019": "hardcoded-secret-attribute",
    "TF020": "sensitive-output-not-marked",
    "TF021": "iam-access-key-secret-output",
    "TF022": "variable-secret-default",
    "TF023": "variable-secret-not-sensitive",
    "TF024": "provider-version-unpinned",
    "TF025": "provider-version-unbounded",
    "TF026": "missing-required-version",
    "TF027": "backend-s3-unencrypted",
    "TF028": "backend-s3-no-locking",
    "TF029": "backend-uses-variables",
    "TF030": "module-source-unpinned-ref",
    "TF031": "module-version-unpinned",
    "TF032": "provisioner-local-exec",
    "TF033": "provisioner-remote-exec",
    "TF034": "provisioner-on-failure-continue",
    "TF035": "null-resource-no-triggers",
    "TF036": "lifecycle-ignore-changes-all",
    "TF037": "s3-force-destroy",
    "TF038": "count-over-list",
    "TF039": "interpolation-only-expression",
    "TF040": "quoted-type-constraint",
    "TF041": "depends-on-overuse",
    "TF042": "external-data-source",
    "TF043": "http-source-url",
    "TF044": "cloudfront-allow-all",
    "TF045": "alb-http-listener-no-redirect",
    "TF046": "ec2-public-ip",
    "TF047": "imdsv1-allowed",
    "TF048": "root-volume-unencrypted",
    "TF049": "eks-public-endpoint-open",
    "TF050": "rds-backup-retention-zero",
    "TF051": "rds-multi-az-disabled",
    "TF052": "random-password-too-short",
    "TF053": "tls-private-key-in-state",
    "TF054": "private-key-file-read",
    "TF055": "templatefile-with-secret",
    "TF056": "user-data-hardcoded-secret",
    "TF057": "missing-tags",
    "TF058": "variable-no-type",
    "TF059": "s3-versioning-missing",
    "TF060": "s3-versioning-disabled",
    "TF061": "prevent-destroy-missing",
    "TF062": "create-before-destroy-missing",
    "TF063": "element-wrap-around",
    "TF064": "lookup-no-default",
    "TF065": "try-masking-fallback",
    "TF066": "iam-access-key-resource",
    "TF067": "duplicate-attribute",
    "TF068": "unknown-top-level-block",
}

SEVERITIES = {
    "TF001": "error", "TF002": "error", "TF003": "error",
    "TF004": "warning", "TF005": "error", "TF006": "warning",
    "TF007": "error", "TF008": "error", "TF009": "warning",
    "TF010": "warning", "TF011": "error", "TF012": "warning",
    "TF013": "warning", "TF014": "error", "TF015": "warning",
    "TF016": "warning", "TF017": "error", "TF018": "error",
    "TF019": "error", "TF020": "warning", "TF021": "error",
    "TF022": "warning", "TF023": "warning", "TF024": "warning",
    "TF025": "info", "TF026": "info", "TF027": "warning",
    "TF028": "warning", "TF029": "error", "TF030": "warning",
    "TF031": "warning", "TF032": "warning", "TF033": "warning",
    "TF034": "warning", "TF035": "info", "TF036": "warning",
    "TF037": "warning", "TF038": "warning", "TF039": "warning",
    "TF040": "warning", "TF041": "info", "TF042": "warning",
    "TF043": "warning", "TF044": "warning", "TF045": "warning",
    "TF046": "warning", "TF047": "warning", "TF048": "warning",
    "TF049": "error", "TF050": "warning", "TF051": "info",
    "TF052": "warning", "TF053": "warning", "TF054": "warning",
    "TF055": "warning", "TF056": "error", "TF057": "info",
    "TF058": "info", "TF059": "info", "TF060": "warning",
    "TF061": "info", "TF062": "info", "TF063": "info",
    "TF064": "warning", "TF065": "info", "TF066": "warning",
    "TF067": "error", "TF068": "error",
}

SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".eggs", "dist", "build",
             ".terraform"}

# Top-level block kinds Terraform itself accepts, and how
# many labels each takes. Anything else at the top level is
# rejected by terraform init/validate, usually a typo.
TOP_LEVEL_LABELS = {
    "terraform": 0, "locals": 0, "moved": 0, "import": 0,
    "removed": 0, "check": 1, "provider": 1, "variable": 1,
    "output": 1, "module": 1, "resource": 2, "data": 2,
    "ephemeral": 2,
}

# Resource types that accept a tags map. Deliberately a
# short, well-known list: an info finding about a resource
# that cannot be tagged would be noise.
TAGGABLE = {
    "aws_instance", "aws_s3_bucket", "aws_db_instance",
    "aws_rds_cluster", "aws_vpc", "aws_subnet",
    "aws_security_group", "aws_lb", "aws_alb",
    "aws_eks_cluster", "aws_ebs_volume",
    "aws_lambda_function", "aws_iam_role", "aws_iam_user",
    "aws_kms_key", "aws_dynamodb_table", "aws_sqs_queue",
    "aws_sns_topic", "aws_elasticache_cluster",
    "aws_redshift_cluster", "aws_launch_template",
    "aws_nat_gateway", "aws_internet_gateway",
    "aws_route_table", "aws_network_acl",
    "aws_cloudfront_distribution", "aws_ecr_repository",
    "aws_ecs_cluster", "aws_elasticache_replication_group",
}

SECRET_NAME_RE = re.compile(
    r"(password|passwd|secret|api_?key|access_?key|"
    r"private_?key|auth_?token|access_?token|client_secret|"
    r"(^|_)token(_|$))",
    re.I)
SECRET_ATTRS = {
    "secret_key", "client_secret", "api_key", "apikey",
    "access_key", "private_key", "auth_token",
    "access_token", "secret_access_key",
}
AKIA_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
BLOCK_HEADER_RE = re.compile(
    r"^(\s*)([A-Za-z_][\w-]*)\s*"
    r"((?:\"[^\"]*\"\s*)*)\{(.*)$")
ATTR_RE = re.compile(
    r"^(\s*)([A-Za-z_][\w-]*)\s*=(?!=)\s*(.*)$")
LABEL_RE = re.compile(r"\"([^\"]*)\"")


class Finding(NamedTuple):
    file: str
    line: int
    col: int
    severity: str  # "error", "warning" or "info"
    code: str       # stable code, e.g. "TF002"
    rule: str       # slug, e.g. "sg-ingress-open-world"
    message: str

    def __str__(self):
        return "%s:%d:%d: %s %s %s: %s" % (
            self.file, self.line, self.col, self.severity,
            self.code, self.rule, self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "col": self.col, "severity": self.severity,
                "code": self.code, "rule": self.rule,
                "message": self.message}


class Attr(NamedTuple):
    name: str
    value: str      # raw expression text, comments removed
    line: int       # 1-based
    col: int


class Block(object):
    """One HCL block: kind, labels, direct attrs, children."""

    def __init__(self, kind, labels, line, col, parent):
        self.kind = kind
        self.labels = labels
        self.line = line
        self.col = col
        self.end_line = line
        self.parent = parent
        self.attrs = {}       # name -> Attr (first wins)
        self.attr_list = []   # every Attr, for duplicates
        self.children = []

    @property
    def type(self):
        """Resource/data type label, or ""."""
        return self.labels[0] if self.labels else ""

    @property
    def name(self):
        return self.labels[1] if len(self.labels) > 1 else \
            (self.labels[0] if self.labels else "")

    def attr(self, name):
        found = self.attrs.get(name)
        return found.value if found is not None else None

    def describe(self):
        if self.kind in ("resource", "data") and \
                len(self.labels) >= 2:
            return "%s.%s" % (self.labels[0], self.labels[1])
        if self.labels:
            return '%s "%s"' % (self.kind, self.labels[0])
        return self.kind

    def walk(self):
        yield self
        for child in self.children:
            for block in child.walk():
                yield block

    def child_blocks(self, kind):
        return [c for c in self.children if c.kind == kind]


def _str_value(value):
    """The string if *value* is exactly one string literal."""
    if value is None:
        return None
    value = value.strip()
    match = re.match(r'^"([^"]*)"$', value, re.S)
    return match.group(1) if match else None


def _is_true(value):
    return value is not None and \
        value.strip().strip('"').lower() == "true"


def _is_false(value):
    return value is not None and \
        value.strip().strip('"').lower() == "false"


def _num_value(value):
    if value is None:
        return None
    match = re.match(r"^-?\d+(\.\d+)?$", value.strip())
    return float(value.strip()) if match else None


def _preprocess(text):
    """Split *text* into code lines, masked lines, heredocs.

    Code lines keep string contents (values matter) but lose
    comments and heredoc bodies. Masked lines additionally
    blank string contents, so braces and brackets inside
    strings are never mistaken for structure. Heredoc bodies
    are returned separately: a couple of checks (a secret in
    user_data, a wildcard in a JSON policy) legitimately need
    to look inside them, and nothing else may.
    """
    raw_lines = text.splitlines()
    code = []
    masked = []
    heredocs = []  # dicts: attr, start, end, body[(line, text)]
    in_block_comment = False
    heredoc = None  # (marker, dict) while inside a body
    for idx, raw in enumerate(raw_lines):
        lineno = idx + 1
        if heredoc is not None:
            marker, record = heredoc
            if raw.strip() == marker:
                record["end"] = lineno
                heredocs.append(record)
                heredoc = None
            else:
                record["body"].append((lineno, raw))
            code.append("")
            masked.append("")
            continue
        out = []
        mask = []
        i = 0
        in_string = False
        while i < len(raw):
            ch = raw[i]
            nxt = raw[i + 1] if i + 1 < len(raw) else ""
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    out.append("  ")
                    mask.append("  ")
                    i += 2
                else:
                    out.append(" ")
                    mask.append(" ")
                    i += 1
                continue
            if in_string:
                out.append(ch)
                mask.append(ch if ch == '"' else " ")
                if ch == "\\" and nxt:
                    out.append(nxt)
                    mask.append(" ")
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                i += 1
                continue
            if ch == '"':
                in_string = True
                out.append(ch)
                mask.append(ch)
                i += 1
                continue
            if ch == "#" or (ch == "/" and nxt == "/"):
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                out.append("  ")
                mask.append("  ")
                i += 2
                continue
            if ch == "<" and nxt == "<":
                match = re.match(
                    r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)",
                    raw[i:])
                if match:
                    marker = match.group(1)
                    before = "".join(out)
                    attr_match = re.search(
                        r"([A-Za-z_][\w-]*)\s*=\s*$", before)
                    record = {
                        "attr": attr_match.group(1)
                                if attr_match else "",
                        "start": lineno, "end": lineno,
                        "body": [],
                    }
                    heredoc = (marker, record)
                    out.append(match.group(0))
                    mask.append(match.group(0))
                    i += len(match.group(0))
                    break
            out.append(ch)
            mask.append(ch)
            i += 1
        code.append("".join(out).rstrip())
        masked.append("".join(mask).rstrip())
    if heredoc is not None:
        # Unterminated heredoc: keep what we have; the
        # structure check reports the file.
        heredoc[1]["end"] = len(raw_lines)
        heredocs.append(heredoc[1])
    return code, masked, heredocs


def _balance(masked_text):
    """Net open brackets in masked (string-free) text."""
    total = 0
    for ch in masked_text:
        if ch in "{[(":
            total += 1
        elif ch in "}])":
            total -= 1
    return total


class _Scanner(object):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []
        self.code, self.masked, self.heredocs = \
            _preprocess(text)
        self.top = []            # top-level Blocks
        self.all_blocks = []
        self.unbalanced = False
        self._parse()

    def add(self, line, col, code, message, severity=None):
        self.findings.append(Finding(
            file=self.filename, line=line, col=col,
            severity=severity or SEVERITIES[code], code=code,
            rule=RULES[code], message=message))

    def add_block(self, block, code, message, severity=None):
        self.add(block.line, block.col, code, message,
                 severity=severity)

    def add_attr(self, attr, code, message, severity=None):
        self.add(attr.line, attr.col, code, message,
                 severity=severity)

    # ------------------------------------------------------
    # Block/attribute recovery
    # ------------------------------------------------------
    def _parse(self):
        stack = []
        pending = None  # [Attr, balance, parent Block]
        for idx, line in enumerate(self.code):
            lineno = idx + 1
            masked = self.masked[idx]
            stripped = line.strip()
            if pending is not None:
                attr, balance, _parent = pending
                joined = attr.value + "\n" + stripped
                balance += _balance(masked)
                pending[0] = attr._replace(value=joined)
                pending[1] = balance
                if balance <= 0:
                    self._store_attr(pending)
                    pending = None
                continue
            if not stripped:
                continue
            if stripped.startswith("}"):
                if stack:
                    stack.pop().end_line = lineno
                else:
                    self.unbalanced = True
                continue
            header = BLOCK_HEADER_RE.match(line)
            # A map/object value (tags = {) is an attribute,
            # not a block; the header pattern has no '=', but
            # a one-line object inside a list could still
            # look like one, so require the brace to be the
            # last structural token or close on this line.
            if header and "=" not in masked.split("{", 1)[0]:
                indent = len(header.group(1))
                kind = header.group(2)
                labels = LABEL_RE.findall(header.group(3))
                rest = header.group(4)
                parent = stack[-1] if stack else None
                block = Block(kind, labels, lineno, indent,
                              parent)
                self._attach(block, parent)
                if _balance(masked) <= 0 and "}" in masked:
                    # One-line block: variable "x" { ... }
                    block.end_line = lineno
                    self._parse_inline_attrs(block, rest)
                else:
                    stack.append(block)
                continue
            attr_match = ATTR_RE.match(line)
            if attr_match and stack:
                indent = len(attr_match.group(1))
                attr = Attr(attr_match.group(2),
                            attr_match.group(3).strip(),
                            lineno, indent)
                balance = _balance(
                    masked[masked.find("=") + 1:])
                if balance > 0:
                    pending = [attr, balance, stack[-1]]
                else:
                    self._store_attr([attr, 0, stack[-1]])
                continue
            # Anything else (a continuation line of a
            # bracket-free expression, a stray token) is not
            # structure this scanner can use.
        if pending is not None:
            self._store_attr(pending)
            self.unbalanced = True
        if stack:
            self.unbalanced = True
            for block in stack:
                block.end_line = len(self.code)
        for block in self.top:
            self.all_blocks.extend(block.walk())

    def _attach(self, block, parent):
        if parent is None:
            self.top.append(block)
        else:
            parent.children.append(block)

    @staticmethod
    def _store_attr(pending):
        attr, _balance_left, parent = pending
        parent.attr_list.append(attr)
        if attr.name not in parent.attrs:
            parent.attrs[attr.name] = attr

    def _parse_inline_attrs(self, block, rest):
        # Best effort for one-line blocks: name = "value",
        # name = true, name = 123. Nested one-line blocks
        # are not recovered; the README says so.
        inner = rest.rsplit("}", 1)[0]
        for match in re.finditer(
                r"([A-Za-z_][\w-]*)\s*=(?!=)\s*"
                r"(\"[^\"]*\"|[^\s,}\]]+|\[[^\]]*\])", inner):
            attr = Attr(match.group(1), match.group(2),
                        block.line, block.col)
            self._store_attr([attr, 0, block])

    # ------------------------------------------------------
    # Lookups
    # ------------------------------------------------------
    def resources(self, *types):
        return [b for b in self.all_blocks
                if b.kind == "resource"
                and (not types or b.type in types)]

    def top_blocks(self, kind):
        return [b for b in self.top if b.kind == kind]

    # ------------------------------------------------------
    # Main pass
    # ------------------------------------------------------
    def run(self):
        self._check_structure()
        self._check_security_groups()
        self._check_s3()
        self._check_databases()
        self._check_iam()
        self._check_secrets()
        self._check_variables_and_outputs()
        self._check_terraform_block()
        self._check_modules()
        self._check_provisioners()
        self._check_resources()
        self._check_expressions()
        self.findings.sort(key=lambda f: (f.line, f.col,
                                          f.code))
        return self.findings

    # TF001, TF067, TF068
    def _check_structure(self):
        if self.unbalanced:
            self.add(
                1, 0, "TF001",
                "unbalanced braces: a block opened in this "
                "file is never closed, or a closing brace "
                "has no block to close (an unterminated "
                "heredoc does this too). Terraform rejects "
                "the file before it evaluates anything, so "
                "nothing in it plans or applies. Match the "
                "braces block by block; 'terraform fmt' "
                "will point at the first place it gets "
                "confused")
        has_code = any(line.strip() for line in self.code)
        if has_code and not self.top:
            self.add(
                1, 0, "TF001",
                "no Terraform blocks found: this file has "
                "content but no resource, variable, "
                "provider, module or other top-level block "
                "this scanner can recognize. If it is meant "
                "to be Terraform, Terraform will reject or "
                "ignore it; if it is a .tfvars or a template, "
                "this tool is the wrong check for it")
        for block in self.top:
            if block.kind not in TOP_LEVEL_LABELS:
                self.add_block(
                    block, "TF068",
                    "unknown top-level block %r: Terraform "
                    "only accepts a fixed set of block types "
                    "at the top level (resource, data, "
                    "variable, output, module, provider, "
                    "terraform, locals, ...), so this is "
                    "rejected at init/validate time and "
                    "nothing in the file runs. It is usually "
                    "a typo such as 'resorce' or a nested "
                    "block that lost its parent"
                    % block.kind)
            elif len(block.labels) != \
                    TOP_LEVEL_LABELS[block.kind]:
                self.add_block(
                    block, "TF001",
                    "%s block with %d label(s), but Terraform "
                    "expects %d (%s): the file is rejected "
                    "before anything is evaluated. Fix the "
                    "header; a missing name label is the "
                    "usual cause"
                    % (block.kind, len(block.labels),
                       TOP_LEVEL_LABELS[block.kind],
                       'resource "type" "name"'
                       if TOP_LEVEL_LABELS[block.kind] == 2
                       else 'variable "name"'
                       if TOP_LEVEL_LABELS[block.kind] == 1
                       else "no labels"))
        for block in self.all_blocks:
            seen = {}
            for attr in block.attr_list:
                if attr.name in seen:
                    self.add_attr(
                        attr, "TF067",
                        "duplicate attribute %r in %s (first "
                        "set on line %d): HCL allows each "
                        "argument once per block, so "
                        "Terraform rejects the file with "
                        "'Attribute redefined' instead of "
                        "quietly taking the last value. "
                        "Delete or merge the two definitions; "
                        "if one of them was meant to be a "
                        "nested block, it needs its own "
                        "braces"
                        % (attr.name, block.describe(),
                           seen[attr.name]))
                else:
                    seen[attr.name] = attr.line

    # TF002, TF003, TF004
    def _check_security_groups(self):
        # (direction, open_cidr, protocol, from, to, line,
        #  col, owner description)
        rules = []
        for block in self.all_blocks:
            if block.kind in ("ingress", "egress"):
                rules.append(self._sg_rule_from_block(block))
            elif block.kind == "resource" and block.type == \
                    "aws_security_group_rule":
                direction = _str_value(block.attr("type"))
                if direction in ("ingress", "egress"):
                    rules.append(self._sg_rule_from_block(
                        block, direction))
            elif block.kind == "resource" and block.type in (
                    "aws_vpc_security_group_ingress_rule",
                    "aws_vpc_security_group_egress_rule"):
                direction = "ingress" if "ingress" in \
                    block.type else "egress"
                rules.append(self._sg_rule_from_block(
                    block, direction))
        # Old-style inline list: ingress = [{...}] on the
        # security group itself.
        for block in self.resources("aws_security_group",
                                    "aws_default_security_group"):
            for direction in ("ingress", "egress"):
                attr = block.attrs.get(direction)
                if attr is None:
                    continue
                open_cidr = self._open_cidr_in(attr.value)
                if open_cidr:
                    rules.append((
                        direction, open_cidr,
                        self._text_field(attr.value,
                                         "protocol"),
                        self._text_num(attr.value,
                                       "from_port"),
                        self._text_num(attr.value, "to_port"),
                        attr.line, attr.col,
                        block.describe()))
        for (direction, open_cidr, protocol, from_port,
             to_port, line, col, owner) in rules:
            if not open_cidr:
                continue
            proto = (protocol or "").strip().lower()
            all_ports = proto in ("-1", "all")
            if direction == "egress":
                self.add(
                    line, col, "TF004",
                    "egress to %s%s in %s: anything running "
                    "on this instance can connect out to any "
                    "address on the internet, which is how "
                    "compromised hosts exfiltrate data, fetch "
                    "second-stage payloads and join mining "
                    "pools, and the rule looks like the "
                    "harmless default everyone copies. "
                    "Restrict egress to the destinations and "
                    "ports the workload actually needs (a "
                    "NAT gateway plus an allowlist, or at "
                    "least specific ports)"
                    % (open_cidr,
                       " on all ports (protocol \"-1\")"
                       if all_ports else "", owner))
                continue
            self.add(
                line, col, "TF002",
                "ingress from %s in %s: the port(s) this "
                "rule opens are reachable from every "
                "address on the internet, not just your "
                "office or VPN, and internet-wide scanners "
                "find open ports within hours of the apply. "
                "Restrict cidr_blocks to the ranges that "
                "should actually connect, or put the "
                "instance behind a load balancer, bastion "
                "or VPN and open the port only to that"
                % (open_cidr, owner))
            admin = []
            if all_ports:
                admin = ["every port (protocol \"-1\" means "
                         "all protocols and all ports)"]
            else:
                for port, service in ((22, "SSH"),
                                      (3389, "RDP")):
                    if from_port is not None and \
                            to_port is not None and \
                            from_port <= port <= to_port:
                        admin.append("port %d (%s)"
                                     % (port, service))
            if admin:
                self.add(
                    line, col, "TF003",
                    "%s open to %s in %s: remote "
                    "administration exposed to the whole "
                    "internet is brute-forced and "
                    "credential-stuffed continuously, and a "
                    "single weak key or password is a full "
                    "host compromise. Restrict the source "
                    "to your VPN/bastion range, or drop "
                    "inbound admin access entirely and use "
                    "SSM Session Manager / EC2 Instance "
                    "Connect"
                    % (" and ".join(admin), open_cidr,
                       owner))

    @staticmethod
    def _open_cidr_in(text):
        if not text:
            return None
        if "0.0.0.0/0" in text:
            return "0.0.0.0/0"
        if "::/0" in text:
            return "::/0"
        return None

    @staticmethod
    def _text_field(text, name):
        match = re.search(
            r"\b%s\s*[:=]\s*\"([^\"]*)\"" % name, text or "")
        return match.group(1) if match else None

    @staticmethod
    def _text_num(text, name):
        match = re.search(r"\b%s\s*[:=]\s*(-?\d+)" % name,
                          text or "")
        return float(match.group(1)) if match else None

    def _sg_rule_from_block(self, block, direction=None):
        direction = direction or block.kind
        open_cidr = None
        for name in ("cidr_blocks", "ipv6_cidr_blocks",
                     "cidr_ipv4", "cidr_ipv6"):
            open_cidr = open_cidr or self._open_cidr_in(
                block.attr(name))
        protocol = _str_value(block.attr("protocol")) or \
            _str_value(block.attr("ip_protocol"))
        # protocol = -1 unquoted is also accepted by the
        # provider in some shapes.
        if protocol is None and \
                (block.attr("protocol") or "").strip() == "-1":
            protocol = "-1"
        owner = block.parent.describe() \
            if block.parent is not None and \
            block.kind in ("ingress", "egress") \
            else block.describe()
        return (direction, open_cidr, protocol,
                _num_value(block.attr("from_port")),
                _num_value(block.attr("to_port")),
                block.line, block.col, owner)

    # TF005-TF008, TF037, TF059, TF060
    def _check_s3(self):
        buckets = self.resources("aws_s3_bucket")
        public_blocks = self.resources(
            "aws_s3_bucket_public_access_block")
        versioning = self.resources(
            "aws_s3_bucket_versioning")
        for block in self.resources(
                "aws_s3_bucket", "aws_s3_bucket_acl",
                "aws_s3_object"):
            acl = _str_value(block.attr("acl"))
            if acl in ("public-read", "public-read-write"):
                self.add_attr(
                    block.attrs["acl"], "TF005",
                    "acl = %r on %s publishes the bucket%s "
                    "to anyone on the internet who knows or "
                    "guesses a key, no AWS account needed. "
                    "Public buckets are enumerated by "
                    "scanners continuously, and 'nobody "
                    "knows the name' is not a control. Use "
                    "acl = \"private\" (or drop the acl and "
                    "rely on bucket policies), add an "
                    "aws_s3_bucket_public_access_block with "
                    "all four flags true, and serve public "
                    "content through CloudFront if that is "
                    "the actual goal"
                    % (acl, block.describe(),
                       " and lets anyone write to it"
                       if acl == "public-read-write"
                       else ""))
        for block in buckets:
            if not public_blocks:
                self.add_block(
                    block, "TF006",
                    "no aws_s3_bucket_public_access_block in "
                    "this file for %s: without one, a later "
                    "bucket policy or ACL change (by a "
                    "teammate, a module, or a console click) "
                    "can make the bucket public and nothing "
                    "in the configuration objects. Add the "
                    "public access block with "
                    "block_public_acls, block_public_policy, "
                    "ignore_public_acls and "
                    "restrict_public_buckets all true; if "
                    "it lives in a sibling .tf file, this "
                    "per-file check cannot see it"
                    % block.describe())
            inline_versioning = block.child_blocks(
                "versioning")
            inline_enabled = any(
                _is_true(child.attr("enabled"))
                for child in inline_versioning)
            inline_disabled = any(
                _is_false(child.attr("enabled"))
                for child in inline_versioning)
            if inline_disabled:
                self.add_block(
                    block, "TF060",
                    "versioning explicitly disabled on %s: "
                    "an overwritten or deleted object is "
                    "gone immediately, including by "
                    "ransomware or a bad sync script holding "
                    "valid credentials, and there is no "
                    "previous version to restore. Enable "
                    "versioning (status = \"Enabled\") and "
                    "use a lifecycle rule to expire old "
                    "versions if storage cost is the concern"
                    % block.describe())
            elif not versioning and not inline_enabled:
                self.add_block(
                    block, "TF059",
                    "no versioning configured for %s in "
                    "this file: without it, an overwrite or "
                    "delete (a bad deploy, a sync with "
                    "--delete, compromised credentials) is "
                    "irreversible the moment it happens. "
                    "Add aws_s3_bucket_versioning with "
                    "status = \"Enabled\"; if it is defined "
                    "in a sibling .tf file, this per-file "
                    "check cannot see it"
                    % block.describe())
            if _is_true(block.attr("force_destroy")):
                self.add_attr(
                    block.attrs["force_destroy"], "TF037",
                    "force_destroy = true on %s: terraform "
                    "destroy (or an apply that replaces the "
                    "bucket) deletes every object in it "
                    "first, including versions, instead of "
                    "failing on a non-empty bucket. That "
                    "turns a routine destroy of a dev stack "
                    "into data loss if the bucket name or "
                    "workspace was wrong. Leave it false "
                    "outside throwaway environments, and "
                    "empty the bucket deliberately when you "
                    "mean it" % block.describe())
        for block in public_blocks:
            for flag in ("block_public_acls",
                         "block_public_policy",
                         "ignore_public_acls",
                         "restrict_public_buckets"):
                if _is_false(block.attr(flag)):
                    self.add_attr(
                        block.attrs[flag], "TF007",
                        "%s = false in %s: this flag is one "
                        "of the four guardrails that keep a "
                        "bucket private even when a policy "
                        "or ACL says otherwise, and turning "
                        "it off re-opens the exact hole the "
                        "public access block exists to "
                        "close. Set all four flags true; if "
                        "one bucket genuinely serves public "
                        "content, isolate it and put "
                        "CloudFront in front instead"
                        % (flag, block.describe()))
        for block in versioning:
            for child in block.child_blocks(
                    "versioning_configuration"):
                status = _str_value(child.attr("status"))
                if status in ("Suspended", "Disabled"):
                    self.add_block(
                        child, "TF060",
                        "versioning status = %r on %s: "
                        "suspended versioning keeps old "
                        "versions but stops protecting new "
                        "writes, so the next overwrite or "
                        "delete is the irreversible one. "
                        "Set status = \"Enabled\" and expire "
                        "old versions with a lifecycle rule "
                        "if cost is the concern"
                        % (status, block.describe()))
        for block in self.resources("aws_s3_bucket_policy",
                                    "aws_s3_bucket"):
            policy = block.attr("policy") or ""
            heredoc_text = self._heredoc_text_for(block,
                                                  "policy")
            text = policy + "\n" + heredoc_text
            if re.search(
                    r"\"Principal\"\s*:\s*\"\*\"|"
                    r"Principal\s*=\s*\"\*\"|"
                    r"\"AWS\"\s*:\s*\"\*\"|"
                    r"AWS\s*=\s*\"\*\"", text):
                self.add_block(
                    block, "TF008",
                    "bucket policy on %s grants access to "
                    "Principal \"*\": that is everyone, "
                    "including unauthenticated requests "
                    "from the internet, whatever the ACL "
                    "says. Public bucket policies are how "
                    "data leaks happen with the bucket "
                    "still showing as 'private' in casual "
                    "inspection. Name the specific "
                    "principals, or serve the content "
                    "through CloudFront with an origin "
                    "access control" % block.describe())

    def _heredoc_text_for(self, block, attr_name):
        """Body text of heredocs assigned to *attr_name*
        inside *block*'s line range."""
        parts = []
        for record in self.heredocs:
            if record["attr"] == attr_name and \
                    block.line <= record["start"] <= \
                    block.end_line:
                parts.extend(text for _line, text
                             in record["body"])
        return "\n".join(parts)

    # TF009-TF013, TF050, TF051
    def _check_databases(self):
        for block in self.resources("aws_ebs_volume"):
            if _is_false(block.attr("encrypted")):
                self.add_attr(
                    block.attrs["encrypted"], "TF009",
                    "encrypted = false on %s: the volume's "
                    "data sits unencrypted on the underlying "
                    "storage, and snapshots of it inherit "
                    "that. Encryption costs nothing "
                    "measurable and cannot be turned on "
                    "later without copying the volume. Set "
                    "encrypted = true (and a kms_key_id if "
                    "you need your own key)"
                    % block.describe())
        db_types = ("aws_db_instance", "aws_rds_cluster",
                    "aws_docdb_cluster",
                    "aws_neptune_cluster")
        for block in self.resources(*db_types):
            if _is_false(block.attr("storage_encrypted")):
                self.add_attr(
                    block.attrs["storage_encrypted"],
                    "TF010",
                    "storage_encrypted = false on %s: the "
                    "database storage, its automated "
                    "backups and its snapshots are "
                    "unencrypted, and encryption cannot be "
                    "enabled in place later; fixing it "
                    "means snapshot, copy, restore and a "
                    "cutover. Set storage_encrypted = true "
                    "at creation time"
                    % block.describe())
            if _is_true(block.attr("publicly_accessible")):
                self.add_attr(
                    block.attrs["publicly_accessible"],
                    "TF011",
                    "publicly_accessible = true on %s: the "
                    "database gets a public DNS name and, "
                    "where the security group allows it, "
                    "accepts connections from the internet, "
                    "so its only defenses are the password "
                    "and the engine's patch level. "
                    "Databases are found and attacked "
                    "continuously once reachable. Put it in "
                    "private subnets with "
                    "publicly_accessible = false and "
                    "connect through the application tier, "
                    "a bastion or a VPN"
                    % block.describe())
            if _is_true(block.attr("skip_final_snapshot")):
                self.add_attr(
                    block.attrs["skip_final_snapshot"],
                    "TF012",
                    "skip_final_snapshot = true on %s: "
                    "deleting this database (terraform "
                    "destroy, a replacement, a console "
                    "click) takes no final snapshot, so "
                    "the data is unrecoverable from the "
                    "moment the delete finishes. It is "
                    "usually copied from a tutorial or a "
                    "dev stack. Set it false and give "
                    "final_snapshot_identifier a name, or "
                    "keep it true only where the data is "
                    "genuinely disposable"
                    % block.describe())
            retention = _num_value(
                block.attr("backup_retention_period"))
            if retention is not None and retention == 0:
                self.add_attr(
                    block.attrs["backup_retention_period"],
                    "TF050",
                    "backup_retention_period = 0 on %s: "
                    "automated backups are off, so there "
                    "is no point-in-time restore after a "
                    "bad migration, a dropped table or "
                    "ransomware; the only copy is the live "
                    "database. Set a retention of at least "
                    "a few days (7 is a common floor) "
                    "unless this is a throwaway instance"
                    % block.describe())
            if _is_false(block.attr("multi_az")):
                self.add_attr(
                    block.attrs["multi_az"], "TF051",
                    "multi_az = false on %s: the database "
                    "runs in a single Availability Zone, "
                    "so an AZ failure or host maintenance "
                    "means downtime until AWS restores it, "
                    "with no standby to fail over to. "
                    "That is a reasonable cost choice for "
                    "dev; for anything users depend on, "
                    "set multi_az = true"
                    % block.describe())
        for block in self.resources(
                "aws_db_instance", "aws_rds_cluster",
                "aws_lb", "aws_alb",
                "aws_elasticache_replication_group"):
            if _is_false(block.attr("deletion_protection")):
                self.add_attr(
                    block.attrs["deletion_protection"],
                    "TF013",
                    "deletion_protection = false on %s: "
                    "nothing stops a destroy, a "
                    "replacement forced by an unrelated "
                    "argument change, or a console delete "
                    "from removing this in one step. "
                    "Deletion protection makes that a "
                    "deliberate two-step act. Set it true "
                    "for anything whose loss would hurt, "
                    "and turn it off in its own apply "
                    "when you really mean to delete"
                    % block.describe())
        for block in self.resources("aws_redshift_cluster"):
            if _is_true(block.attr("publicly_accessible")):
                self.add_attr(
                    block.attrs["publicly_accessible"],
                    "TF011",
                    "publicly_accessible = true on %s: "
                    "the warehouse accepts connections "
                    "from the internet where the security "
                    "group allows it, protected only by "
                    "its master password. Put it in "
                    "private subnets and connect through "
                    "your application tier or a VPN"
                    % block.describe())
            if _is_false(block.attr("encrypted")):
                self.add_attr(
                    block.attrs["encrypted"], "TF010",
                    "encrypted = false on %s: warehouse "
                    "storage and snapshots are "
                    "unencrypted, and turning encryption "
                    "on later means a restore into a new "
                    "cluster. Set encrypted = true at "
                    "creation time" % block.describe())

    # TF014, TF015, TF016, TF066
    def _check_iam(self):
        # Policy text can arrive as jsonencode({...}), as a
        # heredoc JSON document, or as an
        # aws_iam_policy_document statement block. All
        # three are checked in their own shape.
        wildcard_action = re.compile(
            r"(?:\"Action\"|(?<![\w])Action)\s*[:=]\s*"
            r"(?:\"\*\"|\[\s*\"\*\")")
        wildcard_resource = re.compile(
            r"(?:\"Resource\"|(?<![\w])Resource)\s*[:=]\s*"
            r"(?:\"\*\"|\[\s*\"\*\")")
        not_action = re.compile(
            r"\"NotAction\"\s*:|(?<![\w])NotAction\s*=")
        for block in self.all_blocks:
            for attr in block.attr_list:
                text = attr.value
                if attr.name in ("policy",
                                 "assume_role_policy"):
                    text += "\n" + self._heredoc_text_for(
                        block, attr.name)
                if wildcard_action.search(text):
                    self.add_attr(
                        attr, "TF014",
                        "IAM policy with Action \"*\" in "
                        "%s: the principal can perform "
                        "every AWS API action the resource "
                        "scope allows, including ones added "
                        "by AWS later, so a leaked "
                        "credential or a compromised "
                        "workload is an account takeover, "
                        "not a contained incident. List the "
                        "actions the workload actually "
                        "calls; IAM Access Analyzer can "
                        "generate that list from CloudTrail"
                        % block.describe())
                if wildcard_resource.search(text):
                    self.add_attr(
                        attr, "TF015",
                        "IAM policy with Resource \"*\" in "
                        "%s: the granted actions apply to "
                        "every bucket, table, queue and key "
                        "in the account, present and "
                        "future, so a bug or compromise "
                        "reaches data this workload never "
                        "touched. Scope Resource to the "
                        "specific ARNs; a few APIs genuinely "
                        "require \"*\", and those statements "
                        "should carry the narrowest Action "
                        "list possible" % block.describe())
                if not_action.search(text):
                    self.add_attr(
                        attr, "TF016",
                        "IAM policy using NotAction in %s: "
                        "NotAction grants everything except "
                        "the listed actions, which includes "
                        "services and actions that did not "
                        "exist when the policy was written, "
                        "so the grant silently grows. It "
                        "reads as a restriction and behaves "
                        "as the opposite. Rewrite it as an "
                        "explicit Action allowlist"
                        % block.describe())
            if block.kind == "statement":
                actions = block.attr("actions") or ""
                if re.search(r"\[\s*\"\*\"|,\s*\"\*\"\s*[\],]",
                             actions):
                    self.add_block(
                        block, "TF014",
                        "aws_iam_policy_document statement "
                        "with actions = [\"*\"]: the "
                        "principal can perform every AWS "
                        "API action the resource scope "
                        "allows, including future ones. "
                        "List the actions the workload "
                        "actually calls")
                resources = block.attr("resources") or ""
                if re.search(r"\[\s*\"\*\"|,\s*\"\*\"\s*[\],]",
                             resources):
                    self.add_block(
                        block, "TF015",
                        "aws_iam_policy_document statement "
                        "with resources = [\"*\"]: the "
                        "granted actions apply to every "
                        "matching resource in the account, "
                        "present and future. Scope it to "
                        "the specific ARNs where the API "
                        "supports resource-level permissions")
                if block.attr("not_actions") is not None:
                    self.add_block(
                        block, "TF016",
                        "aws_iam_policy_document statement "
                        "using not_actions: that grants "
                        "everything except the listed "
                        "actions, including services added "
                        "later, so the grant silently "
                        "grows. Rewrite it as an explicit "
                        "actions allowlist")
        for block in self.resources("aws_iam_access_key"):
            self.add_block(
                block, "TF066",
                "%s creates a long-lived IAM access key: "
                "it does not expire, it is stored in the "
                "Terraform state in plain text, and anyone "
                "who copies it has the user's permissions "
                "until somebody remembers to deactivate "
                "it. Prefer IAM roles (instance profiles, "
                "IRSA, OIDC federation from CI) so "
                "credentials are short-lived and issued "
                "automatically; if a key is unavoidable, "
                "rotate it on a schedule and treat the "
                "state file as a secret"
                % block.describe())

    # TF017, TF018, TF019, TF054, TF055, TF056
    def _check_secrets(self):
        for idx, line in enumerate(self.code):
            if AKIA_RE.search(line):
                self.add(
                    idx + 1, 0, "TF018",
                    "an AWS access key id (AKIA...) is "
                    "written literally in the "
                    "configuration: anyone who can read "
                    "the repository has half of a working "
                    "credential, and it stays in git "
                    "history after the line is deleted. "
                    "Remove it, deactivate the key in IAM "
                    "and issue a new one through a role or "
                    "a secrets manager; deleting the line "
                    "does not unpublish it")
                break
        secret_in_text = re.compile(
            r"(password|passwd|secret|api_?key|"
            r"access_?token|auth_?token)\s*[:=]\s*"
            r"([^\s\"'$,;]+)", re.I)
        for block in self.all_blocks:
            for attr in block.attr_list:
                literal = _str_value(attr.value)
                is_literal = literal is not None and \
                    literal != "" and "${" not in literal
                if is_literal and (
                        attr.name == "password" or
                        attr.name.endswith("_password")):
                    self.add_attr(
                        attr, "TF017",
                        "hardcoded password in %s: the "
                        "value is readable by anyone with "
                        "repository access, lives in git "
                        "history forever, and is recorded "
                        "in the Terraform state in plain "
                        "text. Pass it through a sensitive "
                        "variable sourced from a secrets "
                        "manager (or let the service "
                        "generate it, e.g. "
                        "manage_master_user_password), and "
                        "rotate the exposed password"
                        % block.describe())
                elif is_literal and \
                        attr.name in SECRET_ATTRS:
                    self.add_attr(
                        attr, "TF019",
                        "hardcoded %s in %s: a literal "
                        "credential in the configuration is "
                        "readable by anyone with repository "
                        "access, stays in git history after "
                        "removal, and lands in the state "
                        "file. Source it from a secrets "
                        "manager or an IAM role instead, "
                        "and rotate the exposed value"
                        % (attr.name, block.describe()))
                if re.search(
                        r"\bfile(?:base64)?\s*\(\s*"
                        r"\"[^\"]*(\.(pem|key)|id_rsa|"
                        r"id_ed25519)\"", attr.value):
                    self.add_attr(
                        attr, "TF054",
                        "file() reads a private key (%s) "
                        "into the configuration: the key "
                        "material is copied into the "
                        "Terraform state and into any plan "
                        "output that shows the attribute, "
                        "so state access becomes key "
                        "access. Reference the key by name "
                        "and let the platform inject it, or "
                        "store it in a secrets manager and "
                        "fetch it at runtime, not at plan "
                        "time" % attr.name)
                if "templatefile(" in attr.value:
                    tail = attr.value.split(
                        "templatefile(", 1)[1]
                    if re.search(
                            r"(password|secret|token|"
                            r"api_?key)\s*=", tail, re.I):
                        self.add_attr(
                            attr, "TF055",
                            "templatefile() is passed a "
                            "secret (%s) in %s: the "
                            "rendered result, secret "
                            "included, is stored in state "
                            "and usually ends up in "
                            "user_data or a config file "
                            "readable on the instance. Pass "
                            "a reference instead and fetch "
                            "the secret at runtime from a "
                            "secrets manager with the "
                            "instance's own role"
                            % (attr.name,
                               block.describe()))
                if attr.name == "user_data":
                    match = secret_in_text.search(
                        attr.value)
                    if match and not match.group(2) \
                            .startswith(("$", "{")) and \
                            not re.match(
                                r"[A-Za-z_][\w-]*\.",
                                match.group(2)):
                        self.add_attr(
                            attr, "TF056",
                            "hardcoded secret in user_data "
                            "on %s: user_data is visible in "
                            "the EC2 console and API to "
                            "anyone with describe "
                            "permission, is stored in state, "
                            "and is readable from inside "
                            "the instance via the metadata "
                            "service. Fetch the secret at "
                            "boot from a secrets manager "
                            "using the instance role, and "
                            "rotate the exposed value"
                            % block.describe())
        # Heredoc user_data: the one heredoc body worth
        # reading, because the secret is the finding.
        for record in self.heredocs:
            if record["attr"] != "user_data":
                continue
            for lineno, text in record["body"]:
                if text.strip().startswith("#"):
                    continue
                match = secret_in_text.search(text)
                if match and not match.group(2).startswith(
                        ("$", "{")) and not re.match(
                        r"[A-Za-z_][\w-]*\.",
                        match.group(2)):
                    self.add(
                        lineno, 0, "TF056",
                        "hardcoded secret in the user_data "
                        "script: user_data is visible in "
                        "the EC2 console and API to anyone "
                        "with describe permission, is "
                        "stored in state, and is readable "
                        "from inside the instance via the "
                        "metadata service. Fetch the "
                        "secret at boot from a secrets "
                        "manager using the instance role, "
                        "and rotate the exposed value")
                    break

    # TF020, TF021, TF022, TF023, TF040, TF058
    def _check_variables_and_outputs(self):
        for block in self.top_blocks("variable"):
            name = block.name
            secretish = bool(SECRET_NAME_RE.search(name))
            default = block.attrs.get("default")
            if secretish and default is not None:
                literal = _str_value(default.value)
                if literal:
                    self.add_attr(
                        default, "TF022",
                        "variable %r looks like a secret "
                        "and has a literal default: the "
                        "default is committed to the "
                        "repository, and every environment "
                        "that forgets to override it "
                        "silently runs with the same known "
                        "value, which is how 'temporary' "
                        "passwords reach production. Drop "
                        "the default so Terraform fails "
                        "loudly when no value is supplied, "
                        "and source the real value from a "
                        "secrets manager" % name)
            if secretish and not _is_true(
                    block.attr("sensitive")):
                self.add_block(
                    block, "TF023",
                    "variable %r looks like a secret but "
                    "is not marked sensitive = true: its "
                    "value is printed in plan and apply "
                    "output and in CI logs whenever it "
                    "flows into a visible attribute. Add "
                    "sensitive = true so Terraform redacts "
                    "it from console output (it is still "
                    "in state, so protect the state file "
                    "too)" % name)
            type_attr = block.attrs.get("type")
            if type_attr is None:
                self.add_block(
                    block, "TF058",
                    "variable %r has no type: Terraform "
                    "accepts any value shape, so a caller "
                    "passing a string where a list was "
                    "expected fails deep inside the "
                    "configuration with an error that "
                    "points at the use site, not the "
                    "input. Declare the type (string, "
                    "number, list(string), object({...})) "
                    "so bad inputs fail at the boundary "
                    "with a readable message" % name)
            else:
                literal = _str_value(type_attr.value)
                if literal is not None and re.match(
                        r"^(string|number|bool|any|list|"
                        r"map|set)(\(.*\))?$", literal):
                    self.add_attr(
                        type_attr, "TF040",
                        "type = %r is a quoted type "
                        "constraint, the pre-0.12 syntax: "
                        "current Terraform accepts it only "
                        "as a legacy courtesy and warns "
                        "about it, and quoted \"list\"/\"map\" "
                        "mean list(any)/map(any), which is "
                        "rarely what was intended. Write "
                        "the type unquoted: type = %s"
                        % (literal, literal))
        sensitive_ref = re.compile(
            r"\.(password|secret|secret_access_key|"
            r"private_key|private_key_pem|token)\b|"
            r"\brandom_password\.|\btls_private_key\.")
        for block in self.top_blocks("output"):
            value = block.attr("value") or ""
            if _is_true(block.attr("sensitive")):
                continue
            if re.search(r"aws_iam_access_key\.[\w-]+\."
                         r"secret\b", value):
                self.add_block(
                    block, "TF021",
                    "output %r exposes an IAM access "
                    "key's secret without sensitive = "
                    "true: the secret prints in apply "
                    "output and CI logs, and anyone who "
                    "reads the log has a working AWS "
                    "credential. Mark the output "
                    "sensitive, and prefer roles over "
                    "long-lived keys so there is no "
                    "secret to output" % block.name)
            elif sensitive_ref.search(value):
                self.add_block(
                    block, "TF020",
                    "output %r references a secret value "
                    "but is not marked sensitive = true: "
                    "Terraform prints it in apply output "
                    "and CI logs, where it is retained "
                    "and searchable long after the run. "
                    "Add sensitive = true (the value is "
                    "still in state, so protect the "
                    "state file too)" % block.name)

    # TF024-TF029, TF043 (provider source)
    def _check_terraform_block(self):
        terraform_blocks = self.top_blocks("terraform")
        required = {}  # provider name -> (version, Attr)
        for block in terraform_blocks:
            for child in block.child_blocks(
                    "required_providers"):
                for attr in child.attr_list:
                    version = None
                    match = re.search(
                        r"\bversion\s*=\s*\"([^\"]*)\"",
                        attr.value)
                    if match:
                        version = match.group(1)
                    elif _str_value(attr.value) is not None:
                        # Legacy form: aws = ">= 5.0"
                        version = _str_value(attr.value)
                    required[attr.name] = (version, attr)
                    source = self._text_field(attr.value,
                                              "source")
                    if source and \
                            source.startswith("http://"):
                        self.add_attr(
                            attr, "TF043",
                            "provider source %r uses plain "
                            "http: provider binaries are "
                            "downloaded and executed by "
                            "Terraform with your cloud "
                            "credentials in reach, so the "
                            "download path must be "
                            "authenticated. Use the registry "
                            "address (hashicorp/aws) or an "
                            "https mirror" % source)
        for name, (version, attr) in required.items():
            if version is None:
                self.add_attr(
                    attr, "TF024",
                    "provider %r is declared in "
                    "required_providers without a version "
                    "constraint: terraform init installs "
                    "the newest release available that "
                    "day, so the same configuration can "
                    "plan differently next month, "
                    "including major-version breaking "
                    "changes, with no commit in your "
                    "repository to blame. Pin it, e.g. "
                    "version = \"~> 5.0\", and commit the "
                    "lock file (.terraform.lock.hcl)"
                    % name)
            elif version.strip().startswith(">=") and \
                    "<" not in version:
                self.add_attr(
                    attr, "TF025",
                    "provider %r version constraint %r "
                    "has no upper bound: it accepts every "
                    "future major version, so an init on "
                    "a fresh machine can pull a provider "
                    "with breaking changes the "
                    "configuration was never tested "
                    "against. Bound it, e.g. \"~> 5.0\" "
                    "or \">= 5.0, < 6.0\", and commit "
                    "the lock file" % (name, version))
        for block in self.top_blocks("provider"):
            name = block.name
            if name not in required and \
                    block.attr("version") is None:
                self.add_block(
                    block, "TF024",
                    "provider %r is used with no version "
                    "constraint in required_providers in "
                    "this file: terraform init installs "
                    "the newest release available that "
                    "day, so plans can change under you "
                    "with no commit to blame, including "
                    "major-version breaking changes. "
                    "Declare it in required_providers "
                    "with a pinned version such as "
                    "\"~> 5.0\" and commit the lock file; "
                    "if the constraint lives in a "
                    "sibling .tf file, this per-file "
                    "check cannot see it" % name)
        has_required_version = any(
            block.attr("required_version") is not None
            for block in terraform_blocks)
        if not has_required_version:
            if terraform_blocks:
                self.add_block(
                    terraform_blocks[0], "TF026",
                    "terraform block with no "
                    "required_version: the configuration "
                    "runs under whatever Terraform "
                    "version each machine and CI runner "
                    "happens to have, and language or "
                    "state-format changes between "
                    "versions then surface as surprises "
                    "mid-apply. Declare the range you "
                    "have tested, e.g. required_version "
                    "= \">= 1.5, < 2.0\"")
            elif self.top_blocks("provider") or \
                    self.resources():
                self.add(
                    1, 0, "TF026",
                    "no terraform block with "
                    "required_version in this file: the "
                    "configuration runs under whatever "
                    "Terraform version each machine "
                    "happens to have. Declare the tested "
                    "range in a terraform block; if it "
                    "lives in a sibling .tf file (a "
                    "versions.tf, say), this per-file "
                    "check cannot see it")
        for block in terraform_blocks:
            for backend in block.child_blocks("backend"):
                for attr in backend.attr_list:
                    if re.search(r"\b(var|local|module)\.|"
                                 r"terraform\.workspace",
                                 attr.value):
                        self.add_attr(
                            attr, "TF029",
                            "backend %r references %s: "
                            "backends are configured "
                            "before variables, locals and "
                            "workspaces exist, so Terraform "
                            "rejects this ('Variables not "
                            "allowed') and init fails. "
                            "Backend settings must be "
                            "literal; per-environment "
                            "values belong in -backend-config "
                            "files passed to terraform init"
                            % (backend.name, attr.name))
                if backend.name != "s3":
                    continue
                if not _is_true(backend.attr("encrypt")):
                    self.add_block(
                        backend, "TF027",
                        "S3 backend without encrypt = "
                        "true: the state file, which "
                        "contains attribute values in "
                        "plain text including any "
                        "passwords and keys Terraform "
                        "manages, is stored without "
                        "server-side encryption requested "
                        "by the backend. Set encrypt = "
                        "true (and a kms_key_id if you "
                        "need your own key), and keep the "
                        "bucket private with versioning "
                        "on")
                if backend.attr("dynamodb_table") is None \
                        and not _is_true(
                            backend.attr("use_lockfile")):
                    self.add_block(
                        backend, "TF028",
                        "S3 backend with no state locking "
                        "(no dynamodb_table and no "
                        "use_lockfile = true): two "
                        "applies running at once, a "
                        "teammate and CI say, both read "
                        "the same state and the later "
                        "write silently overwrites the "
                        "earlier one, orphaning real "
                        "resources. Enable locking: "
                        "use_lockfile = true on current "
                        "Terraform, or a DynamoDB table "
                        "on older versions")

    # TF030, TF031, TF043 (module source)
    def _check_modules(self):
        for block in self.top_blocks("module"):
            source = _str_value(block.attr("source"))
            if source is None:
                continue
            attr = block.attrs["source"]
            if source.startswith("http://"):
                self.add_attr(
                    attr, "TF043",
                    "module source %r uses plain http: "
                    "module code is downloaded and then "
                    "executed by Terraform with your "
                    "cloud credentials in reach, and "
                    "plain http lets anyone on the "
                    "network path substitute their own "
                    "module. Use https (or the registry) "
                    "so the download is authenticated"
                    % source)
                continue
            is_git = source.startswith(
                ("git::", "git@", "github.com/",
                 "bitbucket.org/")) or \
                source.endswith(".git") or \
                ".git?" in source or ".git//" in source
            if is_git:
                ref_match = re.search(r"[?&]ref=([^&]+)",
                                      source)
                ref = ref_match.group(1) \
                    if ref_match else None
                if ref is None or ref.lower() in (
                        "main", "master", "head", "develop",
                        "dev", "trunk", "latest"):
                    self.add_attr(
                        attr, "TF030",
                        "module %r is fetched from git "
                        "%s: the module code that runs "
                        "with your cloud credentials is "
                        "whatever that branch points at "
                        "on the day of the apply, so an "
                        "upstream commit (or a compromised "
                        "repository) changes your "
                        "infrastructure with no change in "
                        "your code. Pin ?ref= to a "
                        "release tag or, better, a full "
                        "commit SHA"
                        % (block.name,
                           "with no ?ref= at all, which "
                           "means the default branch"
                           if ref is None else
                           "at ?ref=%s, a moving branch"
                           % ref))
                continue
            if source.startswith(("./", "../", "/")):
                continue
            # Registry address: namespace/name/provider,
            # optionally hostname-prefixed.
            if re.match(r"^[\w.-]+/[\w-]+/[\w-]+"
                        r"(/[\w-]+)?$", source):
                version = _str_value(block.attr("version"))
                if version is None:
                    self.add_block(
                        block, "TF031",
                        "registry module %r (%s) has no "
                        "version constraint: init "
                        "installs the newest release, "
                        "including major versions with "
                        "breaking changes to inputs, "
                        "outputs and resource addresses, "
                        "so the same commit plans "
                        "differently next month. Pin it, "
                        "e.g. version = \"~> 5.0\""
                        % (block.name, source))
                elif version.strip().startswith(">=") \
                        and "<" not in version:
                    self.add_attr(
                        block.attrs["version"], "TF031",
                        "registry module %r version "
                        "constraint %r has no upper "
                        "bound: it accepts every future "
                        "major version, whose breaking "
                        "changes the configuration was "
                        "never tested against. Bound it, "
                        "e.g. \"~> 5.0\""
                        % (block.name, version))

    # TF032, TF033, TF034, TF035, TF036, TF042
    def _check_provisioners(self):
        for block in self.all_blocks:
            if block.kind == "provisioner":
                owner = block.parent.describe() \
                    if block.parent else "a resource"
                if block.name == "local-exec":
                    self.add_block(
                        block, "TF032",
                        "local-exec provisioner on %s: "
                        "the command runs on the machine "
                        "running Terraform, only when the "
                        "resource is created (or "
                        "destroyed), and Terraform "
                        "cannot model what it did, so "
                        "failures leave half-configured "
                        "systems that the next plan "
                        "thinks are fine. Prefer a "
                        "resource or data source that "
                        "models the thing directly; "
                        "HashiCorp's own guidance calls "
                        "provisioners a last resort"
                        % owner)
                elif block.name == "remote-exec":
                    self.add_block(
                        block, "TF033",
                        "remote-exec provisioner on %s: "
                        "Terraform SSHes in and runs "
                        "commands only at create/destroy "
                        "time, outside its state model, "
                        "so drift is invisible and a "
                        "mid-script failure taints the "
                        "resource. Bake the setup into "
                        "the image or user_data, or use a "
                        "configuration tool that "
                        "converges continuously" % owner)
                if (block.attr("on_failure") or "") \
                        .strip() == "continue":
                    self.add_attr(
                        block.attrs["on_failure"], "TF034",
                        "provisioner on_failure = "
                        "continue on %s: if the "
                        "provisioning script fails, "
                        "Terraform reports success and "
                        "marks the resource created, so "
                        "the half-configured system "
                        "ships and the failure surfaces "
                        "later as a runtime bug with no "
                        "pointer back here. Let it fail "
                        "(the default) so the apply "
                        "stops where the problem is"
                        % owner)
            if block.kind == "lifecycle":
                if (block.attr("ignore_changes") or "") \
                        .strip() == "all":
                    self.add_attr(
                        block.attrs["ignore_changes"],
                        "TF036",
                        "lifecycle ignore_changes = all: "
                        "Terraform stops reconciling "
                        "every attribute of this "
                        "resource, so configuration "
                        "changes, drift and console "
                        "edits are all silently ignored "
                        "forever, and the file stops "
                        "describing what exists. List "
                        "the specific attributes an "
                        "external system owns instead")
        for block in self.resources("null_resource"):
            if block.attr("triggers") is None:
                self.add_block(
                    block, "TF035",
                    "%s has no triggers: a null_resource "
                    "with no triggers runs its "
                    "provisioners once, at creation, and "
                    "never again, even when the script "
                    "or its inputs change, because "
                    "nothing in the configuration "
                    "differs. Add triggers keyed on the "
                    "values that should re-run it (a "
                    "file hash, a version string), or "
                    "use terraform_data with "
                    "triggers_replace"
                    % block.describe())
        for block in self.all_blocks:
            if block.kind == "data" and \
                    block.type == "external":
                self.add_block(
                    block, "TF042",
                    "data \"external\" %r runs a local "
                    "program at plan time, on every "
                    "plan, on the machine running "
                    "Terraform: it must exist and behave "
                    "identically on every laptop and CI "
                    "runner, its output becomes part of "
                    "the plan, and a compromised or "
                    "PATH-shadowed binary executes with "
                    "the operator's credentials. Prefer "
                    "a provider data source; if the "
                    "program is unavoidable, pin it by "
                    "absolute path inside the "
                    "repository" % block.name)

    # TF038, TF041, TF044-TF049, TF052, TF053, TF057,
    # TF061, TF062
    def _check_resources(self):
        has_default_tags = any(
            child.kind == "default_tags"
            for provider in self.top_blocks("provider")
            for child in provider.children)
        for block in self.resources():
            count = block.attrs.get("count")
            if count is not None and re.match(
                    r"length\s*\(\s*(var|local|data)\.",
                    count.value.strip()):
                self.add_attr(
                    count, "TF038",
                    "count = %s on %s numbers instances "
                    "by list position: removing or "
                    "reordering an element in the middle "
                    "shifts every later index, so "
                    "Terraform sees different values at "
                    "the same addresses and destroys and "
                    "recreates instances that did not "
                    "change. Use for_each over a map or "
                    "set of names so each instance is "
                    "addressed by a stable key"
                    % (count.value.strip(),
                       block.describe()))
            depends = block.attrs.get("depends_on")
            if depends is not None:
                refs = [part for part in
                        depends.value.strip("[] \n")
                        .split(",") if part.strip()]
                if len(refs) >= 4:
                    self.add_attr(
                        depends, "TF041",
                        "depends_on lists %d resources "
                        "on %s: explicit dependencies "
                        "that many usually mean the "
                        "references that would create "
                        "implicit dependencies are "
                        "missing, and broad depends_on "
                        "serializes the graph, slows "
                        "applies and can create cycles "
                        "Terraform then refuses. Reference "
                        "the attributes you actually need "
                        "and keep depends_on for the "
                        "genuinely invisible ordering"
                        % (len(refs), block.describe()))
            if block.type in TAGGABLE and \
                    block.attr("tags") is None and \
                    not has_default_tags:
                self.add_block(
                    block, "TF057",
                    "%s has no tags: untagged resources "
                    "are the ones nobody can attribute "
                    "in a cost report, an incident or a "
                    "cleanup, and they accumulate. Add "
                    "tags (owner, environment, "
                    "managed-by at least), or set "
                    "default_tags on the provider so "
                    "everything inherits them"
                    % block.describe())
            if block.type in ("aws_db_instance",
                              "aws_s3_bucket",
                              "aws_rds_cluster"):
                lifecycles = block.child_blocks("lifecycle")
                protected = any(
                    _is_true(child.attr("prevent_destroy"))
                    for child in lifecycles)
                if not protected:
                    self.add_block(
                        block, "TF061",
                        "%s has no lifecycle "
                        "prevent_destroy: a destroy, or "
                        "an apply that decides to "
                        "replace it because an argument "
                        "changed, proceeds without any "
                        "extra confirmation beyond the "
                        "plan nobody read closely. "
                        "prevent_destroy turns that into "
                        "an error you must deliberately "
                        "remove first; it is cheap "
                        "insurance on stateful resources"
                        % block.describe())
            if block.type == "aws_launch_configuration":
                lifecycles = block.child_blocks("lifecycle")
                if not any(_is_true(child.attr(
                        "create_before_destroy"))
                        for child in lifecycles):
                    self.add_block(
                        block, "TF062",
                        "%s has no lifecycle "
                        "create_before_destroy: launch "
                        "configurations are immutable, so "
                        "any change replaces it, and "
                        "without create_before_destroy "
                        "Terraform tries to delete the "
                        "old one while the Auto Scaling "
                        "group still references it and "
                        "the apply fails (or forces an "
                        "ASG replacement). Add "
                        "create_before_destroy = true, "
                        "or move to a launch template"
                        % block.describe())
            if block.type == "random_password":
                length = _num_value(block.attr("length"))
                if length is not None and length < 16:
                    self.add_attr(
                        block.attrs["length"], "TF052",
                        "random_password length = %d: "
                        "that is short enough to "
                        "brute-force or crack from a "
                        "leaked hash at modern speeds, "
                        "and generated passwords have no "
                        "memorability excuse. Use at "
                        "least 16 characters, 24 or more "
                        "for database master passwords"
                        % int(length))
            if block.type == "tls_private_key":
                self.add_block(
                    block, "TF053",
                    "%s generates a private key inside "
                    "Terraform: the key material is "
                    "stored in the state file in plain "
                    "text, so anyone who can read state "
                    "(a shared S3 bucket, a CI "
                    "artifact, a laptop backup) has the "
                    "key. Generate keys outside "
                    "Terraform and reference only the "
                    "public half, or accept that the "
                    "state file is now a key store and "
                    "protect it like one"
                    % block.describe())
        self._check_compute()
        self._check_cloudfront_and_alb()
        self._check_eks()

    def _check_compute(self):
        for block in self.resources(
                "aws_instance", "aws_launch_template"):
            for sub in block.walk():
                if _is_true(sub.attr(
                        "associate_public_ip_address")):
                    self.add_attr(
                        sub.attrs[
                            "associate_public_ip_address"],
                        "TF046",
                        "associate_public_ip_address = "
                        "true on %s: the instance gets a "
                        "public IP and is reachable from "
                        "the internet on whatever ports "
                        "the security group opens, "
                        "bypassing the private-subnet "
                        "design most VPCs are built "
                        "around. Put it in a private "
                        "subnet behind a load balancer "
                        "or NAT, and reach it through "
                        "SSM or a bastion"
                        % block.describe())
                if sub.kind == "metadata_options":
                    tokens = _str_value(
                        sub.attr("http_tokens"))
                    if tokens == "optional" or \
                            tokens is None:
                        self.add_block(
                            sub, "TF047",
                            "metadata_options on %s %s: "
                            "IMDSv1 stays enabled, so any "
                            "SSRF or compromised process "
                            "on the instance can fetch "
                            "role credentials from "
                            "169.254.169.254 with a plain "
                            "GET, no session token "
                            "required; this is the exact "
                            "path of several famous cloud "
                            "breaches. Set http_tokens = "
                            "\"required\" to force IMDSv2"
                            % (block.describe(),
                               "sets http_tokens = "
                               "\"optional\""
                               if tokens else
                               "does not set http_tokens, "
                               "which defaults to optional"))
                if sub.kind in ("root_block_device",
                                "ebs_block_device", "ebs") \
                        and _is_false(
                            sub.attr("encrypted")):
                    self.add_attr(
                        sub.attrs["encrypted"], "TF048",
                        "%s encrypted = false on %s: "
                        "the boot/data volume is stored "
                        "unencrypted and snapshots of it "
                        "inherit that, and encryption "
                        "cannot be enabled in place "
                        "later. Set encrypted = true"
                        % (sub.kind, block.describe()))

    def _check_cloudfront_and_alb(self):
        for block in self.resources(
                "aws_cloudfront_distribution"):
            for sub in block.walk():
                policy = _str_value(sub.attr(
                    "viewer_protocol_policy"))
                if policy == "allow-all":
                    self.add_attr(
                        sub.attrs[
                            "viewer_protocol_policy"],
                        "TF044",
                        "viewer_protocol_policy = "
                        "\"allow-all\" on %s: viewers "
                        "can fetch the site over plain "
                        "http, so cookies, tokens and "
                        "content travel unencrypted and "
                        "can be read or modified on the "
                        "network path, even though a "
                        "certificate exists. Use "
                        "\"redirect-to-https\" (or "
                        "\"https-only\" for APIs)"
                        % block.describe())
        for block in self.resources("aws_lb_listener",
                                    "aws_alb_listener"):
            protocol = _str_value(block.attr("protocol"))
            if protocol is None or \
                    protocol.upper() != "HTTP":
                continue
            actions = block.child_blocks("default_action")
            redirects = any(
                _str_value(action.attr("type")) ==
                "redirect" for action in actions)
            if not redirects:
                self.add_block(
                    block, "TF045",
                    "HTTP listener on %s forwards "
                    "traffic without redirecting to "
                    "HTTPS: credentials and session "
                    "cookies cross the network in "
                    "plain text, and browsers mark the "
                    "site not secure. Make the HTTP "
                    "listener's default_action a "
                    "redirect to port 443, and serve "
                    "the application from the HTTPS "
                    "listener" % block.describe())

    def _check_eks(self):
        for block in self.resources("aws_eks_cluster"):
            for vpc in block.child_blocks("vpc_config"):
                public = vpc.attr("endpoint_public_access")
                cidrs = vpc.attr("public_access_cidrs")
                open_cidr = self._open_cidr_in(cidrs)
                if _is_false(public):
                    continue
                if cidrs is not None and not open_cidr:
                    continue
                explicit = _is_true(public)
                self.add_block(
                    vpc, "TF049",
                    "EKS API endpoint on %s is public "
                    "and reachable from %s: the "
                    "Kubernetes API server is exposed "
                    "to the internet, so its only "
                    "defenses are IAM authentication "
                    "and patch level, and it is "
                    "scanned continuously. Set "
                    "endpoint_public_access = false "
                    "and reach the API from inside "
                    "the VPC, or restrict "
                    "public_access_cidrs to your "
                    "office/VPN ranges"
                    % (block.describe(),
                       "0.0.0.0/0"
                       if open_cidr else
                       "0.0.0.0/0 by default, because "
                       "endpoint_public_access defaults "
                       "to true and no "
                       "public_access_cidrs restricts "
                       "it"),
                    severity=None if explicit
                    else "warning")

    # TF039, TF063, TF064, TF065
    def _check_expressions(self):
        for block in self.all_blocks:
            for attr in block.attr_list:
                value = attr.value
                if re.search(r"\"\$\{[^}]+\}\"", value):
                    self.add_attr(
                        attr, "TF039",
                        "interpolation-only expression "
                        "in %s (%s): wrapping a single "
                        "reference in \"${...}\" is "
                        "pre-0.12 syntax; current "
                        "Terraform warns about it, and "
                        "it forces the value to a "
                        "string, so a list or number "
                        "arrives mangled or as a type "
                        "error at the use site. Write "
                        "the reference bare: %s = var.x, "
                        "not \"%s\""
                        % (block.describe(), attr.name,
                           attr.name, "${var.x}"))
                element = re.search(
                    r"\belement\s*\(([^)]*)\)", value)
                if element and "count.index" in \
                        element.group(1):
                    self.add_attr(
                        attr, "TF063",
                        "element(..., count.index) in "
                        "%s (%s): element() wraps its "
                        "index modulo the list length "
                        "instead of erroring, so when "
                        "count outgrows the list, "
                        "instances silently reuse "
                        "earlier values (two instances "
                        "in the same subnet, say) "
                        "instead of failing the plan. "
                        "Index directly, list[count."
                        "index], so an out-of-range "
                        "index is an error, or use "
                        "for_each"
                        % (block.describe(), attr.name))
                for args in self._call_args(value,
                                            "lookup"):
                    if len(args) == 2:
                        self.add_attr(
                            attr, "TF064",
                            "lookup() with no default in "
                            "%s (%s): if the key is "
                            "absent, lookup errors at "
                            "plan time, and the failure "
                            "appears only in the "
                            "environment whose map lacks "
                            "the key. Pass a third "
                            "argument as the default, or "
                            "use try(map[key], fallback) "
                            "where absence is expected"
                            % (block.describe(),
                               attr.name))
                        break
                for args in self._call_args(value, "try"):
                    if len(args) >= 2 and args[-1].strip() \
                            in ("null", '""', "false",
                                "0"):
                        self.add_attr(
                            attr, "TF065",
                            "try(..., %s) in %s (%s): "
                            "the fallback swallows every "
                            "error in the first "
                            "expression, including typos "
                            "and renamed attributes, and "
                            "replaces it with an empty "
                            "value, so misconfiguration "
                            "plans cleanly and fails at "
                            "runtime. Narrow the try to "
                            "the expression that can "
                            "legitimately fail, or let "
                            "the error surface"
                            % (args[-1].strip(),
                               block.describe(),
                               attr.name))
                        break

    @staticmethod
    def _call_args(text, func):
        """Argument lists of calls to *func* in *text*.

        Splits on top-level commas, respecting nested
        brackets and string literals. Best effort, like
        everything here.
        """
        results = []
        for match in re.finditer(r"\b%s\s*\(" % func, text):
            depth = 1
            args = []
            current = []
            in_string = False
            i = match.end()
            while i < len(text) and depth > 0:
                ch = text[i]
                if in_string:
                    current.append(ch)
                    if ch == "\\" and i + 1 < len(text):
                        current.append(text[i + 1])
                        i += 1
                    elif ch == '"':
                        in_string = False
                elif ch == '"':
                    in_string = True
                    current.append(ch)
                elif ch in "([{":
                    depth += 1
                    current.append(ch)
                elif ch in ")]}":
                    depth -= 1
                    if depth > 0:
                        current.append(ch)
                elif ch == "," and depth == 1:
                    args.append("".join(current))
                    current = []
                else:
                    current.append(ch)
                i += 1
            if depth == 0:
                args.append("".join(current))
                results.append(
                    [arg for arg in args
                     if arg.strip() != ""])
        return results


def scan_text(text, filename="<stdin>"):
    """Scan Terraform *text* and return a list of Finding.

    A file that is not recognizably Terraform yields a
    ``TF001`` finding rather than an exception or a silent
    skip. An empty file is valid Terraform and is clean.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.tf files."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".tf"):
                        found.append(os.path.join(root,
                                                  name))
            if not found:
                errors.append("terraform-traps: no *.tf "
                              "files under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "terraform-traps: %s: no such file or "
                "directory" % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="terraform-traps",
        description="Scan Terraform files for traps that "
                    "nothing complains about: security "
                    "groups open to 0.0.0.0/0, public S3 "
                    "buckets, unencrypted storage, "
                    "publicly accessible databases, IAM "
                    "wildcard policies, hardcoded "
                    "passwords and keys, unpinned "
                    "providers and modules, provisioners, "
                    "count-over-list renumbering, "
                    "interpolation-only expressions, and "
                    "more. It complements "
                    "Checkov/tfsec/tflint rather than "
                    "replacing them. Exit code: 0 clean "
                    "(info findings don't count), 1 "
                    "warning or error findings, 2 usage "
                    "problems or unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Terraform files to scan; a "
                             "directory is scanned "
                             "recursively for *.tf, and - "
                             "reads standard input")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--format", choices=("text", "json"),
                        default=None, help="output format")
    parser.add_argument(
        "--min-severity",
        choices=("error", "warning", "info"),
        default="info",
        help="only report findings at this severity or "
             "above (default: info, i.e. everything); "
             "filtered-out findings do not affect the "
             "exit code")
    parser.add_argument("--version", action="version",
                        version="terraform-traps " +
                        __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Terraform file, "
                     "directory, or - for stdin")
    as_json = args.json or args.format == "json"
    min_rank = SEVERITY_RANK[args.min_severity]

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("terraform-traps: %s: %s"
                  % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(
            f for f in found
            if SEVERITY_RANK[f.severity] <= min_rank)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if as_json:
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("terraform-traps: %d file(s), %d error(s), "
              "%d warning(s), %d info"
              % (scanned, counts["error"],
                 counts["warning"], counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

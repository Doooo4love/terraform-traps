# terraform-traps

A `.tf` file looks declarative and safe, and the failures
live in what the defaults and the addressing scheme quietly
do. Somebody opened SSH "temporarily" with
`cidr_blocks = ["0.0.0.0/0"]` so they could debug from
home. That is valid HCL, it passes `terraform validate`, it
applies cleanly, and within the hour every scanner on the
internet is knocking on port 22. Somebody else set
`acl = "public-read"` on an uploads bucket to make a demo
work, and the bucket stayed public after the demo shipped.
A third stack numbered its instances with
`count = length(var.names)`, and when the first name came
off the list, every later index shifted by one, so the next
apply destroyed and recreated machines that had not changed
at all. The database password was typed straight into
`main.tf`, where it lives in git history forever and in the
state file in plain text, because state records attribute
values as they are. `skip_final_snapshot = true` sat next
to `deletion_protection = false`, both copied from a
tutorial, so one mistaken destroy would take the database
and its last snapshot with it.

The quieter versions are everywhere once you look. A
provider declared without a version constraint installs
whatever is newest on the day of the apply, including the
major release with breaking changes. A module fetched at
`?ref=main` runs whatever that branch points at, with your
cloud credentials. An output of a database password without
`sensitive = true` prints the password into the CI log,
where it is retained and searchable. `metadata_options`
with `http_tokens = "optional"` leaves IMDSv1 enabled, so
any SSRF bug on the instance can fetch role credentials
with a plain GET. An EKS cluster with no
`endpoint_public_access` setting has a public API endpoint
open to `0.0.0.0/0`, because that is the default.
`element(var.subnets, count.index)` wraps its index modulo
the list length instead of erroring, so an oversized count
silently puts two instances in the same subnet.
`ignore_changes = all` means the file stops describing
what exists, forever, and nothing says so.

terraform-traps reads HCL line by line, tracking blocks and
attributes (comments and heredoc bodies are handled, and
braces inside strings are not mistaken for structure), and
flags the shapes that produce those bugs, explaining in
plain English what Terraform or the cloud actually does
with the configuration and what to write instead: restrict
the CIDR, block public access on the bucket, use
`for_each` over a map, mark the output sensitive, pin the
provider and the module. Point it at files, a directory,
or stdin. Standard-library Python 3.9+, no dependencies,
and in particular no HCL parser library: the scanner is
block-aware and deliberately narrow, which the limitations
below are honest about.

This complements Checkov, tfsec/trivy and tflint; it does
not replace them. Those tools parse HCL properly, evaluate
variables and modules across files, and carry large policy
libraries mapped to compliance frameworks. If you can run
them, run them. What this gives you is a zero-install pass
that runs anywhere Python runs, with no downloads and no
configuration, that puts the security traps and the
correctness traps in one list: the open security group and
the public bucket next to the `count` renumbering, the
interpolation-only expression, the quoted type constraint,
the duplicate attribute, the backend that references a
variable. Detection is shape-based and per-file, so a value
that arrives through a variable default in another file, a
module output, or a `dynamic` block can be missed, and a
safeguard defined in a sibling file is not seen. A
restricted CIDR, `encrypted = true`, a `sensitive = true`
output, an HTTP listener that redirects to HTTPS, and a
pinned provider version are all left alone, because all of
those are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/terraform-traps
terraform-traps main.tf
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/terraform-traps
cd terraform-traps
python3 -m terraform_traps main.tf
```

## What it looks like

There's a deliberately trap-laden stack in `examples/`.
Checking it (output trimmed) gives:

```console
$ terraform-traps examples/main.tf
...
examples/main.tf:62:2: error TF003 sg-admin-port-open-world: port 22 (SSH) open to 0.0.0.0/0 in aws_security_group.web: remote administration exposed to the whole internet is brute-forced and credential-stuffed continuously, and a single weak key or password is a full host compromise. Restrict the source to your VPN/bastion range, or drop inbound admin access entirely and use SSM Session Manager / EC2 Instance Connect
...
examples/main.tf:87:2: warning TF038 count-over-list: count = length(var.instance_names) on aws_instance.web numbers instances by list position: removing or reordering an element in the middle shifts every later index, so Terraform sees different values at the same addresses and destroys and recreates instances that did not change. Use for_each over a map or set of names so each instance is addressed by a stable key
...
terraform-traps: 1 file(s), 17 error(s), 39 warning(s), 22 info
```

The example triggers 62 of the 68 rules. The six it does
not are the invalid-structure checks (unbalanced braces, a
duplicate attribute, an unknown top-level block, a backend
referencing a variable), which would make the file
unreadable as a stack, and the two "missing safeguard"
checks for the bucket, whose public access block and
versioning configuration are present in the example but
switched off, which is the more common way to get it
wrong.

## Usage

```bash
terraform-traps main.tf                  # one file
terraform-traps main.tf variables.tf     # several
terraform-traps infra/                   # a directory: *.tf, recursively
terraform-traps - < main.tf              # stdin
terraform-traps --json main.tf           # machine-readable findings
terraform-traps --format json main.tf    # same thing
terraform-traps --min-severity warning infra/   # drop the info findings
terraform-traps --min-severity error infra/     # only the security landmines
```

Findings print as `file:line:col: severity CODE rule-id:
explanation`, followed by a one-line summary. Rule codes
(`TF002` and friends) are stable, so a CI baseline can key
on them even if a message is reworded later. Exit codes: 0
if everything is clean (info findings don't count), 1 if
any warning or error trap was found, 2 for usage problems
and unreadable files. `--min-severity` filters findings
before counting, so filtered-out findings do not affect
the exit code either; `--min-severity error` in CI and the
full run locally is a reasonable split. Directory scans
skip `.git`, `.terraform`, `__pycache__`, `venv`/`.venv`
and friends. Only `*.tf` files are picked up in a
directory; `.tfvars` files are not scanned, because they
are values, not configuration, and most of these checks
would be noise there.

There is also a small library API if you want findings in
your own tooling:

```python
from terraform_traps import scan_text, scan_file, RULES

for finding in scan_file("main.tf"):
    print(finding.code, finding.severity, finding.message)
```

## What it checks

| Code | Rule | Severity | What it catches |
| --- | --- | --- | --- |
| `TF001` | `invalid-terraform-structure` | error | Unbalanced braces, a block with the wrong number of labels, or no recognizable blocks at all: Terraform rejects the file and nothing in it plans |
| `TF002` | `sg-ingress-open-world` | error | Security group ingress from `0.0.0.0/0` (or `::/0`): the port is reachable from every address on the internet. Restrict the CIDR or put the instance behind a load balancer, bastion or VPN |
| `TF003` | `sg-admin-port-open-world` | error | SSH (22), RDP (3389) or all ports (protocol `"-1"`) open to the world: remote administration brute-forced continuously. Restrict the source, or use SSM Session Manager |
| `TF004` | `sg-egress-open-world` | warning | Egress to `0.0.0.0/0`, especially protocol `"-1"`: a compromised host can exfiltrate data and fetch payloads. Restrict egress to what the workload needs |
| `TF005` | `s3-public-acl` | error | `acl = "public-read"` or `"public-read-write"` on a bucket: its contents are readable (or writable) by anyone. Use a private ACL plus a public access block; serve public content via CloudFront |
| `TF006` | `s3-public-access-block-missing` | warning | An `aws_s3_bucket` with no `aws_s3_bucket_public_access_block` in the file: nothing stops a later policy or ACL change from making it public |
| `TF007` | `s3-public-access-block-disabled` | error | A public access block flag (`block_public_acls`, `block_public_policy`, ...) set to `false`: the guardrail is present but switched off |
| `TF008` | `s3-public-bucket-policy` | error | Bucket policy with `Principal = "*"`: everyone, including unauthenticated internet requests, whatever the ACL says |
| `TF009` | `ebs-volume-unencrypted` | warning | `aws_ebs_volume` with `encrypted = false`: data and snapshots unencrypted, and encryption cannot be enabled in place later |
| `TF010` | `rds-storage-unencrypted` | warning | `storage_encrypted = false` on a database: storage, backups and snapshots unencrypted; fixing it later means snapshot, copy, restore, cutover |
| `TF011` | `rds-publicly-accessible` | error | `publicly_accessible = true` on a database or warehouse: reachable from the internet where the security group allows, defended only by its password |
| `TF012` | `skip-final-snapshot` | warning | `skip_final_snapshot = true`: deleting the database takes no final snapshot, so the data is unrecoverable the moment the delete finishes |
| `TF013` | `deletion-protection-disabled` | warning | `deletion_protection = false` on a database, cluster or load balancer: a destroy or forced replacement removes it in one step |
| `TF014` | `iam-policy-wildcard-action` | error | IAM policy with `Action = "*"` (jsonencode, heredoc JSON, or `aws_iam_policy_document`): every API action, including future ones. List what the workload calls |
| `TF015` | `iam-policy-wildcard-resource` | warning | IAM policy with `Resource = "*"`: the actions apply to every matching resource in the account, present and future. Scope to specific ARNs |
| `TF016` | `iam-policy-notaction` | warning | IAM policy using `NotAction`/`not_actions`: grants everything except the listed actions, so the grant silently grows as AWS adds services |
| `TF017` | `hardcoded-password` | error | A literal `password`/`master_password` value: readable in the repo, in git history forever, and in state in plain text. Source it from a secrets manager and rotate it |
| `TF018` | `hardcoded-aws-access-key` | error | A literal AWS access key id (`AKIA...`) in the configuration: half of a working credential, published to anyone with repo access |
| `TF019` | `hardcoded-secret-attribute` | error | A literal `secret_key`, `api_key`, `client_secret` and friends: same exposure as a hardcoded password, in history and in state |
| `TF020` | `sensitive-output-not-marked` | warning | An output referencing a password/secret/private key without `sensitive = true`: printed into apply output and CI logs |
| `TF021` | `iam-access-key-secret-output` | error | An output of `aws_iam_access_key.*.secret` without `sensitive = true`: a working AWS credential in the log |
| `TF022` | `variable-secret-default` | warning | A secret-looking variable with a literal `default`: committed to the repo, and every environment that forgets to override it runs with the known value |
| `TF023` | `variable-secret-not-sensitive` | warning | A secret-looking variable not marked `sensitive = true`: its value prints in plan/apply output and CI logs |
| `TF024` | `provider-version-unpinned` | warning | A provider with no version constraint in `required_providers`: init installs the newest release that day, breaking changes included. Pin it and commit the lock file |
| `TF025` | `provider-version-unbounded` | info | A provider version constraint like `">= 5.0"` with no upper bound: accepts every future major version. Bound it with `~>` or `<` |
| `TF026` | `missing-required-version` | info | No `required_version` (info): the configuration runs under whatever Terraform version each machine happens to have |
| `TF027` | `backend-s3-unencrypted` | warning | S3 backend without `encrypt = true`: the state file, secrets included, stored without backend-requested encryption |
| `TF028` | `backend-s3-no-locking` | warning | S3 backend with no locking (no `dynamodb_table`, no `use_lockfile`): concurrent applies overwrite each other's state and orphan resources |
| `TF029` | `backend-uses-variables` | error | A backend block referencing `var.`, `local.` or `terraform.workspace`: backends are configured before those exist, so init fails. Use `-backend-config` files |
| `TF030` | `module-source-unpinned-ref` | warning | A git module source at `?ref=main` (or no ref): whatever the branch points at on apply day runs with your credentials. Pin a tag or full SHA |
| `TF031` | `module-version-unpinned` | warning | A registry module with no `version`, or an unbounded one: init installs the newest release, breaking input/output changes included |
| `TF032` | `provisioner-local-exec` | warning | `local-exec` provisioner: runs on the operator's machine at create/destroy only, outside Terraform's state model; failures leave half-configured systems |
| `TF033` | `provisioner-remote-exec` | warning | `remote-exec` provisioner: SSH commands at create/destroy only, drift invisible, mid-script failure taints the resource. Bake it into the image or user_data |
| `TF034` | `provisioner-on-failure-continue` | warning | Provisioner `on_failure = continue`: a failed provisioning script reports success and the half-configured system ships |
| `TF035` | `null-resource-no-triggers` | info | `null_resource` with no `triggers` (info): its provisioners run once at creation and never again, even when the script changes |
| `TF036` | `lifecycle-ignore-changes-all` | warning | `lifecycle { ignore_changes = all }`: Terraform stops reconciling every attribute, so drift and console edits are silently ignored forever |
| `TF037` | `s3-force-destroy` | warning | `force_destroy = true` on a bucket: destroy deletes every object and version first instead of failing on a non-empty bucket |
| `TF038` | `count-over-list` | warning | `count = length(var.x)`: instances numbered by list position, so removing an element renumbers the rest and destroys/recreates unchanged machines. Use `for_each` |
| `TF039` | `interpolation-only-expression` | warning | Interpolation-only expression `"${var.x}"`: pre-0.12 syntax that forces the value to a string. Write the reference bare |
| `TF040` | `quoted-type-constraint` | warning | Quoted type constraint `type = "list"`: legacy syntax, and quoted `list`/`map` mean `list(any)`/`map(any)`. Write the type unquoted |
| `TF041` | `depends-on-overuse` | info | `depends_on` listing four or more resources (info): usually missing implicit references; broad explicit dependencies serialize the graph and can create cycles |
| `TF042` | `external-data-source` | warning | `data "external"`: runs a local program at plan time on every machine, with the operator's credentials. Prefer a provider data source |
| `TF043` | `http-source-url` | warning | A module or provider `source` over plain `http://`: code Terraform executes with your credentials, downloadable over an unauthenticated path |
| `TF044` | `cloudfront-allow-all` | warning | CloudFront `viewer_protocol_policy = "allow-all"`: viewers can fetch over plain http, cookies and content unencrypted. Use `redirect-to-https` |
| `TF045` | `alb-http-listener-no-redirect` | warning | An ALB HTTP listener that forwards instead of redirecting to HTTPS: credentials and session cookies cross the network in plain text |
| `TF046` | `ec2-public-ip` | warning | `associate_public_ip_address = true`: the instance is reachable from the internet on whatever the security group opens, bypassing the private-subnet design |
| `TF047` | `imdsv1-allowed` | warning | `metadata_options` with `http_tokens = "optional"` (or unset): IMDSv1 stays enabled, so an SSRF bug can fetch role credentials with a plain GET. Require IMDSv2 |
| `TF048` | `root-volume-unencrypted` | warning | `root_block_device`/`ebs_block_device` with `encrypted = false`: boot/data volume and its snapshots unencrypted, not fixable in place |
| `TF049` | `eks-public-endpoint-open` | error | EKS API endpoint public and open to `0.0.0.0/0`, including by default when `endpoint_public_access` is unset: the Kubernetes API exposed to the internet |
| `TF050` | `rds-backup-retention-zero` | warning | `backup_retention_period = 0`: automated backups off, no point-in-time restore after a bad migration or dropped table |
| `TF051` | `rds-multi-az-disabled` | info | `multi_az = false` (info): single-AZ database, downtime on AZ failure or host maintenance with no standby |
| `TF052` | `random-password-too-short` | warning | `random_password` with `length` under 16: generated passwords have no memorability excuse; use 16+, 24+ for master passwords |
| `TF053` | `tls-private-key-in-state` | warning | `tls_private_key` resource: the private key is stored in state in plain text, so state access is key access |
| `TF054` | `private-key-file-read` | warning | `file()` reading a `.pem`/`.key`/`id_rsa` private key into the configuration: copied into state and plan output |
| `TF055` | `templatefile-with-secret` | warning | `templatefile()` passed a password/secret: the rendered result, secret included, lands in state and usually in user_data on the instance |
| `TF056` | `user-data-hardcoded-secret` | error | A hardcoded secret in `user_data` (inline or heredoc): visible in the EC2 console/API, in state, and via the metadata service from inside the instance |
| `TF057` | `missing-tags` | info | A taggable resource with no `tags` and no provider `default_tags` (info): unattributable in cost reports, incidents and cleanups |
| `TF058` | `variable-no-type` | info | A variable with no `type` (info): bad inputs fail deep inside the configuration instead of at the boundary |
| `TF059` | `s3-versioning-missing` | info | A bucket with no versioning configured in the file (info): an overwrite or delete is irreversible the moment it happens |
| `TF060` | `s3-versioning-disabled` | warning | Bucket versioning `status = "Suspended"`/`"Disabled"`, or inline `enabled = false`: new writes stop being protected |
| `TF061` | `prevent-destroy-missing` | info | A database or bucket with no `lifecycle { prevent_destroy = true }` (info): a destroy or forced replacement proceeds on the strength of an unread plan |
| `TF062` | `create-before-destroy-missing` | info | An `aws_launch_configuration` with no `create_before_destroy` (info): replacement tries to delete the old one while the ASG still references it and the apply fails |
| `TF063` | `element-wrap-around` | info | `element(list, count.index)` (info): `element()` wraps modulo the list length, so an oversized count silently reuses values instead of erroring |
| `TF064` | `lookup-no-default` | warning | `lookup(map, key)` with no default: errors at plan time in exactly the environment whose map lacks the key |
| `TF065` | `try-masking-fallback` | info | `try(..., null)` / `try(..., "")` (info): the fallback swallows every error, including typos, so misconfiguration plans cleanly and fails at runtime |
| `TF066` | `iam-access-key-resource` | warning | `aws_iam_access_key` resource: a long-lived, non-expiring credential stored in state. Prefer roles and short-lived credentials |
| `TF067` | `duplicate-attribute` | error | The same attribute set twice in one block: HCL rejects it with 'Attribute redefined' instead of taking the last value |
| `TF068` | `unknown-top-level-block` | error | An unknown top-level block type (usually a typo like `resorce`): Terraform rejects the file at init/validate and nothing in it runs |

## What it is not

It is not a Terraform validator, a style guide, or a
substitute for Checkov, tfsec/trivy or tflint on a
repository that can support them. It will not tell you
whether your module boundaries are sensible, whether a
variable should have a validation block, or whether your
naming convention is consistent. `terraform fmt`,
`terraform validate` and tflint own that ground. It also
does not evaluate anything: a security group whose
`cidr_blocks` comes from a variable is only as safe as the
variable, and this tool cannot see the value. What it
catches is the trap that is written down in the file, in
the shape people actually write it, including the defaults
that only bite when nobody writes anything at all.

A few shapes that look suspicious and are deliberately
left alone:

- Ingress restricted to a VPC or office CIDR, including
  SSH from a bastion range. That is the fix, not the trap.
- An HTTP listener whose default action redirects to
  HTTPS. That is the standard pattern.
- `count = var.enabled ? 1 : 0` and literal counts. Only
  `count = length(...)` over a list renumbers anything.
- A registry module or provider pinned with `~>`, and a
  git module pinned to a tag or a full commit SHA.
- `try()` with a real fallback value, `lookup()` with a
  default, and `element()` with a fixed index.
- Secrets referenced from variables, data sources or a
  secrets manager, and outputs marked `sensitive = true`.
  The value is still in state, but that is a state-storage
  problem, not a finding here.

## Limitations

Honest ones, so you know where the edges are:

- There is no HCL parser. The scanner tracks blocks and
  attributes line by line and recovers the structure of
  conventionally formatted Terraform: one argument per
  line, blocks with braces on the header line. Deeply
  nested one-line blocks, `dynamic` blocks generating
  ingress rules, and expressions split across lines
  without brackets can be misread or missed. Comments
  (`#`, `//`, `/* */`) and heredoc bodies are handled, so
  a trap mentioned in a comment is not flagged; the two
  deliberate exceptions are a secret inside a `user_data`
  heredoc and a wildcard inside a JSON policy heredoc,
  where the body is the finding.
- Detection is per-file and shape-based. It does not
  evaluate variables, follow modules, merge the files in a
  directory into one configuration, or know what a
  resource's arguments mean beyond the shapes listed
  above. A public access block in `security.tf` does not
  silence the missing-block warning for a bucket in
  `main.tf`, and a `0.0.0.0/0` that arrives through a
  variable default is not seen. Checkov and tfsec, which
  build the full graph, will read a real codebase more
  faithfully.
- Several checks are deliberately narrow to keep false
  positives down. The admin-port check only fires on an
  open CIDR. The missing-tags check knows a fixed list of
  taggable resource types and stays quiet when the
  provider sets `default_tags`. The EKS check fires on a
  public endpoint that is open or unrestricted, not on
  one restricted to named CIDRs. Hardcoded-secret checks
  match known attribute names and the `AKIA` key shape,
  not entropy, so a secret in a creatively named local
  will slip through.
- Info findings (missing tags, missing `required_version`,
  no `prevent_destroy`, `multi_az = false`, and friends)
  are heuristics about surprise and cost, not bugs: a dev
  database without Multi-AZ and an untagged throwaway
  bucket are sometimes deliberate. They do not affect the
  exit code, and `--min-severity warning` drops them.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable `TF` code (take the
next free number; codes are never reused), and a message
that explains the actual behavior, what Terraform, the
provider or the cloud does with this configuration, plus
the fix. Rules that would fire on restricted CIDRs,
redirecting HTTP listeners, sensitive outputs or pinned
versions will be asked to narrow themselves by shape
first; keeping false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
# or, if you have pytest:
python3 -m pytest tests/
```

The test suite has 202 tests: at least one positive and
one negative case per rule, plus CLI tests for JSON
output, stdin, `--min-severity`, exit codes and directory
scans.

MIT licensed.

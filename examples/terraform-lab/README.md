# Terraform lab: a deliberately misconfigured VPC

A small, cheap environment for running VPC Lens against real AWS. It is also the ground-truth case for
`scripts/validate_against_naa.py`.

```bash
cd examples/terraform-lab
terraform init && terraform apply          # ~1 minute; 3 × t3.micro, no key pairs
vpclens scan --region us-west-2 -o lab-report.html --snapshot-out lab-snapshot.json
python ../../scripts/validate_against_naa.py --region us-west-2 --out RESULTS.md
terraform destroy                          # don't forget
```

The scan and its snapshot are a map of the account's exposures: `.gitignore` keeps `*-report.html` and
`*-snapshot.json` out of commits. Commit only `RESULTS.md` (the script leaves the account ID out of it).

### On a brand-new AWS account

Two one-time limits can stop `terraform apply` at the instances. Everything else is already created, so just
run `terraform apply` again once the limit is cleared:

- **`PendingVerification`**: AWS validates a new account's first EC2 launch in a region. You get an email when
  it's done, usually within minutes (up to 4 hours).
- **`VcpuLimitExceeded`**: new accounts can run 4 vCPUs of standard instances, and three `t3.micro` need 6.
  Use 1-vCPU instances instead: `terraform apply -var instance_type=t2.micro`. Nothing in the expected
  results depends on the instance type.

### Windows (Command Prompt)

The same commands work; set the profile with `set AWS_PROFILE=lab` instead of `export`, use `py` for
`python`, and backslashes in the script path (`py ..\..\scripts\validate_against_naa.py`).

## Expected results

| Case | Resource | Expected VPC Lens result | Why |
|---|---|---|---|
| 1 | `lab-bastion` | **critical** `EXPOSED-ADMIN` (tcp/22), **medium** `IMDSV1` | Public IP, IGW route, default NACL, SG 22 from 0.0.0.0/0 |
| 2 | `lab-app` | **high** `SG-OPEN-LATENT` for `lab-app-sg` (SSH, PostgreSQL, Redis) with reason *"no public IPv4 address, and subnet lab-private has no route to an internet gateway"* | Same rule shape as case 1, but private |
| 3 | `lab-hardened` | **not exposed**; inspector shows *"NACL … inbound rule \* denies it"* | NACL only admits 10.99.0.0/16 |
| 4 | `lab-app-sg` Redis rule | appears inside case 2 via prefix list `lab-partner-ranges` | 0.0.0.0/0 hidden in a customer-managed prefix list |
| — | VPC | `VPC-NO-FLOW-LOGS`, `SUBNET-AUTO-PUBLIC-IP` (lab-public), `NACL-ADMIN-INGRESS` | |

Network Access Analyzer should agree on cases 1–3: only `lab-bastion` reachable, on tcp/22.

Record the actual output in `RESULTS.md` and commit it.

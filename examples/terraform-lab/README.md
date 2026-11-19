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

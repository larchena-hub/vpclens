# Deliberately misconfigured lab VPC for trying `vpclens scan` against a real account.
# Cost: three t3.micro instances (var.instance_type) (free-tier hours are shared across them) + two public IPv4s (~$0.005/hr each).
# No NAT, no RDS. Expected findings are listed in README.md next to this file.
# DESTROY when done:  terraform destroy
# By default SSH is open to 0.0.0.0/0 so VPC Lens has something to find; override var.lab_ssh_cidr if you prefer.
# Instances are launched without a key pair, so nobody can actually log in.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-west-2"
}

variable "lab_ssh_cidr" {
  type    = string
  default = "0.0.0.0/0"
}

# New AWS accounts start with a 4-vCPU limit on standard instances; three t3.micro need 6.
# On a new account use: terraform apply -var instance_type=t2.micro  (1 vCPU each)
variable "instance_type" {
  type    = string
  default = "t3.micro"
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_availability_zones" "az" {
  state = "available"
}

resource "aws_vpc" "lab" {
  cidr_block           = "10.99.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "vpclens-lab" }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "vpclens-lab-igw" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.99.0.0/24"
  availability_zone       = data.aws_availability_zones.az.names[0]
  map_public_ip_on_launch = true # finding: SUBNET-AUTO-PUBLIC-IP
  tags                    = { Name = "lab-public" }
}

resource "aws_subnet" "private" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.99.10.0/24"
  availability_zone = data.aws_availability_zones.az.names[0]
  tags              = { Name = "lab-private" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
  tags = { Name = "lab-public-rt" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "bastion" {
  name        = "lab-bastion-sg"
  description = "SSH open to the world (finding: EXPOSED-ADMIN)"
  vpc_id      = aws_vpc.lab.id
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.lab_ssh_cidr]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "app" {
  name        = "lab-app-sg"
  description = "Same mistake in a private subnet (finding: SG-OPEN-LATENT)"
  vpc_id      = aws_vpc.lab.id
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  # Case 4 lives inline (not as an aws_security_group_rule): mixing inline rules with standalone rule
  # resources on one SG makes Terraform remove the standalone rule on the next apply.
  ingress {
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    prefix_list_ids = [aws_ec2_managed_prefix_list.everyone.id]
    description     = "redis for partners"
  }
}

resource "aws_instance" "bastion" {
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.bastion.id]
  metadata_options {
    http_tokens = "optional" # finding: IMDSV1
  }
  tags = { Name = "lab-bastion" }
}

resource "aws_instance" "app" {
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.private.id
  vpc_security_group_ids = [aws_security_group.app.id]
  metadata_options {
    http_tokens = "required"
  }
  tags = { Name = "lab-app" }
}

# --- Case 3: hardened subnet. Same "SSH from 0.0.0.0/0" SG and a public IP, but the NACL only admits the
# VPC's own range. Correct answer: NOT reachable (VPC Lens < 0.2 wrongly reported this as critical).
resource "aws_subnet" "hardened" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.99.20.0/24"
  availability_zone       = data.aws_availability_zones.az.names[0]
  map_public_ip_on_launch = false
  tags                    = { Name = "lab-hardened" }
}

resource "aws_route_table_association" "hardened" {
  subnet_id      = aws_subnet.hardened.id
  route_table_id = aws_route_table.public.id
}

resource "aws_network_acl" "hardened" {
  vpc_id     = aws_vpc.lab.id
  subnet_ids = [aws_subnet.hardened.id]
  ingress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "10.99.0.0/16"
    from_port  = 0
    to_port    = 0
  }
  egress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
  tags = { Name = "lab-hardened-nacl" }
}

resource "aws_instance" "hardened" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.hardened.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.bastion.id]
  metadata_options {
    http_tokens = "required"
  }
  tags = { Name = "lab-hardened" }
}

# --- Case 4: 0.0.0.0/0 hidden inside a customer-managed prefix list (VPC Lens >= 0.2 expands it).
resource "aws_ec2_managed_prefix_list" "everyone" {
  name           = "lab-partner-ranges"
  address_family = "IPv4"
  max_entries    = 2
  entry {
    cidr        = "0.0.0.0/0"
    description = "looks like a partner list, is the whole internet"
  }
}

output "next_steps" {
  value = <<-EOT
    1. vpclens scan --region ${var.region} -o lab-report.html --snapshot-out lab-snapshot.json
    2. python ../../scripts/validate_against_naa.py --region ${var.region} --out RESULTS.md
    3. terraform destroy
  EOT
}

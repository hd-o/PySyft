terraform {
  required_version = ">= 1.5, < 2"
  required_providers {
    aws      = { source = "hashicorp/aws", version = "= 6.75.0" }
    external = { source = "hashicorp/external", version = "= 2.3.5" }
  }
}

provider "aws" { region = var.region }
data "aws_subnet" "public" { id = var.public_subnets[0] }

locals {
  handles = sort(concat(keys(var.participants), [var.enclave_email]))
  pairs   = flatten([for i, a in local.handles : [for b in slice(local.handles, i + 1, length(local.handles)) : { a = a, b = b }]])
}

module "storage" {
  source          = "../../../infra/aws/s3"
  bucket_name     = var.bucket_name
  participants    = { for handle, member in var.participants : handle => member.principal_arn }
  ecs_task_handle = var.enclave_email
  pairs           = [for pair in local.pairs : [pair.a, pair.b]]
  force_destroy   = var.disposable
}

resource "aws_cloudformation_stack" "network" {
  name          = "${var.name}-net"
  template_body = jsonencode(yamldecode(file("${path.module}/network.yaml")))
  parameters = {
    Vpc               = var.vpc_id
    PublicSubnets     = join(",", var.public_subnets)
    AvailabilityZone  = data.aws_subnet.public.availability_zone
    PrivateCidr       = var.private_cidr
    FirstVerifierCidr = var.verifier_cidrs[0]
  }
}
resource "aws_vpc_security_group_ingress_rule" "other_verifiers" {
  for_each          = toset(slice(var.verifier_cidrs, 1, length(var.verifier_cidrs)))
  security_group_id = aws_cloudformation_stack.network.outputs.LoadBalancerGroup
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = each.key
}

resource "aws_cloudformation_stack" "capacity" {
  name          = "${var.name}-capacity"
  template_body = jsonencode(yamldecode(file("${path.module}/capacity.yaml")))
  capabilities  = ["CAPABILITY_NAMED_IAM"]
  parameters = {
    Vpc     = var.vpc_id
    Subnets = aws_cloudformation_stack.network.outputs.Subnet
  }
}

resource "aws_iam_role" "execution" {
  name_prefix = "syft-nitro-pull-"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ecs-tasks.amazonaws.com" }
    }]
  })
}
locals {
  # The reference repository is dedicated to images every verifier can audit.
  ecr_image = regex("^(?P<account>[0-9]{12})\\.dkr\\.ecr\\.[^/]+/(?P<repository>[^@]+)@", var.image)
  image_readers = merge(
    { for handle in keys(var.participants) : handle => reverse(split("/", module.storage.roles[handle].role_arn))[0] },
    { "ecs-execution" = aws_iam_role.execution.id }
  )
}

resource "aws_iam_role_policy" "pull_guest" {
  for_each = local.image_readers
  role     = each.value
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*" },
      {
        Effect   = "Allow", Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
        Resource = "arn:aws:ecr:${var.region}:${local.ecr_image.account}:repository/${local.ecr_image.repository}"
      }
    ]
  })
}

locals {
  roster = jsonencode({
    version = 1
    members = [for handle, role in module.storage.roles : merge(
      { id = handle, provider = "aws", role_arn = role.role_arn, role_id = role.role_id },
      handle == var.enclave_email ? tomap({ nitro_policy_sha256 = format("%064d", 0) }) : tomap({ key_fingerprint = var.participants[handle].key_fingerprint })
    )]
  })
  guest_environment = {
    SYFT_ENCLAVE_EMAIL                = var.enclave_email
    SYFT_ENCLAVE_DATA_OWNERS          = join(",", sort(tolist(var.data_owners)))
    SYFT_ENCLAVE_REQUIRE_TEE          = "true"
    SYFT_ENCLAVE_FRESH_STATE          = "true"
    SYFT_ENCLAVE_PERSIST_OWNER_STATE  = "false"
    SYFT_ENCLAVE_ATTESTATION_PROVIDER = "nitro"
    SYFT_ENCLAVE_ROSTER_CONTENT       = local.roster
    SYFT_ENCLAVE_ROSTER_SHA256        = sha256(local.roster)
    SYFT_ENCLAVE_STORAGE = jsonencode({
      bucket = module.storage.bucket, region = var.region, roster_path = "/run/syft-enclave/roster.json"
    })
  }
  container = {
    name         = "enclave"
    image        = var.image
    essential    = true
    user         = "0:0"
    environment  = [for k, v in local.guest_environment : { name = k, value = v }]
    portMappings = [{ containerPort = 8080, protocol = "tcp" }]
  }
  task = {
    family               = var.name, networkMode = "awsvpc", requiresCompatibilities = ["MANAGED_INSTANCES"]
    cpu                  = "2048", memory = "8192"
    runtimePlatform      = { cpuArchitecture = "X86_64", operatingSystemFamily = "LINUX" }
    taskRoleArn          = module.storage.roles[var.enclave_email].role_arn, executionRoleArn = aws_iam_role.execution.arn
    containerDefinitions = [local.container]
  }
}

data "external" "policy" {
  program = ["python3", "${path.module}/policy.py"]
  query   = { task = jsonencode(local.task) }
  lifecycle {
    precondition {
      condition     = length(setsubtract(var.data_owners, keys(var.participants))) == 0
      error_message = "Every approver must have a participant role and a pinned identity key."
    }
  }
}

resource "aws_cloudformation_stack" "task" {
  name = "${var.name}-task"
  # The pinned Terraform provider predates the confidential execution fields.
  template_body = jsonencode({
    Resources = {
      Task = {
        Type = "AWS::ECS::TaskDefinition"
        Properties = {
          Family          = local.task.family, NetworkMode = local.task.networkMode, RequiresCompatibilities = local.task.requiresCompatibilities
          Cpu             = local.task.cpu, Memory = local.task.memory, TaskRoleArn = local.task.taskRoleArn, ExecutionRoleArn = local.task.executionRoleArn
          RuntimePlatform = { CpuArchitecture = "X86_64", OperatingSystemFamily = "LINUX" }
          ContainerDefinitions = [{
            Name         = local.container.name, Image = local.container.image, Essential = true, User = local.container.user
            Environment  = [for e in local.container.environment : { Name = e.name, Value = e.value }]
            PortMappings = [{ ContainerPort = 8080, Protocol = "tcp" }]
          }]
          TrustedExecutionConfiguration = { IsolationMode = "CONFIDENTIAL_SANDBOX", AttestationPolicy = data.external.policy.result.envelope }
        }
      }
    }
    Outputs = { TaskArn = { Value = { Ref = "Task" } } }
  })
}

resource "aws_ecs_service" "enclave" {
  name                               = var.name
  cluster                            = aws_cloudformation_stack.capacity.outputs.Cluster
  task_definition                    = aws_cloudformation_stack.task.outputs.TaskArn
  desired_count                      = 1
  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100
  wait_for_steady_state              = true
  enable_execute_command             = false
  capacity_provider_strategy {
    capacity_provider = aws_cloudformation_stack.capacity.outputs.Capacity
    weight            = 1
  }
  network_configuration {
    subnets          = [aws_cloudformation_stack.network.outputs.Subnet]
    security_groups  = [aws_cloudformation_stack.network.outputs.TaskGroup]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_cloudformation_stack.network.outputs.Target
    container_name   = "enclave"
    container_port   = 8080
  }
  depends_on = [aws_iam_role_policy.pull_guest, module.storage]
  timeouts { create = "15m" }
}

output "endpoint" { value = aws_cloudformation_stack.network.outputs.Endpoint }
output "task_definition" { value = local.task }
output "policy_pcr17" { value = data.external.policy.result.pcr17 }
output "roles" { value = module.storage.roles }
output "bucket" { value = module.storage.bucket }

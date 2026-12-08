mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
}

variables {
  bucket_name = "test-syft-member-trust"
  participants = {
    "owner@example.org" = "arn:aws:iam::111111111111:user/owner"
  }
  pairs = []
}

run "ordinary_member_trust" {
  command = plan

  assert {
    condition = (
      length(aws_iam_role.member) == 1 &&
      jsondecode(aws_iam_role.member["owner@example.org"].assume_role_policy).Statement[0].Principal.AWS == var.participants["owner@example.org"]
    )
    error_message = "Ordinary collaboration roles must trust only the enrolled principal."
  }
}

run "scope_ecs_member_trust" {
  command = apply
  variables {
    ecs_task_handle = "guest@example.org"
    pairs           = [["owner@example.org", "guest@example.org"]]
  }

  assert {
    condition = (
      jsondecode(aws_iam_role.member["guest@example.org"].assume_role_policy).Statement[0].Principal.Service == "ecs-tasks.amazonaws.com" &&
      jsondecode(aws_iam_role.member["guest@example.org"].assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "111111111111" &&
      jsondecode(aws_iam_role.member["guest@example.org"].assume_role_policy).Statement[0].Condition.ArnLike["aws:SourceArn"] == "arn:aws:ecs:us-east-1:111111111111:*" &&
      jsondecode(aws_iam_role.member["owner@example.org"].assume_role_policy).Statement[0].Principal.AWS == var.participants["owner@example.org"]
    )
    error_message = "Only the guest trusts the ECS task service for its provisioned AWS account and region."
  }
}

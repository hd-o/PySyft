data "aws_caller_identity" "enclave_account" {
  count = var.ecs_task_handle == null ? 0 : 1
}

data "aws_region" "enclave_region" {
  count = var.ecs_task_handle == null ? 0 : 1
}

locals {
  members = var.ecs_task_handle == null ? var.participants : merge(var.participants, { (var.ecs_task_handle) = "ecs-tasks.amazonaws.com" })
  handles = { for handle in keys(local.members) : handle => replace(urlencode(handle), "%40", "@") }
  # One permission per direction, regardless of who initiates the request.
  peers = {
    for handle in keys(local.members) : handle => toset(flatten([
      for pair in var.pairs : [for peer in pair : peer if peer != handle && contains(pair, handle)]
    ]))
  }
  writable = {
    for handle, encoded in local.handles : handle => concat(
      ["members/${encoded}/"],
      [for peer in local.peers[handle] : "pairs/${encoded}/${local.handles[peer]}/"]
    )
  }
  incoming = {
    for handle, encoded in local.handles : handle => [
      for peer in local.peers[handle] : "pairs/${local.handles[peer]}/${encoded}/"
    ]
  }
}

resource "aws_s3_bucket" "collaboration" {
  bucket        = var.bucket_name
  force_destroy = var.force_destroy
  lifecycle {
    precondition {
      condition     = var.ecs_task_handle == null ? true : !contains(keys(var.participants), var.ecs_task_handle)
      error_message = "The ECS task handle must be distinct from every participant handle."
    }
    precondition {
      condition = alltrue([
        for pair in var.pairs : length(toset(pair)) == 2 &&
        alltrue([for handle in pair : contains(keys(local.members), handle)])
      ])
      error_message = "Both handles in every pair must be distinct enrolled participants."
    }
  }
}

resource "aws_s3_bucket_public_access_block" "collaboration" {
  bucket                  = aws_s3_bucket.collaboration.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "transport" {
  bucket = aws_s3_bucket.collaboration.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "RequireTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.collaboration.arn, "${aws_s3_bucket.collaboration.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_iam_role" "member" {
  for_each    = local.members
  name_prefix = "syft-s3-member-"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [merge({
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { (each.key == var.ecs_task_handle ? "Service" : "AWS") = each.value }
      }, each.key == var.ecs_task_handle ? {
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.enclave_account[0].account_id }
        ArnLike      = { "aws:SourceArn" = "arn:aws:ecs:${data.aws_region.enclave_region[0].region}:${data.aws_caller_identity.enclave_account[0].account_id}:*" }
      }
    } : {})]
  })
}

resource "aws_iam_role_policy" "member" {
  for_each = local.members
  name     = "collaboration"
  role     = aws_iam_role.member[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = aws_s3_bucket.collaboration.arn
        Condition = { StringLike = { "s3:prefix" = [
          for prefix in concat(local.writable[each.key], local.incoming[each.key]) : "${prefix}*"
        ] } }
      },
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = [for prefix in concat(local.writable[each.key], local.incoming[each.key]) : "${aws_s3_bucket.collaboration.arn}/${prefix}*"]
      },
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:DeleteObject"]
        Resource = [for prefix in local.writable[each.key] : "${aws_s3_bucket.collaboration.arn}/${prefix}*"]
      }
    ]
  })
}

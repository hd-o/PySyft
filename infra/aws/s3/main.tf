locals {
  handles = { for handle in keys(var.participants) : handle => replace(urlencode(handle), "%40", "@") }
  # One permission per direction, regardless of who initiates the request.
  peers = {
    for handle in keys(var.participants) : handle => toset(flatten([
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
      condition = alltrue([
        for pair in var.pairs : length(toset(pair)) == 2 &&
        alltrue([for handle in pair : contains(keys(var.participants), handle)])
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
  for_each    = var.participants
  name_prefix = "syft-s3-member-"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = each.value }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "member" {
  for_each = var.participants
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

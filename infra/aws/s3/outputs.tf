output "bucket" {
  value = aws_s3_bucket.collaboration.bucket
}

output "roles" {
  description = "Role bindings to add to the locally trusted PySyft roster."
  value = {
    for handle, role in aws_iam_role.member : handle => {
      role_arn = role.arn
      role_id  = role.unique_id
    }
  }
}

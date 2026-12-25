mock_provider "aws" {}

run "storage_security" {
  command = plan

  assert {
    condition     = aws_s3_bucket_public_access_block.private.block_public_acls && aws_s3_bucket_public_access_block.private.block_public_policy && aws_s3_bucket_public_access_block.private.ignore_public_acls && aws_s3_bucket_public_access_block.private.restrict_public_buckets
    error_message = "All public access blocks must be enabled."
  }

  assert {
    condition     = one(aws_s3_bucket_ownership_controls.owner.rule).object_ownership == "BucketOwnerEnforced"
    error_message = "ACLs must be disabled through bucket ownership."
  }

  assert {
    condition     = one(aws_s3_bucket_versioning.versioned.versioning_configuration).status == "Enabled"
    error_message = "Versioning must be enabled."
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.encrypted.rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
    error_message = "SSE-KMS encryption must be configured."
  }

  assert {
    condition     = aws_kms_key.storage.enable_key_rotation && aws_kms_key.storage.deletion_window_in_days == 30
    error_message = "KMS rotation and a 30-day deletion window are required."
  }

  assert {
    condition     = !aws_s3_bucket.terraformprojectjanuary.force_destroy
    error_message = "Force destruction must remain disabled."
  }

  assert {
    condition     = jsondecode(aws_s3_bucket_policy.tls.policy).Statement[0].Effect == "Deny" && jsondecode(aws_s3_bucket_policy.tls.policy).Statement[0].Condition.Bool["aws:SecureTransport"] == "false"
    error_message = "Bucket policy must deny non-TLS transport."
  }
}

resource "aws_s3_bucket" "victim" {
  bucket_prefix = "${var.project_name}-victim-"
  force_destroy = true
}

# Deliberately weak: ACLs enabled (ObjectWriter) and public access not blocked,
# so the public-ACL attack (DET-14) has something to detect.
resource "aws_s3_bucket_ownership_controls" "victim" {
  bucket = aws_s3_bucket.victim.id
  rule {
    object_ownership = "ObjectWriter"
  }
}

resource "aws_s3_bucket_public_access_block" "victim" {
  bucket                  = aws_s3_bucket.victim.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_server_side_encryption_configuration" "victim" {
  bucket = aws_s3_bucket.victim.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "victim" {
  bucket = aws_s3_bucket.victim.id
  rule {
    id     = "cleanup"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_s3_object" "samples" {
  for_each = toset(["customer-export.csv", "notes.txt", "backup.json"])
  bucket   = aws_s3_bucket.victim.id
  key      = "samples/${each.value}"
  content  = var.sample_object_content
}

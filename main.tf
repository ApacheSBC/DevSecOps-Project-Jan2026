provider "aws" {
  region = "eu-west-2" # London region
}
resource "aws_s3_bucket" "terraformprojectjanuary" {
  bucket = "terraformprojectjanuary"
}
terraform {
  backend "s3" {
    # Replace this with your bucket name!
    bucket         = "terraformprojectjanuary"
    key            = "global/s3/terraform.tfstate"
    region         = "eu-west-2"
  }
}
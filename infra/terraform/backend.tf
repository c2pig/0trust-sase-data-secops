terraform {
  backend "gcs" {
    bucket = "0trust-dev-tfstate"
    prefix = "labs/sase-data-secops"
  }
}

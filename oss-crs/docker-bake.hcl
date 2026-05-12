group "default" {
  targets = ["crs-roboduck-triage-base"]
}

target "crs-roboduck-triage-base" {
  context    = "."
  dockerfile = "oss-crs/dockerfiles/base.Dockerfile"
}

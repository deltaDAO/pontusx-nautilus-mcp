# Extra config for the compose dev server (in addition to -dev). OpenBao 2.x manages audit
# devices declaratively in the server config; enabling them through the API is refused.
audit "file" "file" {
  description = "dev audit log"
  options {
    file_path = "/openbao/logs/audit.log"
    mode      = "0600"
  }
}

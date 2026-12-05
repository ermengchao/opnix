{pkgs}:
pkgs.buildGoModule {
  pname = "opnix";
  version = "0.1.0";
  src = ../.;
  vendorHash = "sha256-zcuB8g5TVh4wacnlUEK5IBKIJrYoHgjEOvAQzE8vEZI=";
  subPackages = ["cmd/opnix"];
  env.CGO_ENABLED = "1";
}

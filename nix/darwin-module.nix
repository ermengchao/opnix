{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.onepassword-secrets;
  runtime = import ./account-runtime.nix {
    inherit config lib pkgs;
    isDarwin = true;
  };
in {
  imports = [(import ./accounts.nix {isDarwin = true;})];
  config = lib.mkIf cfg.enable {
    environment.systemPackages = lib.optional (runtime.prepared != {}) (lib.lowPrio runtime.package);
    launchd.agents = lib.mapAttrs' (name: account:
      lib.nameValuePair account.unit {
        serviceConfig =
          {
            Label = "org.nixos.${account.unit}";
            ProgramArguments = ["${account.desktopCommand}"];
            EnvironmentVariables.HOME = account.home;
            LimitLoadToSessionType = ["Aqua"];
            RunAtLoad = true;
            KeepAlive = false;
            Umask = 63;
          }
          // lib.optionalAttrs cfg.accounts.${name}.polling.enable {StartInterval = account.intervalSeconds;};
      })
    runtime.desktop;
    launchd.daemons = lib.mapAttrs' (name: account:
      lib.nameValuePair account.unit {
        serviceConfig =
          {
            Label = "org.nixos.${account.unit}";
            ProgramArguments = ["/bin/sh" "-c" "exec ${account.command}"];
            UserName = "root";
            Umask = 18;
            RunAtLoad = true;
            KeepAlive = false;
            StandardErrorPath = "/var/log/${account.unit}.log";
            StandardOutPath = "/var/log/${account.unit}.log";
          }
          // lib.optionalAttrs cfg.accounts.${name}.polling.enable {
            StartInterval = account.intervalSeconds;
          };
      })
    runtime.token;
  };
}

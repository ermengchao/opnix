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
  publishers = lib.filterAttrs (_: account: account.publishes) runtime.desktop;
in {
  imports = [(import ./accounts.nix {isDarwin = true;})];
  config = lib.mkIf cfg.enable {
    security.sudo.extraConfig = lib.mkIf (publishers != {}) (lib.concatStringsSep "\n" (lib.mapAttrsToList (name: account: ''
        ${cfg.accounts.${name}.auth.user} ALL=(root) NOPASSWD: NOSETENV: ${account.publisher} ""
      '')
      publishers));
    environment.systemPackages = lib.optional (runtime.prepared != {}) (lib.lowPrio runtime.package);
    system.activationScripts.postActivation.text = lib.mkIf (runtime.desktop != {}) (lib.mkAfter (lib.concatStringsSep "\n" (lib.mapAttrsToList (name: account: ''
        if opnixUID=$(/usr/bin/id -u ${lib.escapeShellArg cfg.accounts.${name}.auth.user}) &&
          /bin/launchctl print "gui/$opnixUID/org.nixos.${account.unit}" >/dev/null 2>&1; then
          /bin/launchctl kickstart "gui/$opnixUID/org.nixos.${account.unit}"
        fi
      '')
      runtime.desktop)));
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

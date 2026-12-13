{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.onepassword-secrets;
  runtime = import ./account-runtime.nix {inherit config lib pkgs;};
  prepared = runtime.token;
  publishers = lib.filterAttrs (_: account: account.publishes) runtime.desktop;
  dependentServices = lib.unique (lib.concatMap (account: account.services) (lib.attrValues prepared));
in {
  imports = [(import ./accounts.nix {})];
  config = lib.mkIf cfg.enable {
    assertions = lib.optional (publishers != {}) {
      assertion = config.security.sudo.enable;
      message = "OpNix: desktop system secret publication requires the NixOS sudo wrapper.";
    };
    security.sudo.extraRules =
      lib.mapAttrsToList (name: account: {
        users = [cfg.accounts.${name}.auth.user];
        runAs = "root";
        commands = [
          {
            command = ''${account.publisher} ""'';
            options = ["NOPASSWD" "NOSETENV"];
          }
        ];
      })
      publishers;
    environment.systemPackages = lib.optional (prepared != {}) (lib.lowPrio runtime.package);
    systemd.services = lib.mkMerge ([
        (lib.mapAttrs' (name: account:
          lib.nameValuePair account.unit {
            description = "OpNix secrets for ${name}";
            wantedBy = ["multi-user.target"];
            wants = ["network-online.target" "nss-lookup.target"];
            after = ["network-online.target" "nss-lookup.target"];
            # Reusable oneshot for boot, polling and consumers' readiness dependencies.
            # No automatic restart loop: bounded retries are handled by the CLI.
            serviceConfig = {
              Type = "oneshot";
              User = "root";
              # Directories must remain traversable by the declared secret owners.
              # Secret and state files are created explicitly with private modes.
              UMask = "0022";
              StateDirectory = account.unit;
              StateDirectoryMode = "0700";
            };
            path = [pkgs.systemd];
            script = account.command;
          })
        prepared)
      ]
      ++ map (name: let
        providers = lib.filter (account: lib.elem name account.services) (lib.attrValues prepared);
        units = map (account: "${account.unit}.service") providers;
        extraAfter = lib.concatMap (account:
          lib.concatMap (
            secret:
              if lib.isAttrs secret.services && builtins.hasAttr name secret.services
              then secret.services.${name}.after
              else []
          )
          account.secrets)
        providers;
      in {
        ${lib.removeSuffix ".service" name} = {
          requires = units;
          after = lib.unique (units ++ extraAfter);
        };
      })
      dependentServices);
    # SDK 0.4.1 discovers the Linux desktop library at /opt/1Password.
    # Expose an already-enabled NixOS GUI package without replacing an existing installation.
    environment.pathsToLink = lib.optionals (runtime.desktop != {} && lib.attrByPath ["programs" "_1password-gui" "enable"] false config) ["/share/1password"];
    systemd.tmpfiles.rules = lib.optionals (runtime.desktop != {} && lib.attrByPath ["programs" "_1password-gui" "enable"] false config) [
      "L /opt/1Password - - - - /run/current-system/sw/share/1password"
    ];
    system.userActivationScripts.opnixDesktopSecrets = lib.mkIf (runtime.desktop != {}) {
      text = ''
        if ${pkgs.systemd}/bin/systemctl --user is-active --quiet graphical-session.target; then
          ${lib.concatStringsSep "\n" (lib.mapAttrsToList (name: account: ''
            if [ "$(${pkgs.coreutils}/bin/id -un)" = ${lib.escapeShellArg cfg.accounts.${name}.auth.user} ]; then
              ${pkgs.systemd}/bin/systemctl --user --no-block start ${lib.escapeShellArg "${account.unit}.service"}
            fi
          '')
          runtime.desktop)}
        fi
      '';
    };
    systemd.user.services = lib.mapAttrs' (name: account:
      lib.nameValuePair account.unit {
        description = "OpNix desktop secrets for ${name}";
        wantedBy = ["graphical-session.target"];
        after = ["graphical-session-pre.target"];
        partOf = ["graphical-session.target"];
        unitConfig.ConditionUser = cfg.accounts.${name}.auth.user;
        environment.HOME = account.home;
        serviceConfig = {
          Type = "oneshot";
          UMask = "0077";
          TimeoutStartSec = "5min";
          ExecStart = account.desktopCommand;
        };
      })
    runtime.desktop;
    systemd.user.timers = lib.mapAttrs' (name: account:
      lib.nameValuePair account.unit {
        description = "Poll OpNix desktop account ${name}";
        wantedBy = ["graphical-session.target"];
        partOf = ["graphical-session.target"];
        unitConfig.ConditionUser = cfg.accounts.${name}.auth.user;
        timerConfig = {
          OnActiveSec = "${toString account.intervalSeconds}s";
          OnUnitInactiveSec = "${toString account.intervalSeconds}s";
          Unit = "${account.unit}.service";
        };
      }) (lib.filterAttrs (name: _: cfg.accounts.${name}.polling.enable) runtime.desktop);
    systemd.timers = lib.mapAttrs' (name: account:
      lib.nameValuePair account.unit {
        description = "Poll OpNix account ${name}";
        wantedBy = ["timers.target"];
        timerConfig = {
          OnBootSec = "${toString account.intervalSeconds}s";
          OnUnitInactiveSec = "${toString account.intervalSeconds}s";
          Unit = "${account.unit}.service";
        };
      }) (lib.filterAttrs (name: _: cfg.accounts.${name}.polling.enable) prepared);
  };
}

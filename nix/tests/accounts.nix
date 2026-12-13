{
  lib,
  pkgs,
  linuxPkgs,
}: let
  stub = {
    options = {
      assertions = lib.mkOption {
        type = lib.types.listOf lib.types.anything;
        default = [];
      };
      system.userActivationScripts = lib.mkOption {
        type = lib.types.attrsOf lib.types.anything;
        default = {};
      };
      system.activationScripts.postActivation.text = lib.mkOption {
        type = lib.types.lines;
        default = "";
      };
      security.sudo.enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
      };
      security.sudo.extraRules = lib.mkOption {
        type = lib.types.listOf lib.types.anything;
        default = [];
      };
      security.sudo.extraConfig = lib.mkOption {
        type = lib.types.nullOr lib.types.lines;
        default = null;
      };
      environment.systemPackages = lib.mkOption {
        type = lib.types.listOf lib.types.package;
        default = [];
      };
      systemd.services = lib.mkOption {
        type = lib.types.attrsOf lib.types.anything;
        default = {};
      };
      systemd.timers = lib.mkOption {
        type = lib.types.attrsOf lib.types.anything;
        default = {};
      };
      environment.pathsToLink = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
      };
      systemd.tmpfiles.rules = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
      };
      systemd.user.services = lib.mkOption {
        type = lib.types.attrsOf lib.types.anything;
        default = {};
      };
      systemd.user.timers = lib.mkOption {
        type = lib.types.attrsOf lib.types.anything;
        default = {};
      };
      launchd.agents = lib.mkOption {
        type = lib.types.attrsOf lib.types.anything;
        default = {};
      };
      users.users = lib.mkOption {
        type = lib.types.attrsOf lib.types.anything;
        default = {
          alice.home = "/home/alice";
          bob.home = "/home/bob";
        };
      };
      launchd.daemons = lib.mkOption {
        type = lib.types.attrsOf lib.types.anything;
        default = {};
      };
    };
  };
  evalRaw = platform: options:
    (lib.evalModules {
      specialArgs.pkgs =
        if platform == "darwin"
        then pkgs
        else linuxPkgs;
      modules = [
        stub
        (
          if platform == "darwin"
          then ../darwin-module.nix
          else ../module.nix
        )
        {services.onepassword-secrets = options;}
      ];
    }).config;
  eval = platform: options:
    evalRaw platform (options
      // {
        accounts = lib.mapAttrs (name: account:
          account
          // lib.optionalAttrs (!(account ? auth)) {
            auth.tokenFile = "/etc/opnix/${name}/token";
          }) (options.accounts or {});
      });
  checked = cfg: assert lib.all (a: a.assertion) cfg.assertions; cfg;
  force = cfg:
    builtins.deepSeq cfg.services.onepassword-secrets (
      builtins.deepSeq cfg.assertions (builtins.deepSeq {
          scripts = lib.mapAttrs (_: service: service.script or null) cfg.systemd.services;
          timers = cfg.systemd.timers;
          daemons = cfg.launchd.daemons;
          agents = lib.mapAttrs (_: agent: agent.serviceConfig) cfg.launchd.agents;
          userUnits = lib.mapAttrs (_: service: toString service.serviceConfig.ExecStart) cfg.systemd.user.services;
          userTimers = cfg.systemd.user.timers;
        }
        true)
    );
  fails = value: !(builtins.tryEval (force value)).success;
  field = {reference = "op://Example/Service/password";};
  fixture = {
    enable = true;
    accounts = {
      source-A = {
        auth.tokenFile = "/etc/test-a/token";
        secrets."system-secret" = field // {services = ["shared-service"];};
        userSecrets = {
          alice.same = field;
          bob.same = field;
        };
        polling = {
          enable = true;
          interval = "30min";
        };
      };
      source_B = {
        auth.tokenFile = "/etc/test-b/token";
        secrets.second = field // {services = ["shared-service"];};
        userSecrets.alice.same = field;
      };
      empty = {};
    };
  };
  linux = checked (eval "linux" fixture);
  darwin = checked (eval "darwin" fixture);
  paths = linux.services.onepassword-secrets.accounts;
  prepared =
    (import ../account-runtime.nix {
      config = linux;
      inherit lib;
      pkgs = linuxPkgs;
    }).prepared;
  runtimeA = builtins.fromJSON prepared.source-A.configFile.text;
  runtimeB = builtins.fromJSON prepared.source_B.configFile.text;
  disabled = checked (eval "linux" (fixture // {enable = false;}));
  override = checked (eval "linux" {accounts.one.userSecrets.alice.same = field // {path = "/custom/password";};});
  collision = accounts: checked (eval "linux" {inherit accounts;});
  test = label: condition:
    if condition
    then true
    else throw "OpNix module test failed: ${label}";
  desktopOptions = {
    enable = true;
    accounts.personal = {
      auth = {
        type = "desktop";
        account = "fixture-uuid";
        user = "alice";
      };
      polling = {
        enable = true;
        interval = "30min";
      };
      userSecrets.alice.password = field;
    };
  };
  desktopLinux = checked (eval "linux" desktopOptions);
  desktopDarwin = checked (eval "darwin" desktopOptions);
  desktopSystemOptions = {
    enable = true;
    accounts.personal =
      desktopOptions.accounts.personal
      // {
        userSecrets = {};
        secrets.database = field // {services = ["db"];};
      };
  };
  desktopSystemLinux = checked (eval "linux" desktopSystemOptions);
  desktopSystemDarwin = checked (eval "darwin" desktopSystemOptions);
  desktopSystemAccount =
    (import ../account-runtime.nix {
      config = desktopSystemLinux;
      inherit lib;
      pkgs = linuxPkgs;
    }).desktop.personal;
  desktopSystemJSON = builtins.fromJSON (builtins.unsafeDiscardStringContext desktopSystemAccount.configFile.text);
  desktopPrepared =
    (import ../account-runtime.nix {
      config = desktopLinux;
      inherit lib;
      pkgs = linuxPkgs;
    }).prepared.personal;
  desktopJSON = builtins.fromJSON desktopPrepared.configFile.text;
  invalidDesktop = overrides:
    fails (checked (eval "linux" {
      enable = true;
      accounts.personal = desktopOptions.accounts.personal // overrides;
    }));
  cases = {
    default-token-type = runtimeA.auth.type == "token";
    missing-token = fails (checked (evalRaw "linux" {accounts.a.secrets.x = field;}));
    old-account-token = fails (evalRaw "linux" {accounts.a.tokenFile = "/etc/old";});
    token-desktop-fields = fails (checked (eval "linux" {
      accounts.a.auth = {
        tokenFile = "/etc/token";
        account = "wrong";
      };
    }));
    desktop-requires-account = invalidDesktop {
      auth = {
        type = "desktop";
        user = "alice";
      };
    };
    desktop-requires-user = fails (checked (eval "linux" {
      accounts.a.auth = {
        type = "desktop";
        account = "fixture";
      };
    }));
    desktop-forbids-token = invalidDesktop {
      auth = {
        type = "desktop";
        account = "fixture";
        user = "alice";
        tokenFile = "/etc/token";
      };
    };
    desktop-forbids-root = fails (checked (eval "linux" {
      accounts.a.auth = {
        type = "desktop";
        account = "fixture";
        user = "root";
      };
    }));
    desktop-system-path-override = invalidDesktop {secrets.x = field // {path = "/tmp/database";};};
    desktop-system-linux-path = desktopSystemLinux.services.onepassword-secrets.accounts.personal.secretPaths.database == "/var/lib/opnix/desktop/personal/system/database";
    desktop-system-darwin-path = desktopSystemDarwin.services.onepassword-secrets.accounts.personal.secretPaths.database == "/var/db/opnix/desktop/personal/system/database";
    desktop-system-command = desktopSystemJSON.secrets == [] && desktopSystemJSON ? desktopPublish;
    desktop-system-linux-rule = let
      rule = builtins.head desktopSystemLinux.security.sudo.extraRules;
      command = builtins.head rule.commands;
    in
      rule.users == ["alice"] && command.command == ''${desktopSystemAccount.publisher} ""'';
    desktop-system-darwin-rule = lib.hasInfix "alice ALL=(root) NOPASSWD: NOSETENV:" desktopSystemDarwin.security.sudo.extraConfig;
    desktop-other-user = invalidDesktop {userSecrets.bob.password = field;};
    desktop-other-owner = invalidDesktop {userSecrets.alice.password = field // {owner = "bob";};};
    desktop-system-services = invalidDesktop {userSecrets.alice.password = field // {services = ["caddy"];};};
    desktop-private-path = desktopLinux.services.onepassword-secrets.accounts.personal.userSecretPaths.alice.password == "/home/alice/.local/share/opnix/personal/users/alice/password";
    desktop-darwin-path = desktopDarwin.services.onepassword-secrets.accounts.personal.userSecretPaths.alice.password == "/home/alice/Library/Application Support/opnix/personal/users/alice/password";
    desktop-no-root-task = desktopLinux.systemd.services == {} && desktopDarwin.launchd.daemons == {};
    desktop-user-task =
      desktopLinux.systemd.user.services.opnix-secrets-personal.unitConfig.ConditionUser
      == "alice"
      && !(desktopLinux.systemd.user.services.opnix-secrets-personal.serviceConfig ? User);
    desktop-user-poll = desktopLinux.systemd.user.timers.opnix-secrets-personal.timerConfig.OnUnitInactiveSec == "1800s";
    desktop-linux-activation = let
      activation = desktopLinux.system.userActivationScripts.opnixDesktopSecrets.text;
    in
      lib.hasInfix "is-active --quiet graphical-session.target" activation
      && lib.hasInfix "--no-block start opnix-secrets-personal.service" (lib.replaceStrings ["'"] [""] activation);
    desktop-darwin-activation = lib.hasInfix "kickstart \"gui/$opnixUID/org.nixos.opnix-secrets-personal\"" desktopDarwin.system.activationScripts.postActivation.text;
    desktop-agent =
      desktopDarwin.launchd.agents.opnix-secrets-personal.serviceConfig.StartInterval
      == 1800
      && !(desktopDarwin.launchd.agents.opnix-secrets-personal.serviceConfig ? UserName);
    desktop-runner-guard = lib.hasInfix "id -un" desktopPrepared.desktopCommand.text && lib.hasInfix "alice" desktopPrepared.desktopCommand.text;
    desktop-no-system-actions = !desktopJSON.systemdIntegration.enable && !(desktopJSON.auth ? tokenFile);
    desktop-no-token-command = !(lib.hasInfix "-token-file" desktopPrepared.command);
    desktop-retry-default = desktopLinux.services.onepassword-secrets.accounts.personal.errorHandling.maxRetries == 0;
    mixed-auth = let
      c = checked (eval "linux" {
        enable = true;
        accounts = desktopOptions.accounts // fixture.accounts;
      });
    in
      c.systemd.services ? opnix-secrets-source-A && c.systemd.user.services ? opnix-secrets-personal;

    readable-directories = linux.systemd.services.opnix-secrets-source-A.serviceConfig.UMask == "0022" && darwin.launchd.daemons.opnix-secrets-source-A.serviceConfig.Umask == 18;
    darwin-disabled = (checked (eval "darwin" (fixture // {enable = false;}))).launchd.daemons == {};
    path-read-only = fails (eval "linux" {
      accounts.a = {
        secrets.x = field;
        secretPaths.x = "/wrong";
      };
    });
    removed-rollback = fails (eval "linux" {accounts.a.errorHandling.rollbackOnFailure = true;});
    removed-variables = fails (eval "linux" {accounts.a.secrets.x = field // {variables.name = "x";};});
    darwin-reload-requires-signal = fails (checked (eval "darwin" {accounts.a.secrets.x = field // {services.test.restart = false;};}));
    unsafe-service = fails (checked (eval "linux" {accounts.a.secrets.x = field // {services."bad/name" = {};};}));
    namespace-paths =
      paths.source-A.userSecretPaths.alice.same
      == "/run/opnix/source-A/users/alice/same"
      && paths.source-A.userSecretPaths.bob.same == "/run/opnix/source-A/users/bob/same"
      && paths.source_B.userSecretPaths.alice.same == "/run/opnix/source_B/users/alice/same"
      && paths.source-A.secretPaths.system-secret == "/run/opnix/source-A/system/system-secret";
    token-isolation =
      runtimeA.auth.type
      == "token"
      && runtimeA.auth.tokenFile == "/etc/test-a/token"
      && runtimeB.auth.tokenFile == "/etc/test-b/token"
      && !(lib.hasInfix "/etc/test-b/token" prepared.source-A.command);
    declared-runtime-paths = lib.all (s: lib.elem s.path [paths.source-A.secretPaths.system-secret paths.source-A.userSecretPaths.alice.same paths.source-A.userSecretPaths.bob.same]) runtimeA.secrets;
    owner-defaults = (builtins.elemAt runtimeA.secrets 1).owner == "alice" && (builtins.elemAt runtimeA.secrets 1).group == "" && (builtins.elemAt runtimeA.secrets 1).mode == "0400";
    credential-context = runtimeA.account == "source-A" && runtimeB.account == "source_B" && (builtins.elemAt runtimeA.secrets 0).reference == (builtins.elemAt runtimeB.secrets 0).reference;
    state-isolation = runtimeA.systemdIntegration.changeDetection.hashFile != runtimeB.systemdIntegration.changeDetection.hashFile;
    empty-account = !(prepared ? empty) && !(linux.systemd.services ? opnix-secrets-empty);
    disabled = disabled.systemd.services == {} && disabled.systemd.timers == {} && disabled.services.onepassword-secrets.accounts.source-A.userSecretPaths.alice.same == paths.source-A.userSecretPaths.alice.same;
    empty = (checked (eval "linux" {enable = true;})).systemd.services == {};
    user-only =
      (checked (eval "linux" {
        enable = true;
        accounts.one.userSecrets.alice.only = field;
      })).systemd.services ? opnix-secrets-one;
    system-only =
      (checked (eval "linux" {
        enable = true;
        accounts.one.secrets.only = field;
      })).systemd.services ? opnix-secrets-one;
    override = override.services.onepassword-secrets.accounts.one.userSecretPaths.alice.same == "/custom/password";
    no-user-service = !(linux.systemd.services ? same);
    dependencies = linux.systemd.services.shared-service.requires == ["opnix-secrets-source-A.service" "opnix-secrets-source_B.service"];
    linux-poll = linux.systemd.timers.opnix-secrets-source-A.timerConfig.OnUnitInactiveSec == "1800s" && !(linux.systemd.timers ? opnix-secrets-source_B);
    darwin-poll = darwin.launchd.daemons.opnix-secrets-source-A.serviceConfig.StartInterval == 1800 && !(darwin.launchd.daemons.opnix-secrets-source_B.serviceConfig ? StartInterval);
    darwin-paths = darwin.services.onepassword-secrets.accounts.source-A.userSecretPaths.alice.same == "/var/run/opnix/source-A/users/alice/same";
    darwin-adapter =
      (builtins.fromJSON
        (import ../account-runtime.nix {
          config = darwin;
          inherit lib pkgs;
          isDarwin = true;
        }).prepared.source-A.configFile.text).systemdIntegration.platform
      == "launchd"
      && !(lib.hasInfix "systemctl" (builtins.concatStringsSep " " darwin.launchd.daemons.opnix-secrets-source-A.serviceConfig.ProgramArguments));
    same-file-collision = fails (collision {
      a.secrets.x = field // {path = "/custom/shared";};
      b.userSecrets.alice.y = field // {path = "/custom/shared";};
    });
    directory-collision = fails (collision {
      a.secrets.x = field // {path = "/custom/shared";};
      b.secrets.y = field // {path = "/custom/shared/child";};
    });
    symlink-collision = fails (collision {
      a.secrets.x = field // {symlinks = ["/custom/shared"];};
      b.secrets.y = field // {path = "/custom/shared";};
    });
    required-directory-collision = fails (collision {
      a.secrets.x = field // {path = "/run/opnix/b";};
      b = {};
    });
    credential-collision = fails (collision {
      a.secrets.x = field // {path = "/etc/opnix/b/token";};
      b = {};
    });
    separator-collision = fails (collision {
      a.secrets.x = field // {path = "/custom//shared";};
      b.secrets.y = field // {path = "/custom/shared";};
    });
    unsafe-name = fails (collision {"../bad".secrets.x = field;});
    unsafe-user = fails (collision {a.userSecrets."..".x = field;});
    unsafe-secret = fails (collision {a.secrets."bad/name" = field;});
    path-literal-token = fails (collision {a.auth.tokenFile = ./accounts.nix;});
    negative-poll = fails (eval "linux" {
      enable = true;
      accounts.a = {
        secrets.x = field;
        polling = {
          enable = true;
          interval = "0h";
        };
      };
    });
    overflow-poll = fails (eval "darwin" {
      enable = true;
      accounts.a = {
        secrets.x = field;
        polling = {
          enable = true;
          interval = "999999999999h";
        };
      };
    });
    old-options = lib.all (option:
      fails (eval "linux" {
        ${option} =
          if option == "tokenFile"
          then "/test"
          else {};
      })) ["tokenFile" "secrets" "secretPaths" "defaults" "systemdIntegration" "users" "groupId" "configFiles" "pathTemplate"];
  };
in
  lib.mapAttrs test cases

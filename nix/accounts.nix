{isDarwin ? false}: {
  config,
  lib,
  ...
}: let
  inherit (lib) mkOption types;
  cfg = config.services.onepassword-secrets;
  component =
    types.addCheck types.str (s:
      s != "." && s != ".." && builtins.match "[a-zA-Z0-9_][a-zA-Z0-9_.@+-]*" s != null);
  absolute = types.addCheck types.str (s:
    lib.hasPrefix "/" s
    && s != "/"
    && s != "/nix/store"
    && !(lib.hasPrefix "/nix/store/" s)
    && lib.all (part: part != "." && part != "..") (lib.splitString "/" s));
  normalize = path: "/" + lib.concatStringsSep "/" (lib.filter (s: s != "") (lib.splitString "/" path));
  actionType = types.submodule {
    options = {
      restart = mkOption {
        type = types.bool;
        default = true;
        description = "Restart this system service when its secret changes.";
      };
      signal = mkOption {
        type = types.nullOr component;
        default = null;
        description = "Send this signal instead of restarting.";
      };
      after = mkOption {
        type = types.listOf types.str;
        default = [];
        description = "Additional systemd ordering dependencies (NixOS only).";
      };
    };
  };
  secretType = owner:
    types.submodule {
      options = {
        reference = mkOption {
          type = types.str;
          description = "Standard op://Vault/Item/[Section/]field reference.";
        };
        kind = mkOption {
          type = types.enum ["field" "file"];
          default = "field";
          description = "Text field or binary Document/attachment.";
        };
        path = mkOption {
          type = types.nullOr absolute;
          default = null;
          description = "Override the absolute output path.";
        };
        owner = mkOption {
          type = component;
          default = owner;
          description = "Local file owner; must exist at runtime.";
        };
        group = mkOption {
          type = types.nullOr component;
          default = null;
          description = "File group; null resolves the effective owner's primary group at runtime.";
        };
        mode = mkOption {
          type = types.strMatching "0?[0-7]{3}";
          default = "0400";
          description = "Octal file permissions.";
        };
        symlinks = mkOption {
          type = types.listOf absolute;
          default = [];
          description = "Explicit absolute symlinks to this secret.";
        };
        services = mkOption {
          type = types.either (types.listOf component) (types.attrsOf actionType);
          default = [];
          description = "System services to restart or signal; never user services. Darwin names are launchd labels.";
        };
      };
    };
  homeFor = username: lib.attrByPath ["users" "users" username "home"] null config;
  accountType = types.submodule ({
    name,
    config,
    ...
  }: let
    account = config;
    pathFor = root: prefix: key: secret:
      normalize (
        if secret.path != null
        then secret.path
        else "${root}/${prefix}/${key}"
      );
  in {
    options = {
      auth = {
        type = mkOption {
          type = types.enum ["token" "desktop"];
          default = "token";
          description = "Service account token or interactive desktop app authorization.";
        };
        tokenFile = mkOption {
          type = types.nullOr absolute;
          default = null;
          description = "Required absolute runtime token path in token mode; forbidden in desktop mode.";
        };
        account = mkOption {
          type = types.nullOr (types.addCheck types.str (s: lib.strings.trim s != ""));
          default = null;
          description = "Required desktop account name or UUID; not the local alias.";
        };
        user = mkOption {
          type = types.nullOr component;
          default = null;
          description = "Required non-root local desktop runner, with a declared home directory.";
        };
      };
      outputDir = mkOption {
        type = absolute;
        default =
          if account.auth.type == "token"
          then cfg.outputDir
          else let
            home =
              if account.auth.user == null
              then null
              else homeFor account.auth.user;
          in
            if home == null || home == ""
            then throw "OpNix desktop account ${name}: declare users.users.<auth.user>.home"
            else
              "${home}/"
              + (
                if isDarwin
                then "Library/Application Support/opnix"
                else ".local/share/opnix"
              );
        description = "Account output root. Desktop defaults to the local user's private application data; token inherits the global outputDir.";
      };
      secrets = mkOption {
        type = types.attrsOf (secretType "root");
        default = {};
        description = "System secrets indexed by their own names.";
      };
      systemOutputDir = mkOption {
        type = absolute;
        readOnly = true;
        description = "Account system secret root. Desktop system secrets use a persistent system directory.";
      };
      userSecrets = mkOption {
        type = types.attrsOf (types.submodule ({name, ...}: {freeformType = types.attrsOf (secretType name);}));
        default = {};
        description = "Local username -> secret name -> secret declaration.";
      };
      secretPaths = mkOption {
        type = types.attrsOf types.str;
        readOnly = true;
        description = "Computed system secret paths, available even when disabled.";
      };
      userSecretPaths = mkOption {
        type = types.attrsOf (types.attrsOf types.str);
        readOnly = true;
        description = "Computed user secret paths, available even when disabled.";
      };
      polling = {
        enable = mkOption {
          type = types.bool;
          default = false;
          description = "Periodically retrieve this account's secrets.";
        };
        interval = mkOption {
          type = types.strMatching "[1-9][0-9]*(s|min|h|d)";
          default = "6h";
          description = "Positive integer followed by s, min, h or d; both platforms support at most 2147483647 seconds.";
        };
      };
      changeDetection.enable = mkOption {
        type = types.bool;
        default = true;
        description = "Restart system services only when their secret contents change.";
      };
      errorHandling = {
        continueOnError = mkOption {
          type = types.bool;
          default = true;
          description = "Continue other entries in this account after an error, still returning failure.";
        };
        maxRetries = mkOption {
          type = types.ints.between 0 10;
          default =
            if account.auth.type == "desktop"
            then 0
            else 2;
          description = "Additional bounded retries for transient provider errors and service operations; no retries for authentication, missing references or rate limits.";
        };
      };
    };
    config = {
      systemOutputDir =
        if account.auth.type == "desktop"
        then "${
          if isDarwin
          then "/var/db"
          else "/var/lib"
        }/opnix/desktop/${name}"
        else "${account.outputDir}/${name}";
      secretPaths = lib.mapAttrs (pathFor account.systemOutputDir "system") account.secrets;
      userSecretPaths = lib.mapAttrs (username: lib.mapAttrs (pathFor "${account.outputDir}/${name}" "users/${username}")) account.userSecrets;
    };
  });
  entries = lib.concatLists (lib.mapAttrsToList (
      accountName: account:
        (lib.mapAttrsToList (name: secret: {
            context = "${accountName}.secrets.${name}";
            path = account.secretPaths.${name};
            inherit secret;
          })
          account.secrets)
        ++ lib.concatLists (lib.mapAttrsToList (
            username: secrets:
              lib.mapAttrsToList (name: secret: {
                context = "${accountName}.userSecrets.${username}.${name}";
                path = account.userSecretPaths.${username}.${name};
                inherit secret;
              })
              secrets
          )
          account.userSecrets)
    )
    cfg.accounts);
  files =
    lib.concatMap (
      entry:
        [{inherit (entry) path context;}]
        ++ map (path: {
          path = normalize path;
          context = "${entry.context}.symlinks";
        })
        entry.secret.symlinks
    )
    entries;
  reservedFiles = lib.concatLists (lib.mapAttrsToList (name: account:
    (lib.optional (account.auth.tokenFile != null)
      {
        path = normalize account.auth.tokenFile;
        context = "${name}.auth.tokenFile";
      })
    ++ [
      {
        path =
          if account.auth.type == "desktop"
          then "${account.outputDir}/${name}/.state/hashes.json"
          else if isDarwin
          then "/var/lib/opnix/${name}/hashes.json"
          else "/var/lib/opnix-secrets-${name}/hashes.json";
        context = "${name} hash state";
      }
    ]
    ++ lib.optional (account.auth.type == "desktop") {
      path = "${account.outputDir}/${name}/.logs/retrieval.log";
      context = "${name} retrieval log";
    }
    ++ lib.optionals (account.auth.type == "desktop" && account.secrets != {}) [
      {
        path = "${account.systemOutputDir}/.publish.lock";
        context = "${name} publisher lock";
      }
      {
        path = "${account.systemOutputDir}/.state/hashes.json";
        context = "${name} publisher hash state";
      }
    ])
  cfg.accounts);
  requiredDirs =
    [
      {
        path = normalize cfg.outputDir;
        context = "outputDir";
      }
    ]
    ++ lib.concatLists (lib.mapAttrsToList (
        name: account:
          [
            {
              path = normalize "${account.outputDir}/${name}";
              context = "${name} directory";
            }
          ]
          ++ lib.optional (account.secrets != {}) {
            path = normalize "${account.systemOutputDir}/system";
            context = "${name} system directory";
          }
          ++ lib.concatLists (lib.mapAttrsToList (username: secrets:
            lib.optionals (secrets != {}) [
              {
                path = normalize "${account.outputDir}/${name}/users";
                context = "${name} users directory";
              }
              {
                path = normalize "${account.outputDir}/${name}/users/${username}";
                context = "${name} user directory";
              }
            ])
          account.userSecrets)
      )
      cfg.accounts);
  overlaps = a: b: a == b || lib.hasPrefix "${a}/" b || lib.hasPrefix "${b}/" a;
  collisions =
    lib.concatLists (lib.imap0 (
        i: a:
          lib.concatMap (b:
            lib.optional (overlaps a.path b.path)
            "${a.context} (${a.path}) conflicts with ${b.context} (${b.path})") (lib.drop (i + 1) files)
      )
      files)
    ++ lib.concatMap (a:
      lib.concatMap (b:
        lib.optional (overlaps a.path b.path)
        "${a.context} (${a.path}) conflicts with credential ${b.context} (${b.path})")
      reservedFiles)
    files
    ++ lib.concatMap (a:
      lib.concatMap (b:
        lib.optional (a.path == b.path || lib.hasPrefix "${a.path}/" b.path)
        "${a.context} (${a.path}) conflicts with required ${b.context} (${b.path})")
      requiredDirs)
    files;
  servicesValid = lib.all (entry: let
    names =
      if lib.isList entry.secret.services
      then entry.secret.services
      else lib.attrNames entry.secret.services;
  in
    lib.all (name: component.check name && !(lib.hasPrefix "opnix-secrets-" name)) names
    && (lib.isList entry.secret.services
      || lib.all (
        action:
          !isDarwin || (action.after == [] && (action.restart || action.signal != null))
      ) (lib.attrValues entry.secret.services)))
  entries;
  authValid = lib.all (
    account:
      if account.auth.type == "token"
      then account.auth.tokenFile != null && account.auth.account == null && account.auth.user == null
      else
        account.auth.tokenFile
        == null
        && account.auth.account != null
        && account.auth.user != null
        && account.auth.user != "root"
  ) (lib.attrValues cfg.accounts);
  desktopValid = lib.all (account:
    account.auth.type
    != "desktop"
    || (
      lib.all (secret:
        secret.path
        == null
        && secret.symlinks == []
        && (lib.isList secret.services || lib.all (action: action.after == []) (lib.attrValues secret.services))) (lib.attrValues account.secrets)
      && lib.all (username: username == account.auth.user) (lib.attrNames account.userSecrets)
      && lib.all (secrets:
        lib.all (
          secret:
            secret.owner
            == account.auth.user
            && (
              if lib.isList secret.services
              then secret.services == []
              else secret.services == {}
            )
        ) (lib.attrValues secrets)) (lib.attrValues account.userSecrets)
    )) (lib.attrValues cfg.accounts);
  validName = s: component.check s;
  namesValid =
    lib.all (name: validName name && builtins.stringLength name <= 200) (lib.attrNames cfg.accounts)
    && lib.all (
      account:
        lib.all validName (lib.attrNames account.secrets ++ lib.attrNames account.userSecrets)
        && lib.all (secrets: lib.all validName (lib.attrNames secrets)) (lib.attrValues account.userSecrets)
    ) (lib.attrValues cfg.accounts);
in {
  options.services.onepassword-secrets = {
    enable = lib.mkEnableOption "account-isolated 1Password system secrets";
    outputDir = mkOption {
      type = absolute;
      default =
        if isDarwin
        then "/var/run/opnix"
        else "/run/opnix";
      description = "Root of the account/system/user secret hierarchy.";
    };
    accounts = mkOption {
      type = types.attrsOf accountType;
      default = {};
      description = "Independent credential sources; keys are local aliases, not OS usernames.";
    };
  };
  config.assertions = [
    {
      assertion = authValid;
      message = "OpNix: token mode requires auth.tokenFile and forbids auth.account/user; desktop requires auth.account and non-root auth.user and forbids auth.tokenFile.";
    }
    {
      assertion = desktopValid;
      message = "OpNix: desktop accounts can only write auth.user's own userSecrets without service actions. Desktop system secrets use the fixed system directory and do not support path, symlinks or service ordering overrides.";
    }

    {
      assertion = servicesValid;
      message = "OpNix: system service names must be safe and must not use the reserved opnix-secrets- prefix; Darwin reloads require signal and do not support after.";
    }
    {
      assertion = namesValid;
      message = "OpNix: account, user and secret names must be safe nonempty path components (letters, digits, _, ., @, +, -), not . or ...";
    }
    {
      assertion = collisions == [];
      message = "OpNix path collisions: ${lib.concatStringsSep "; " collisions}";
    }
  ];
}

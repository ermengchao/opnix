{
  config,
  lib,
  pkgs,
  isDarwin ? false,
}: let
  cfg = config.services.onepassword-secrets;
  package = import ./package.nix {inherit pkgs;};
  duration = interval: let
    parts = builtins.match "([1-9][0-9]*)(s|min|h|d)" interval;
    seconds =
      lib.toInt (builtins.elemAt parts 0)
      * {
        s = 1;
        min = 60;
        h = 3600;
        d = 86400;
      }.${
        builtins.elemAt parts 1
      };
  in
    if seconds > 2147483647
    then throw "OpNix: polling interval exceeds 2147483647 seconds"
    else seconds;
  active = lib.filterAttrs (_: account: account.secrets != {} || lib.any (secrets: secrets != {}) (lib.attrValues account.userSecrets)) cfg.accounts;
  allEntries = lib.concatLists (lib.mapAttrsToList (
      _: account:
        lib.mapAttrsToList (name: secret: {
          path = account.secretPaths.${name};
          inherit (secret) symlinks;
        })
        account.secrets
        ++ lib.concatLists (lib.mapAttrsToList (
            username: secrets:
              lib.mapAttrsToList (name: secret: {
                path = account.userSecretPaths.${username}.${name};
                inherit (secret) symlinks;
              })
              secrets
          )
          account.userSecrets)
    )
    cfg.accounts);
  destinations = lib.concatMap (entry: [entry.path] ++ entry.symlinks) allEntries;
  protectedPaths = lib.concatLists (lib.mapAttrsToList (name: account:
    lib.optional (account.auth.tokenFile != null) account.auth.tokenFile
    ++ [
      (
        if account.auth.type == "desktop"
        then "${account.outputDir}/${name}/.state/hashes.json"
        else if isDarwin
        then "/var/lib/opnix/${name}/hashes.json"
        else "/var/lib/opnix-secrets-${name}/hashes.json"
      )
    ]
    ++ lib.optional (account.auth.type == "desktop") "${account.outputDir}/${name}/.logs/retrieval.log")
  cfg.accounts);
  prepared =
    lib.mapAttrs (name: account: let
      unit = "opnix-secrets-${name}";
      desktop = account.auth.type == "desktop";
      home =
        if desktop
        then config.users.users.${account.auth.user}.home
        else null;
      outputDir = "${account.outputDir}/${name}";
      stateDir =
        if desktop
        then "${outputDir}/.state"
        else if isDarwin
        then "/var/lib/opnix/${name}"
        else "/var/lib/${unit}";
      serialize = context: path: secret: {
        name = context;
        inherit path;
        inherit (secret) reference kind owner mode symlinks services;
        group =
          if secret.group == null
          then ""
          else secret.group;
      };
      secrets =
        lib.mapAttrsToList (key: secret: serialize "system/${key}" account.secretPaths.${key} secret) account.secrets
        ++ lib.concatLists (lib.mapAttrsToList (
            username: secrets:
              lib.mapAttrsToList (key: secret: serialize "users/${username}/${key}" account.userSecretPaths.${username}.${key} secret) secrets
          )
          account.userSecrets);
      services = lib.unique (lib.concatMap (secret:
        if lib.isList secret.services
        then secret.services
        else lib.attrNames secret.services)
      secrets);
      configFile = pkgs.writeText "${unit}.json" (builtins.toJSON {
        account = name;
        inherit secrets;
        auth = lib.filterAttrs (_: value: value != null) account.auth;
        destinations =
          if desktop
          then lib.concatMap (secret: [secret.path] ++ secret.symlinks) secrets
          else destinations;
        protectedPaths =
          if desktop
          then ["${stateDir}/hashes.json" "${outputDir}/.logs/retrieval.log"]
          else protectedPaths;
        errorHandling = account.errorHandling;
        systemdIntegration = {
          enable = !desktop;
          platform =
            if isDarwin
            then "launchd"
            else "systemd";
          inherit services;
          restartOnChange = true;
          changeDetection = {
            inherit (account.changeDetection) enable;
            hashFile = "${stateDir}/hashes.json";
          };
          errorHandling = account.errorHandling;
        };
      });
    in {
      inherit unit stateDir secrets services configFile desktop home outputDir;
      intervalSeconds = duration account.polling.interval;
      command = "${package}/bin/opnix secret -config ${configFile} -output ${lib.escapeShellArg outputDir}";
      desktopCommand = pkgs.writeShellScript "${unit}-desktop" ''
        # Global agent definitions must never contact another user's desktop app.
        if [ "$(${pkgs.coreutils}/bin/id -un)" != ${lib.escapeShellArg (
          if desktop
          then account.auth.user
          else ""
        )} ]; then
          exit 0
        fi
        umask 077
        mkdir -p ${lib.escapeShellArg "${outputDir}/.logs"}
        exec >> ${lib.escapeShellArg "${outputDir}/.logs/retrieval.log"} 2>&1
        exec ${package}/bin/opnix secret -config ${configFile} -output ${lib.escapeShellArg outputDir}
      '';
    })
    active;
in {
  inherit package prepared;
  token = lib.filterAttrs (_: account: !account.desktop) prepared;
  desktop = lib.filterAttrs (_: account: account.desktop) prepared;
}

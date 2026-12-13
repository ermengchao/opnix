# OpNix

在运行时获取 1Password 秘密，支持 NixOS、nix-darwin 以及 token/桌面应用两种认证。
Nix 求值和构建不读取 token 或秘密值。来源别名不是本地用户名，也不是 1Password 邮箱。

## Token 认证

`auth.type` 默认 `"token"`，必须显式填写 `auth.tokenFile`，不提供默认 token 路径。

```nix
services.onepassword-secrets = {
  enable = true;
  accounts.personal = {
    auth.tokenFile = "/etc/opnix/personal/token";
    polling = { enable = true; interval = "6h"; };
    secrets.caddyToken = {
      reference = "op://Infrastructure/Caddy/token";
      owner = "caddy";
      services = [ "caddy" ];
    };
    userSecrets.alice.password.reference = "op://Shared/Service/password";
  };
};
```

token 是运行时绝对路径字符串，不要使用 `./token` 这样的 Nix 路径。
模块不部署 token、不改 token 权限、不创建用户，也不授予普通用户读取 token 的权限。
文件应由用户另外部署为 root 所有、0400 或 0600。可显式初始化：

```fish
sudo opnix token -path /etc/opnix/personal/token set
```

## 桌面应用认证

```nix
services.onepassword-secrets = {
  enable = true;
  accounts.personal = {
    auth = {
      type = "desktop";
      account = "你的 1Password 账号名称或 UUID";
      user = "chao";
    };
    userSecrets.chao.githubToken = {
      reference = "op://Development/GitHub/token";
      mode = "0400";
    };
    secrets.caddyToken = {
      reference = "op://Infrastructure/Caddy/token";
      owner = "caddy";
      services = [ "caddy" ];
    };
  };
};
```

`auth.user` 必须是已经配置 home 的本地非 root 用户，例如 `users.users.chao.home`。
`auth.account` 选择桌面应用中的账号；`personal` 只是本地来源别名。
在 1Password 桌面应用中登录，并开启“设置 → 开发者 → 与 1Password SDK 集成/与其他应用集成”。
用户可能需要确认授权；锁定账号或授权失效后，后续获取可能再次请求确认。

桌面模式不接受 tokenFile，也不使用 `OP_SERVICE_ACCOUNT_TOKEN`。
`userSecrets` 只允许指定的 `auth.user`，文件归该用户，自定义 path/group/symlinks 受该用户的权限限制。
`secrets` 可以供系统服务使用。桌面任务获取完整的系统秘密后，通过仅允许调用固定发布命令的 sudo 规则交给 root 写入。
这条规则只适用于该账号的 `auth.user`，发布命令的目的地和服务操作来自系统配置。

NixOS 用用户激活脚本启动指定用户的 systemd 用户服务。nix-darwin 在激活结束时启动该用户的 Aqua LaunchAgent。
开机时等待用户进入图形会话后再尝试拉取。授权仍可能需要交互。token 模式继续使用 root 系统服务或 LaunchDaemon。

两种模式可以同时存在，desktop 默认输出根目录使用 auth.user 的 home：

- Linux：`<home>/.local/share/opnix`
- macOS：`<home>/Library/Application Support/opnix`

可用账号级 `outputDir` 覆盖。token 账号默认继承全局 outputDir，Linux 为 `/run/opnix`，
Darwin 为 `/var/run/opnix`。桌面任务日志写入账号输出目录的 `.logs/retrieval.log`。

桌面系统秘密写到持久目录，NixOS 为 `/var/lib/opnix/desktop/<账号>/system`，macOS 为 `/var/db/opnix/desktop/<账号>/system`。
系统服务直接读取 `secretPaths` 指向的文件。旧文件在开机和等待授权期间可用，拉取失败会保留旧值。
发布时逐个替换文件，文件内容变更后可通知 `services` 中的系统服务。首次发布前没有旧文件可用。
桌面系统秘密使用固定路径，暂不接受自定义 `path`、`symlinks` 或服务 `after`。单次系统秘密发布的 JSON 数据上限为 128 MiB。

Go SDK 0.4.1 的桌面模式需要 CGO，Nix 包和检查已显式启用。
macOS 需要桌面应用安装在 `/Applications/1Password.app` 或用户的 `Applications` 目录。
NixOS 若通过 `programs._1password-gui.enable = true` 安装，模块会提供非覆盖性的
`/opt/1Password` 链接规则，指向当前系统 profile 的桌面库，随 NixOS 升级更新；手动安装则需要位于 SDK 支持的位置。
模块不会自动安装或启动桌面应用。桌面任务早于应用启动时可能失败，可在打开应用后手动重跑任务。
默认关闭轮询；启用轮询不代表可以永久免交互运行。

## 配置接口

NixOS 和 nix-darwin 共用 `services.onepassword-secrets` 入口。
全局选项如下：

| 接口 | 默认值 | 作用 |
|---|---|---|
| `enable` | `false` | 是否生成并启用获取秘密的任务 |
| `outputDir` | Linux `/run/opnix`；Darwin `/var/run/opnix` | token 账号默认使用的输出根目录 |
| `accounts.<来源>` | `{}` | 按自定义来源别名声明独立账号 |

以下选项均相对于 `accounts.<来源>`：

| 接口 | 默认值／要求 | 作用 |
|---|---|---|
| `auth.type` | `"token"` | 选择 `"token"` 或 `"desktop"` |
| `auth.tokenFile` | token 模式必填 | 运行时读取的 token 文件绝对路径，不提供默认路径 |
| `auth.account` | desktop 模式必填 | 1Password 桌面账号名称或 UUID |
| `auth.user` | desktop 模式必填 | 已配置 home 的本地非 root 执行用户 |
| `outputDir` | token 继承全局值；desktop 使用用户目录 | 覆盖该账号输出根目录；最终路径还会附加来源名及 system/users 层级 |
| `secrets.<名称>` | `{}` | 声明系统秘密，默认 owner 为 root |
| `userSecrets.<用户>.<名称>` | `{}` | 声明用户秘密，默认 owner 为对应用户 |
| `secretPaths.<名称>` | 自动计算，只读 | 系统秘密的最终路径 |
| `userSecretPaths.<用户>.<名称>` | 自动计算，只读 | 用户秘密的最终路径 |
| `polling.enable` | `false` | 是否周期拉取该账号的秘密 |
| `polling.interval` | `"6h"` | 正整数加 `s`、`min`、`h` 或 `d`，例如 `"30min"` |
| `changeDetection.enable` | `true` | 按系统服务所用秘密的内容变化决定是否发送通知 |
| `errorHandling.continueOnError` | `true` | 单条秘密失败后继续处理其他条目，但任务仍返回失败 |
| `errorHandling.maxRetries` | token 为 `2`；desktop 为 `0` | 首次尝试之外的额外重试次数，范围 0–10；桌面授权初始化不自动重试 |

认证字段互斥：token 模式不能填写 `auth.account` 或 `auth.user`，desktop 模式不能填写 `auth.tokenFile`。
读取只读路径不要求 `enable = true`，但配置仍需有效，且路径值不表示文件已经生成。

`secrets.<名称>` 与 `userSecrets.<用户>.<名称>` 共用以下条目字段：

| 字段 | 默认值／要求 | 作用 |
|---|---|---|
| `reference` | 必填 | 标准 `op://Vault/Item/[Section/]field` 引用 |
| `kind` | `"field"` | `"field"` 获取文本字段；`"file"` 下载二进制 Document/附件 |
| `path` | `null` | 指定绝对输出路径，覆盖默认路径，并同步反映到计算路径输出 |
| `owner` | 系统秘密为 root；用户秘密为对应用户 | 文件所有者，必须已存在；desktop 只能是 `auth.user` |
| `group` | `null` | 留空时在运行时查询有效 owner 的主组 |
| `mode` | `"0400"` | 文件权限，使用三位或以 0 开头的四位八进制字符串 |
| `symlinks` | `[]` | 指向该秘密的显式绝对路径符号链接 |
| `services` | `[]` | 秘密变化时通知的系统服务。桌面账号只在 `secrets` 中支持 |

`services` 可以使用服务名列表，如 `[ "caddy" ]`，也可以使用高级声明：

```nix
services.caddy = {
  restart = false;
  signal = "SIGHUP";
  after = [ "network-online.target" ]; # 仅 NixOS
};
```

| 高级字段 | 默认值 | 作用 |
|---|---|---|
| `restart` | `true` | 重启服务；NixOS 设为 false 且未指定 signal 时使用 reload |
| `signal` | `null` | 发送指定信号，优先于重启操作 |
| `after` | `[]` | 附加 systemd 排序依赖，仅 NixOS 支持 |

Darwin 使用系统 LaunchDaemon 的 label 作为服务名，需要 reload 时必须明确指定 signal，不能填写 after。
这些接口不控制 systemd 用户服务或用户 LaunchAgent。桌面账号的 `userSecrets` 条目必须留空 `services`。

## 秘密与路径

token 模式的系统秘密默认路径为 `<账号 outputDir>/<account>/system/<name>`；桌面系统秘密使用上文的持久目录。
用户秘密默认路径：`<账号 outputDir>/<account>/users/<username>/<name>`。
不同账号、不同用户可以使用同名秘密。默认 mode 为 0400；未指定 group 时，运行时查询 owner 主组。
支持标准 reference、`kind = "field"/"file"`、显式绝对 path 和 symlinks，二进制文件不会转换为文本。

只读路径输出与 enable 无关：

```nix
config.services.onepassword-secrets.accounts.personal.secretPaths.caddyToken
config.services.onepassword-secrets.accounts.personal.userSecretPaths.chao.githubToken
```

账号名使用安全路径组件，不强制 camelCase。文件、目录、符号链接、凭据和任务日志碰撞会被拒绝。
路径输出只有声明，不代表文件已经生成。空账号不会创建任务，但 token 认证声明仍必须完整。

轮询周期两平台均支持正整数加 s/min/h/d，默认 6h，最大 2147483647 秒。
默认文件安全写入使用权限受限的临时文件，设置归属和模式后原子替换，失败不截断旧文件。
同账号内可通过 continueOnError 继续成功条目，但仍返回失败；不同账号独立。
maxRetries 表示额外重试，范围 0–10；token 默认 2，desktop 默认 0，桌面初始化不自动重试。
认证被拒绝、取消、会话过期、缺引用、限流不自动重试。SDK 自己可能对过期会话请求重新授权。

token 账号支持系统服务依赖、内容哈希变更检测、合并通知和信号；通知命令成功后才提交哈希。
服务操作字段见上述接口表；变更检测不提供整批文件的事务回滚。
桌面系统秘密通过 root 发布任务做内容哈希和服务通知。桌面用户任务不会自动重启用户应用。

## 独立 Home Manager 接口

`homeManagerModules.default` 暴露的是 `programs.onepassword-secrets`，仍保留独立的单账号接口，
没有接入上述 `accounts` 或 `auth`，也不支持通过该模块选择 desktop 认证：

| 接口 | 默认值 | 作用 |
|---|---|---|
| `enable` | `false` | 启用 Home Manager 激活阶段的秘密获取 |
| `tokenFile` | `"/etc/opnix-token"` | 单账号服务 token 的运行时文件路径 |
| `configFiles` | `[]` | 额外的 JSON 秘密配置文件列表 |
| `secrets.<名称>` | `{}` | 声明该 Home Manager 用户的秘密 |
| `secretPaths.<名称>` | 自动计算 | 计算出的秘密路径 |

该模块的秘密条目提供 reference、kind、path、owner、group 和 mode。
相对 path 从 home 解析，未填写 path 时使用秘密名称；owner 默认 home.username，
group 默认 Linux 的 users 或 Darwin 的 staff，mode 默认 `"0600"`。
这些是独立 HM 模块的旧默认值，不应与系统模块的新默认值混用。

## 迁移与验证

旧 `accounts.<name>.tokenFile` 已删除，必须改为 `accounts.<name>.auth.tokenFile`，没有兼容别名。
旧系统模块的全局 tokenFile/secrets/secretPaths/configFiles、模板、token 共享组、回滚预留选项也不支持。
独立 Home Manager 模块保持原有接口；手动 CLI/HM 无 auth 的 JSON 输入仍使用既有 `-token-file`。
新账号运行配置通过 JSON 的 auth 选择认证，不能再用 CLI `-token-file` 覆盖它。

使用 Go 1.27 或更新版本，并启用 CGO。验证命令：

```fish
go test ./... -count=1
go test -race ./... -count=1
go vet ./...
nix flake check path:.
```

测试使用虚构 token、mock SDK、临时目录和模拟服务命令，不读取真实秘密或重启现有服务。

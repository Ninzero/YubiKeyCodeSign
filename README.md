# YubiKeyCodeSign

macOS 菜单栏 Git 签名和 SSH 登录工具。可以只用 9A 登录指定主机，只用 9E 签署 Git 提交和标签，也可以同时使用两者。每次插入配对的 YubiKey 只需输入一次 PIV PIN。两项接管默认都关闭。

锁屏期间 Git 签名继续可用，SSH 登录默认暂停。授权期间，本机进程可以请求 Git 签名，也可以通过系统 SSH 向白名单中的主机发起登录。手动锁定、拔出钥匙或退出应用会结束授权。

## 安装与使用

1. 打开匹配 Mac 芯片的 `YubiKeyCodeSign-版本-架构.dmg`。如果正在试用旧版，先在它的钥匙菜单中点“退出”。把映像中的 **YubiKeyCodeSign** 拖到旁边的 **Applications（应用程序）**，弹出映像，再从“应用程序”打开软件。它运行在菜单栏。
2. 初次使用时选“配对此钥匙…”，核对完整序列号和设备证书指纹。已配对的用户直接输入 PIV PIN。菜单顶部显示“已解锁”表示本次插入已获授权。配对设备和解锁都不要求槽位中已有密钥。
3. **只用 SSH 登录**时，保持 Git 接管关闭，按下文步骤配对 9A 并配置白名单。9E 可以留空。
4. **使用 Git 签名**时，勾选“Git 签名 → 解锁时接管 Git 签名”，选择“配对 9E 签名密钥…”并核对公钥指纹。用“复制 9E 公钥”取得公钥，在仓库中配置 SSH 签名并运行 `git commit -S`。是否默认签名仍由 `commit.gpgSign` 或 `tag.gpgSign` 决定。9A 可以留空。

需要两项功能时，分别完成上面两项设置即可。一级菜单显示各自的状态，子菜单中的勾选表示接管偏好。某个槽位缺少密钥、策略不兼容或公钥变更时，另一项服务仍可使用。在对应子菜单选择“重新检查 9A”或“重新检查 9E”，更换密钥后需重新确认该槽位的指纹。“锁定本次授权”同时结束两项授权，保留接管偏好。“通用设置 → 登录时启动”可让菜单栏应用在登录后运行。

升级后，应用继续识别旧版已配对的设备、9E 公钥和与原配对记录匹配的 9A 公钥。更换 YubiKey 后需重新确认新设备上要使用的密钥。

## SSH 登录与 1Password 回退

使用系统 OpenSSH 的 `ssh`、`scp`、`sftp` 和通过 SSH 连接的 Git 远程仓库均可使用此功能。

### 准备钥匙和服务器

1. 用 `ykman piv keys info 9a` 核对目标设备的 9A 槽。使用普通 Ed25519 密钥，策略为 PIN Once、Touch Never。密钥可以卡内生成，也可以导入。应用只读取槽位信息和请求签名，不写入或重置钥匙。
2. **仅在确认目标 9A 没有密钥且决定新建时**，可用 `ykman piv keys generate --algorithm ED25519 --pin-policy ONCE --touch-policy NEVER 9a -` 在卡内生成密钥。已使用的槽位存在被覆盖的风险。请保留原有 1Password 登录方式或其他独立恢复途径。详见 [Yubico PIV 命令](https://docs.yubico.com/software/yubikey/tools/ykman/PIV_Commands.html)。
3. 解锁应用，勾选“SSH 登录 → 解锁时接管 SSH 登录”，在同一子菜单中选择“配对 9A 登录密钥…”，核对并确认公钥指纹。更换 9A 后请重新核对并保存白名单。
4. 选择“复制 9A 公钥”，将公钥作为**认证密钥**添加到目标账号，例如服务器的 `~/.ssh/authorized_keys` 或 Git 托管平台的 SSH 密钥设置。保留原来的公钥。先通过可信渠道核对服务器主机密钥，确保原有连接可用。

### 服务器白名单和 OpenSSH 配置

1. 解锁已配对的 YubiKey，打开“SSH 登录 → 服务器白名单…”。名单为空时选择“添加白名单主机…”。每行只填一个平时传给 `ssh` 的域名或 SSH 别名。最多 16 个，精确匹配，不支持通配符。仅登记已接受 9A 公钥的主机。
2. 点击“保存”。从带服务器指纹的旧版升级时，应用会自动提取并合并旧名单中的主机名。即使无需修改，也请核对后点击一次“保存”。在此之前，连接会沿用原 SSH 配置。已设置 Include 的用户无需重新编辑 SSH 配置。
3. 首次使用时，将应用安装到 `/Applications/YubiKeyCodeSign.app`，选择“SSH 登录 → 复制 SSH 配置”。手动将以下一行放在 `~/.ssh/config` 开头，保留原有的 `Host`、`IdentityAgent` 和 `IdentityFile` 等设置。如果以前直接粘贴了 `Match originalhost … exec` 片段，用这一行替换旧片段，包含末尾的 `Match all`。

```sshconfig
Include "~/Library/Application Support/YubiKeyCodeSign/ssh-login.conf"
```

例如，平时执行 `ssh -T git@github.com`，即使原配置将 `HostName` 改为 `ssh.github.com` 且端口为 443，白名单里也只需填写以下一行。

```text
github.com
```

应用只在用户保存时写入自己的 `ssh-login.conf`，不会改写 `~/.ssh/config`、全局 `SSH_AUTH_SOCK`、`known_hosts` 或 1Password 设置。[OpenSSH](https://man.openbsd.org/ssh_config.5#Match) 优先采用最先匹配的 `IdentityAgent`。新连接先由 `Match originalhost` 匹配别名，再运行 `yksign-agent --login-ready` 检查该别名对应的 socket 和已配对的 9A 身份。探测不会签名、提交 PIN 或占用读卡器。

| 建立新连接时的状态 | 认证方式 |
| --- | --- |
| 别名已登记，9A 可用 | 选择对应的 agent 和 `login.pub`，关闭转发和交互提示 |
| 名单为空、别名未登记、没插钥匙、未解锁、关闭接管、应用退出或探测失败 | 沿用该主机原有设置，包括 1Password 的授权提示和原有密钥文件 |
| OpenSSH 拒绝服务器的主机密钥 | 连接终止。请按原有 SSH 信任策略核实服务器身份 |

原配置中已有的 `IdentityFile` 会累加，命令行参数也可能覆盖配置。用以下只读命令对比开启和关闭接管时的实际选择，将主机名替换为自己的别名。

```sh
ssh -G -T github.com | grep -E '^(hostname|port|identityagent|identityfile|identitiesonly|batchmode|forwardagent) '
```

回退发生在**建立连接前**。探测完成后拔出设备、读卡器繁忙、服务器拒绝公钥或要求交互式 MFA 时，本次登录可能失败。可关闭 SSH 接管再建立新连接。移除 Include 即可撤销配置。已建立的连接及其复用会话不会因拔出钥匙而断开。

### SSH 登录授权范围

- 编辑白名单要求配对的钥匙已解锁、9A 已确认且 Mac 处于解锁状态。拔出设备、手动锁定、锁屏或重新检查 9A 后，编辑窗口关闭，之前的授权失效。即使允许锁屏登录，锁屏时也不能修改名单。
- 服务用 9A 签署带专用标识的白名单摘要，加载时验证签名和生成的配置。篡改内容或更换 9A 会导致服务拒绝加载，需重新核对并保存。该签名保护应用接受的名单，无法阻止同一系统用户自行改写 SSH 配置、删除文件或恢复同一密钥签过的旧版本。OpenSSH 会独立读取 Include，请像保护 `~/.ssh/config` 一样保护该文件。
- 登录 socket 仅接受与当前连接绑定的 SSH 用户认证请求。需要支持 [OpenSSH 会话绑定](https://www.openssh.org/agent-restrict.html) 的客户端。支持普通公钥认证和 hostbound 认证，服务器主机密钥支持 Ed25519、ECDSA NIST P-256/384/521、使用 SHA-2 签名的 RSA 2048/3072/4096。当前不支持主机证书或 agent 转发。
- 服务只为通过白名单探测的系统 `/usr/bin/ssh` 进程开放一次对应主机的 agent 连接。它通过本地 socket 获取进程身份，核对发起探测的 SSH 进程和实际访问 agent 的进程。探测授权在 60 秒后失效。直接连接 socket 或在其他进程中复用探测结果无法请求签名。其他 SSH 实现或无法确认进程身份时沿用原配置。
- 域名白名单决定哪个 SSH 别名启用 9A。[服务器身份校验](https://man.openbsd.org/ssh_config.5#StrictHostKeyChecking) 由 OpenSSH 和原有的 `known_hosts` 负责。应用不再固定服务器指纹。别名可以通过 `HostName` 等选项指向其他目的地，拥有本机账户权限的进程也能使用自己的 SSH 配置。请保护 SSH 配置及其信任设置。
- “锁屏时允许 SSH 登录”默认关闭。打开后，锁屏期间可继续新建连接。该选项不控制 1Password 的授权行为。菜单中的“本次 SSH 签名记录…”仅在内存中保存最近 20 条签名结果、远程用户名和 SSH 别名，重新检查或结束授权时清空。签名成功后服务器仍需决定是否准许登录。

## Git 配置如何接管和恢复

开启 Git 接管、解锁且已配对的 9E 可用时，服务启动 Git 签名接口，向用户的全局 Git 配置加入一条 `include.path`。它指向安装包中的 `Contents/Resources/git-signing.inc`，后者读取当前用户的私有配置片段。片段只设置 `gpg.ssh.program`。关闭 Git 接管、锁定、拔出或正常退出时，服务停止该接口，撤下片段并清理自己添加的引用。在原位置移走应用后，Git 会跳过缺失的包含文件。

`gpg.format` 和 `user.signingkey` 始终由 Git 按原有优先级读取。OpenPGP 和 X.509 仓库继续使用各自的签名程序。要在某个仓库使用 YubiKey，可以按下面的示例配置，并将路径换成自己保存的 9E 公钥文件。

```sh
git config --local gpg.format ssh
git config --local user.signingkey ~/.ssh/yubikey-9e.pub
```

也可以使用 Git 支持的内联公钥，或由 `gpg.ssh.defaultKeyCommand` 动态选钥。仓库或 worktree 单独指定的 `gpg.ssh.program` 优先于应用的全局配置片段。

如果菜单进程或服务单独中断，另一方会尝试清理。突然断电可能留下活动片段。如果重启后 Git 先于 App 使用了片段中的 SSH 签名程序，签名入口会检查服务实例锁，清理失效的接管并提示重新提交。硬件签名失败时，入口把 Git 的原始参数交给原 SSH 签名程序，由它使用本次请求的密钥签名。原程序拒绝签名时，Git 会报告失败。

### 从旧版迁移

旧版菜单复制的命令会直接设置 `gpg.ssh.program`，旧程序没有保存被覆盖的值。先在常用仓库查看设置及其来源：

```sh
git config --show-origin --get-all gpg.ssh.program
git config --show-origin --get gpg.format
git config --show-origin --get user.signingkey
```

如果全局设置直接指向旧版 `git-ssh-sign`，先将这项恢复为你原来的 SSH 程序，再开启接管。原来使用 Git 默认 SSH 程序的用户可以只删除与旧路径匹配的那一项。下面的路径要替换为上一步显示的实际值。

```sh
git config --global --fixed-value --unset-all gpg.ssh.program '/旧安装路径/YubiKeyCodeSign.app/Contents/MacOS/git-ssh-sign'
```

若原来使用 1Password，可将该项设回 `/Applications/1Password.app/Contents/MacOS/op-ssh-sign`。以前为测试修改过仓库的格式、密钥或签名程序时，也请按实际用途恢复。直接配置旧式入口的 SSH 用户仍可沿用原来的 1Password 回退行为。

## 查看本次签名会使用什么

在实际提交的仓库和执行环境中运行：

```sh
helper=/Applications/YubiKeyCodeSign.app/Contents/MacOS/git-ssh-sign
"$helper" --diagnose
"$helper" --recent
```

`--diagnose` 只读检查 Git 的设置、公钥和签名 socket。`--recent` 与菜单的“Git 签名 → 最近 Git 签名记录…”显示当前用户最近 20 条 Helper 记录，最新在上。转交记录指 Helper 已选择原 SSH 程序，最后是否签成由该程序决定。接管撤下后直接走原程序的提交，不经过 Helper。记录保存在当前用户的私有临时目录中；执行环境限制写入时，可用 `YKSIGN_TRACE=1` 在直接调用 Helper 时查看标准错误输出。

要用 Git 验证 SSH 签名，请将配对的 9E 公钥和签名身份加入仓库信任的 `gpg.ssh.allowedSignersFile`，再运行 `git verify-commit HEAD`。在专用测试仓库，也可用临时信任文件核对刚签的提交。以下命令在菜单显示 Git 签名“已接管”时运行：

```sh
pub="/private/tmp/io.ninzero.YubiKeyCodeSign.$(id -u)/active.pub"
allowed="$(mktemp)"
printf '%s namespaces="git" %s\n' "$(git config --get user.email)" "$(cat "$pub")" > "$allowed"
git -c "gpg.ssh.allowedSignersFile=$allowed" verify-commit HEAD
```

## 运行条件

- 带 Secure Enclave 的 Mac，macOS 13 或更新版本。此前的真机测试使用 macOS 15.8.3 和固件为 5.8.0 的 YubiKey 5C Nano。
- 允许 USB 智能卡访问且支持 SCP11b 的 YubiKey。所用槽位需使用普通 Ed25519 密钥，策略为 PIN Once、Touch Never。卡内生成和导入的密钥均可配对。配对两个槽位时须使用不同的密钥。
- 签名服务使用 Yubico Swift SDK 和 macOS 系统框架，安装包包含所需的 Swift 代码。原签名程序及其密钥需在使用回退的执行环境中可用。
- 运行 Git 的 Coding Agent 需要获准访问当前用户的本地签名 socket。本机实测中，默认命令沙箱拒绝了该连接，经授权的执行环境完成了签名。
- 多把 YubiKey 同时连接且 USB 信息无法对应到配对序列号时，菜单会提示只保留目标钥匙。

## 授权与回退

同一把钥匙上的 9A 和 9E 共用 [PIV PIN](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html)。每把密钥有各自的 [PIN 和触摸策略](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html)。应用只检查已开启功能对应的槽位，首次使用时需单独确认公钥指纹。

菜单栏界面和智能卡操作在不同进程。签名服务以固定的 Yubico 信任根验证安全域设备证书链，建立 SCP11b 通道，核对配对的设备证书指纹和序列号，并为本次连接创建 Secure Enclave 临时密钥。菜单栏使用其公钥加密 PIN，清空并关闭输入窗口后，经控制管道传送密文。后台仅在验证 PIN 时解密，授权期间保留密文与临时密钥引用。输入控件、系统加密 API 及 Yubico SDK 验证调用会短暂使用明文，Swift 和这些框架无法保证逐份擦除所有内部副本。

识别钥匙、提交 PIN 和每次签名各自短暂打开读卡器。等你输入 PIN、列出 SSH 公钥或等待 Git 签名时，读卡器可供 `ykman piv info` 等命令使用。每个智能卡会话都启用 CryptoTokenKit 的敏感模式，在交还读卡器时复位卡片。后台继续监听同一次 USB 插入，直到拔出、实例更换、手动锁定、退出应用或签名服务重启。物理拔插完全被系统漏报且 USB 实例未变时，软件可能继续沿用原授权。

每次签名前，服务在新建的 SCP11b 通道上核对配对设备和本次所用槽位的公钥及策略。Git 签名只检查 9E，SSH 登录和白名单签名只检查 9A。卡片要求 PIN 且至少还剩两次尝试时，服务自动验证一次本次授权保存的 PIN。PIN 错误或剩余尝试次数不足时，两个槽位的授权一起结束。两类签名请求按顺序访问读卡器，最多等待三秒，包括排队时间。读卡器暂不可用时，Git 本次请求走原 SSH 签名程序，SSH 登录本次签名失败，当前授权仍可用于后续请求。

Git 专用的 `agent.sock` 仅接受配对的 9E 公钥和 `git` 命名空间的 SSHSIG 请求。签名期间，拥有此接口访问权的本机进程可请求 Git 签名。验签由系统 `ssh-keygen` 完成。回退遵循用户原签名程序的授权规则。两边均不可用时，Git 提交失败。

## 从源码构建

构建需要支持 Swift 6.2 或更新版本的 Xcode 工具链，以及用于检出应用图标的 Git LFS。先在开发机安装 Git LFS，再在克隆的仓库中运行以下命令。

```sh
git lfs install --local
git lfs pull
swift test --disable-automatic-resolution
./build.sh --dmg
```

SwiftPM 按 `Package.resolved` 下载依赖。测试使用模拟读卡器、临时 SSH 密钥和独立的 agent，覆盖单槽位访问、配对记录迁移、签名与验签、回退、设备选择、签名请求格式和 PIN 密文传递。锁屏唤醒和物理拔插需要在目标 Mac 上用实体钥匙验收。

可选的 OpenSSH 集成测试使用 Node.js 和 `ssh2` 模块。运行 `swift test` 时将 `YKSIGN_TEST_NODE` 设为 Node 可执行文件的绝对路径，`NODE_PATH` 设为包含 `ssh2` 的模块目录。测试使用 `ProxyCommand` 管道和临时密钥验证登录与备用 agent 回退，不监听网络端口。

构建入口运行 Swift 打包脚本，也可直接运行 `./Packaging/build.swift`。默认输出到 `build/`，支持指定输出目录。省略 `--dmg` 时仅生成应用。脚本打包当前 Mac 架构的菜单栏应用、Git 签名入口和签名服务，验证应用签名并加载设备信任证书。本地构建使用 ad hoc 签名，尚未经过 Apple 公证。

设备信任证书来自 [Yubico Secure Domain](https://developers.yubico.com/Secure_Domain/Introduction.html)。

## 许可证

项目代码采用 [MIT 许可证](LICENSE)。应用链接的 YubiKit 和 SwiftLog 使用各自的 Apache 2.0 许可证。打包脚本将相应许可证和通知放在应用的 `Contents/Resources/Licenses/` 目录。

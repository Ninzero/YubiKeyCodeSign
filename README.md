# YubiKeyCodeSign

macOS 菜单栏 Git 签名工具。开启“解锁时接管 Git SSH 签名程序”后，插入配对的 YubiKey 并输入一次 PIV PIN。当 Git 为提交或标签选中配对的 9E Ed25519 公钥时，应用通过 YubiKey 完成 SSH 签名。其他 SSH 密钥交给原签名程序。

一次授权在锁屏后仍有效。授权期间，有权访问本机签名 socket 的进程可以请求 Git 签名。选择“锁定签名”或拔出钥匙可以结束授权。

## 安装与使用

1. 打开匹配 Mac 芯片的 `YubiKeyCodeSign-版本-架构.dmg`。如果正在试用旧版，先在它的钥匙菜单中点“退出”。把映像中的 **YubiKeyCodeSign** 拖到旁边的 **Applications（应用程序）**，弹出映像，再从“应用程序”打开软件。它运行在菜单栏。
2. 初次使用时选“配对此钥匙…”，核对序列号和 9E 公钥指纹。已配对的用户直接输入本次启动所需的 PIV PIN。菜单显示“YubiKey 可签名”后，本次插入已获授权。
3. 在需要使用 YubiKey 的仓库配置 SSH 签名和配对的 9E 公钥，然后在菜单勾选“解锁时接管 Git SSH 签名程序”。此选项按用户保存，初始关闭。勾选时钥匙已经解锁，会立即生效。终端和 IDE 继续使用原来的 Git。
4. 在该仓库运行 `git commit -S`。是否默认签名仍由 `commit.gpgSign` 或 `tag.gpgSign` 决定。可以在菜单中选择“锁定签名”、取消勾选或退出以恢复原 SSH 签名程序。“登录时启动”可让菜单栏应用在登录后运行。

## Git 配置如何接管和恢复

开启接管并解锁后，服务向用户的全局 Git 配置加入一条 `include.path`。它指向安装包中的 `Contents/Resources/git-signing.inc`，后者读取当前用户的私有配置片段。片段只设置 `gpg.ssh.program`。锁定、拔出或正常退出时，服务撤下片段并清理自己添加的引用。在原位置移走应用后，Git 会跳过缺失的包含文件。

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

`--diagnose` 只读检查 Git 的设置、公钥和签名 socket。`--recent` 与菜单的“最近签名记录…”显示当前用户最近 20 条 Helper 记录，最新在上。转交记录指 Helper 已选择原 SSH 程序，最后是否签成由该程序决定。接管撤下后直接走原程序的提交，不经过 Helper。记录保存在当前用户的私有临时目录中；执行环境限制写入时，可用 `YKSIGN_TRACE=1` 在直接调用 Helper 时查看标准错误输出。

要用 Git 验证 SSH 签名，请将配对的 9E 公钥和签名身份加入仓库信任的 `gpg.ssh.allowedSignersFile`，再运行 `git verify-commit HEAD`。在专用测试仓库，也可用临时信任文件核对刚签的提交。以下命令在钥匙解锁期间运行：

```sh
pub="/private/tmp/io.ninzero.YubiKeyCodeSign.$(id -u)/active.pub"
allowed="$(mktemp)"
printf '%s namespaces="git" %s\n' "$(git config --get user.email)" "$(cat "$pub")" > "$allowed"
git -c "gpg.ssh.allowedSignersFile=$allowed" verify-commit HEAD
```

## 运行条件

- 带 Secure Enclave 的 Mac，macOS 13 或更新版本。此前的真机测试使用 macOS 15.8.3 和固件为 5.8.0 的 YubiKey 5C Nano。
- 允许 USB 智能卡访问的 YubiKey，支持 SCP11b，9E 使用普通 Ed25519，策略为 PIN Once、Touch Never。卡内生成和导入的密钥均可配对。
- 签名服务使用 Yubico Swift SDK 和 macOS 系统框架，安装包包含所需的 Swift 代码。原签名程序及其密钥需在使用回退的执行环境中可用。
- 运行 Git 的 Coding Agent 需要获准访问当前用户的本地签名 socket。本机实测中，默认命令沙箱拒绝了该连接，经授权的执行环境完成了签名。
- 多把 YubiKey 同时连接且 USB 信息无法对应到配对序列号时，菜单会提示只保留目标钥匙。

## 授权与回退

菜单栏界面和智能卡操作在不同进程。签名服务验证固定的 Yubico 信任根、安全域设备证书链、SCP11b 通道、配对序列号及 9E 公钥，并为本次连接创建 Secure Enclave 临时密钥。菜单栏使用其公钥加密 PIN，清空并关闭输入窗口后，经控制管道传送密文。后台仅在验证 PIN 时解密，授权期间保留密文与临时密钥引用。输入控件、系统加密 API 及 Yubico SDK 验证调用会短暂使用明文，Swift 和这些框架无法保证逐份擦除所有内部副本。

识别钥匙、提交 PIN 和每次签名各自短暂打开读卡器。等你输入 PIN、列出 SSH 公钥或等待 Git 签名时，读卡器可供 `ykman piv info` 等命令使用。每个智能卡会话都启用 CryptoTokenKit 的敏感模式，在交还读卡器时复位卡片。后台继续监听同一次 USB 插入，直到拔出、实例更换、手动锁定、退出应用或签名服务重启。物理拔插完全被系统漏报且 USB 实例未变时，软件可能继续沿用原授权。

每次签名前，服务在新建的 SCP11b 通道上核对配对设备、9E 公钥和策略。卡片要求 PIN 且至少还剩两次尝试时，服务自动验证一次本次授权保存的 PIN。PIN 错误后转为等待手动授权。签名请求最多等待三秒取得读卡器，包括在其他签名请求之后排队的时间。读卡器暂不可用时，本次请求走原 SSH 签名程序，当前授权仍可用于后续请求。

专用 socket 仅接受配对公钥和 `git` 命名空间的 SSHSIG 请求。签名期间，拥有此接口访问权的本机进程可请求 Git 签名。验签由系统 `ssh-keygen` 完成。回退遵循用户原签名程序的授权规则。两边均不可用时，Git 提交失败。

## 从源码构建

构建需要支持 Swift 6.2 或更新版本的 Xcode 工具链，以及用于检出应用图标的 Git LFS。先在开发机安装 Git LFS，再在克隆的仓库中运行以下命令。

```sh
git lfs install --local
git lfs pull
swift test --disable-automatic-resolution
./build.sh --dmg
```

SwiftPM 按 `Package.resolved` 下载依赖。测试使用临时 SSH 密钥和独立的 agent，覆盖签名与验签、回退、设备选择、签名请求格式和 PIN 密文传递。锁屏唤醒和物理拔插需要在目标 Mac 上用实体钥匙验收。

构建入口运行 Swift 打包脚本，也可直接运行 `./Packaging/build.swift`。默认输出到 `build/`，支持指定输出目录。省略 `--dmg` 时仅生成应用。脚本打包当前 Mac 架构的菜单栏应用、Git 签名入口和签名服务，验证应用签名并加载设备信任证书。本地构建使用 ad hoc 签名，尚未经过 Apple 公证。

设备信任证书来自 [Yubico Secure Domain](https://developers.yubico.com/Secure_Domain/Introduction.html)。

## 许可证

项目代码采用 [MIT 许可证](LICENSE)。应用链接的 YubiKit 和 SwiftLog 使用各自的 Apache 2.0 许可证。打包脚本将相应许可证和通知放在应用的 `Contents/Resources/Licenses/` 目录。

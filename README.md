# YubiKeyCodeSign

macOS 菜单栏 Git SSH 签名工具。插入配对的 YubiKey 并输入一次 PIV PIN 后，Git 可以用 9E 的 Ed25519 密钥签名。钥匙未就绪或 Git 请求另一把密钥时，签名入口调用 1Password 的 `op-ssh-sign`。

一次授权在锁屏后仍有效。授权期间，有权访问本机签名 socket 的进程可以请求 Git 签名。选择“锁定签名”或拔出钥匙可以结束授权。

## 安装与使用

1. 打开匹配 Mac 芯片的 `YubiKeyCodeSign-版本-架构.dmg`。如果正在试用旧版，先在它的钥匙菜单中点“退出”。把映像中的 **YubiKeyCodeSign** 拖到旁边的 **Applications（应用程序）**，弹出映像，再从“应用程序”打开软件。它运行在菜单栏。
2. 初次使用时选“配对此钥匙…”，核对序列号和 9E 公钥指纹。已配对的用户直接输入本次启动所需的 PIV PIN。菜单显示“YubiKey 可签名”后，本次插入已获授权。
3. 选“复制 Git 配置命令”，检查后在终端执行。该命令将 `gpg.ssh.program` 指向当前应用内的签名入口。已有的 `user.signingkey` 决定每次提交使用哪把公钥。首次配置 SSH 签名时，可在测试仓库运行下列命令，公钥文件填写为你实际使用的 9E 公钥。
4. 希望登录后自动运行时，从安装好的应用菜单选择“登录时启动”。若试用版已启用登录项，可在退出旧版前关闭，再从新版开启。菜单中的“锁定签名”可以提前结束授权。

```sh
git config --local gpg.format ssh
git config --local user.signingkey /path/to/signing-key.pub
git commit -S
```

若要默认签名，可在该仓库设置 `git config --local commit.gpgsign true`。验签步骤见下文。

从试用版迁移时，Git 配置中的 Helper 绝对路径也要更新。如果某个仓库单独指定过试用版，该设置优先于全局设置。在那个仓库里运行以下命令，即可切换到“应用程序”里的版本。

```sh
git config --local gpg.ssh.program /Applications/YubiKeyCodeSign.app/Contents/MacOS/git-ssh-sign
```

若 9E 中使用的是临时测试公钥，可在专用测试仓库为单次 Git 调用设置 `-c user.signingkey=<临时公钥文件>`，验签时用对应的 `gpg.ssh.allowedSignersFile`。正式使用同一身份时，由本人将现有密钥导入 9E、设置策略，并在菜单中重新配对。

如需恢复原来的全局签名入口，可在终端执行下列命令。

```sh
git config --global gpg.ssh.program /Applications/1Password.app/Contents/MacOS/op-ssh-sign
```

## 查一笔签名为什么去了 1Password

在已经配置本 Helper 的仓库目录运行以下命令。

```sh
helper="$(git config --get gpg.ssh.program)"
"$helper" --diagnose
"$helper" --recent
```

`--diagnose` 只读检查当前仓库的 Git 设置、请求的公钥和已解锁的 9E 公钥。两把公钥匹配时，还会从当前进程查询签名 socket 提供的身份。这个检查无需 PIN，也不会打开 1Password。要排查 Coding Agent 的 socket 权限，请在发起提交的同一执行环境里运行。

`--recent` 和菜单中的“最近签名记录…”显示本机当前用户最近 20 条签名路由，最新在上。每条包含时间、YubiKey 签名结果或转交原因，以及可读取的公钥指纹。“转交 1Password”表示 Helper 已选择该签名程序，批准和取消由 1Password 处理。记录从使用 0.1.1 版 Helper 后开始，保存在当前用户的私有临时目录，系统清理临时文件时会清除。执行环境限制写入时，可用 `YKSIGN_TRACE=1` 在直接调用 Helper 时向标准错误输出同一条诊断。

如果 9E 中仍是临时测试密钥，可以在上述仓库仅为本次提交指定它。先在菜单中解锁，然后照常提交已暂存的改动。

```sh
pub="/private/tmp/io.ninzero.YubiKeyCodeSign.$(id -u)/active.pub"
git -c "user.signingkey=$pub" commit -S
"$helper" --recent
```

测试公钥所签提交可用临时信任文件验签。以下命令按当前仓库的 `user.email` 指定签名人。

```sh
allowed="$(mktemp)"
printf '%s namespaces="git" %s\n' "$(git config --get user.email)" "$(cat "$pub")" > "$allowed"
git -c "gpg.ssh.allowedSignersFile=$allowed" verify-commit HEAD
```

## 运行条件

- 带 Secure Enclave 的 Mac，macOS 13 或更新版本。此前的真机测试使用 macOS 15.8.3 和固件为 5.8.0 的 YubiKey 5C Nano。
- 允许 USB 智能卡访问的 YubiKey，支持 SCP11b，9E 使用普通 Ed25519，策略为 PIN Once、Touch Never。卡内生成和导入的密钥均可配对。
- 签名服务使用 Yubico Swift SDK 和 macOS 系统框架，安装包包含所需的 Swift 代码。要使用回退签名，请保留 `/Applications/1Password.app`。
- 运行 Git 的 Coding Agent 需要获准访问当前用户的本地签名 socket。本机实测中，默认命令沙箱拒绝了该连接，经授权的执行环境完成了签名。
- 多把 YubiKey 同时连接且 USB 信息无法对应到配对序列号时，菜单会提示只保留目标钥匙。

## 授权与回退

菜单栏界面和智能卡操作在不同进程。签名服务验证固定的 Yubico 信任根、安全域设备证书链、SCP11b 通道、配对序列号及 9E 公钥，并为本次连接创建 Secure Enclave 临时密钥。菜单栏使用其公钥加密 PIN，清空并关闭输入窗口后，经控制管道传送密文。后台仅在验证 PIN 时解密，授权期间保留密文与临时密钥引用。输入控件、系统加密 API 及 Yubico SDK 验证调用会短暂使用明文，Swift 和这些框架无法保证逐份擦除所有内部副本。

睡眠导致读卡器复位时，服务在同一 USB 实例上重新认证设备，先尝试签名。遇到卡片要求重新授权时，它核对已认证的 9E 元数据，再向该通道提交一次解密后的 PIN。PIN 错误后转为等待手动授权。收到拔出或实例更换通知、退出应用或签名服务重启，都会结束原授权。物理拔插完全被系统漏报且 USB 实例未变时，软件可能继续沿用原授权。

专用 socket 仅接受配对公钥和 `git` 命名空间的 SSHSIG 请求。签名期间，拥有此接口访问权的本机进程可请求 Git 签名。验签由系统 `ssh-keygen` 完成。回退需要 1Password 按原有规则批准。两边均不可用时，Git 提交失败。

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

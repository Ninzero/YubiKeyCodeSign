# YubiKeyCodeSign

macOS 菜单栏 Git 签名和 SSH 登录工具。在一把 YubiKey 上，**Git 签名和 SSH 登录各自可以绑定一个 PIV 槽位**。可以只用一项，也可以让两项使用不同的槽位或共用同一把密钥。两项接管默认都关闭。

应用遵循每把密钥实际的 PIN 和触摸策略。接管期间，默认允许本机进程请求 Git 签名，可开启[应用白名单](#git-签名应用白名单)限制来源。SSH 登录默认仅接管白名单中的主机，也可选择[接管全部主机](#服务器白名单和-openssh-配置)。使用 PIN Never、Touch Never 的密钥时，钥匙无需本人在场即可签名。开启接管后，默认允许已就绪的密钥在[锁屏期间](#pin触摸与锁屏)继续用于 Git 签名和 SSH 登录。

## 安装与使用

1. 打开匹配 Mac 芯片的 `YubiKeyCodeSign-版本-架构.dmg`。如果正在试用旧版，先在它的钥匙菜单中点“退出”。把映像中的 **YubiKeyCodeSign** 拖到旁边的 **Applications（应用程序）**，弹出映像，再从“应用程序”打开软件。它运行在菜单栏。
2. 解锁 Mac 并插入 YubiKey。应用自动检查新设备的 PIV 槽位。选择“配对此钥匙…”，核对完整序列号和设备证书指纹，点击“配对”。设备上还没有密钥也可以配对。
3. 在自动打开的“管理密钥绑定”窗口中，为需要的功能选择槽位，核对完整的公钥指纹、算法、PIN 策略和触摸策略，点击“确认绑定”。也可以先关闭窗口，以后从首页选择“管理密钥绑定…”。
4. **使用 SSH 登录**时，点按“SSH 登录”，开启“用 YubiKey 处理 SSH 登录”。点按“登录密钥”，按“首次设置”中的步骤登记公钥、选择接管范围并复制 SSH 配置行。
5. **使用 Git 签名**时，点按“Git 签名”，开启“用 YubiKey 处理 Git 签名”。点按“签名密钥 → 复制签名公钥”取得公钥，在仓库中配置 SSH 签名并运行 `git commit -S`。是否默认签名仍由 `commit.gpgSign` 或 `tag.gpgSign` 决定。

点按菜单栏的钥匙图标，每次都从首页开始。首页顶部显示设备型号，下方的“Serial Number”显示完整序列号。右侧的“已连接”表示已识别配对设备。菜单栏和首页的**实心钥匙**表示本次连接的 PIN Once 授权有效，未授权或取消授权时显示**空心钥匙**。首页显示 Git 签名和 SSH 登录的状态，点进各自页面才能更改开关。“通用设置 → 登录时启动”可让菜单栏应用在登录后运行。

点按“Git 签名”“SSH 登录”或“通用设置”可在同一面板内翻页。点左上角的“返回”或按 Esc 逐级返回。在首页按 Esc、点按面板外部或再次点按钥匙可收起面板。

要对照终端或浏览器操作，可在 Git、SSH 或其详情页点右上角的**“弹出”**，将当前页移到独立窗口。Git 和 SSH 窗口可以同时保留，拖动边缘或角落就能分别调整大小。切换页面时窗口大小不变，退出应用前重新弹出也会沿用上次的大小。

再次打开首页不会改变窗口中的页面，点按已弹出的功能会将原窗口带到前台。密钥绑定、白名单编辑、PIN 输入和触摸提示继续使用独立窗口。

- 使用 PIN Once 密钥时，点**“输入 PIN”**可打开授权窗口，或将已有窗口带到前台。验证成功后，同一位置变为**“取消授权”**。点按后会清除本次 PIN 缓存，依赖该缓存的功能回到“待输入 PIN”，不会立即再次弹窗。已暂停的功能保持暂停，PIN Never 和 PIN Always 密钥不受影响。
- 在“SSH 登录”或“Git 签名”中选择**“临时暂停”**，仅暂停本次连接中的这一项，保留本次 PIN 缓存。点**“恢复使用”**会重新检查该项密钥，已有授权仍有效时无需再次输入 PIN。
- SSH 登录和 Git 签名的**接管开关**决定以后连接时是否自动接管。取消授权、暂停接管、绑定或解绑都会保留开关设置。关闭最后一项使用 PIN Once 的接管时，应用会清除本次 PIN 缓存。

## 选择和更换密钥

应用会自动扫描新设备的 **9A、9C、9D、9E 和 82–95**（十六进制，共 24 个槽位）。管理密钥 9B 和证明密钥 F9 不在选择范围内。扫描只读取密钥元数据，无需 PIV PIN、触摸或试签名，也不要求槽位内有证书。应用不生成、移动或删除卡上密钥。

已配对的钥匙再次插入时，应用只检查已开启功能的绑定。打开“管理密钥绑定…”或点击“重新扫描”可重新检查全部槽位。下拉列表显示槽位、算法、密钥来源、指纹摘要和策略。空槽位默认隐藏，可勾选“显示空槽位”。读取失败或不支持的密钥会标明原因，无法选用。卡内生成和外部导入的密钥均可使用，具体取决于设备和固件。

同一公钥出现在多个槽位时，窗口会列出其他副本的槽号。请分别核对策略，更宽松的副本也能代表同一身份。应用只会使用明确选定的槽位，不会在副本之间自动切换。

| PIV 密钥 | 复制的 SSH 公钥类型 | Git 签名和 SSH 登录支持的签名算法 |
| --- | --- | --- |
| Ed25519 | `ssh-ed25519` | `ssh-ed25519` |
| ECDSA P-256 | `ecdsa-sha2-nistp256` | ECDSA 与 SHA-256 |
| ECDSA P-384 | `ecdsa-sha2-nistp384` | ECDSA 与 SHA-384 |
| RSA 2048、3072、4096 位 | `ssh-rsa` | `rsa-sha2-256`、`rsa-sha2-512` |

RSA 仅接受 SHA-2 签名，拒绝旧式 SHA-1 请求。当前不支持 RSA 1024、X25519、ML-DSA、ML-KEM、生物识别策略 Match Once / Match Always，以及无法确认公钥或实际策略的槽位。应用不会根据槽位编号猜测策略。

如需从命令行只读检查槽位，请只连接一把钥匙，运行 `/Applications/YubiKeyCodeSign.app/Contents/MacOS/yksign-agent --inspect`。它会验证设备并输出包含设备型号、序列号、设备证书指纹和槽位信息的 JSON，不更改配对或绑定。

### 换绑、解绑与升级

- 绑定保存槽位号、公钥和两项策略。保存前会再次读取新选中的密钥。原槽位暂时无法读取时，可以保留原绑定，单独修改另一项。若两项共用同一把密钥，更换或撤销它可能同时影响两项功能。
- 读卡器暂时不可用时，可选择“SSH 登录 → 登录密钥 → 重新检查密钥”，或“Git 签名 → 签名密钥 → 重新检查密钥”。密钥或策略已变化时，需在“管理密钥绑定…”中重新选择并确认。应用不会自动信任同一槽位的新公钥。选择“解除绑定”并确认，只会移除该用途的绑定。
- 更换 Git 公钥后，请同步更新仓库签名和验签设置。更换 SSH 登录公钥后，请在服务器上登记新公钥，并重新确认接管范围和白名单。
- 应用一次只配对一把钥匙。确认替换设备会清除原设备的两项绑定。请在新设备上重新选择密钥。
- 升级时，应用会读取旧版的设备记录，将有效的 Ed25519 公钥按旧版策略 PIN Once、Touch Never 恢复为 Git 签名用 9E、SSH 登录用 9A。旧版单独保存的登录记录必须与设备记录匹配。使用前仍会核对槽位。配对或保存绑定时才写入新格式。

### PIN、触摸与锁屏

同一把钥匙上的槽位共用 [PIV PIN](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html)。每把密钥有各自的 [PIN 和触摸策略](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html)，两项要求同时生效。更改 SSH 接管范围或保存白名单也要用登录密钥签名。

“授权本次连接”窗口会列出使用本次 PIN 缓存的用途和槽位。点按各行的“公钥指纹”可查看和复制完整指纹，并核对算法、PIN 和触摸策略。确认设备序列号和授权范围后，输入 PIV PIN，点击“验证并授权”。

| 策略 | 何时需要操作 |
| --- | --- |
| PIN Never | 使用这把密钥时无需输入或验证 PIV PIN。 |
| PIN Once | 功能开启且密钥检查通过后，提示为本次连接输入一次 PIN。仅 Once 用途共享本次授权的加密缓存。取消或超时后可在首页选择“输入 PIN”。 |
| PIN Always | 每次签名都要输入 PIN。该次输入不会缓存，也不会使用 Once 的缓存。 |
| Touch Never | 无需触摸。 |
| Touch Always | 每次签名都要触摸。 |
| Touch Cached | 由钥匙决定是否需要触摸，通常可复用约 15 秒内的触摸。请按钥匙提示操作。 |

“Git 签名 → 锁屏时仍允许签名”和“SSH 登录 → 锁屏时仍允许登录”默认开启。升级时保留已保存的选择。即使共用同一把密钥，也可以分别关闭这两个开关。

关闭后，本应用在锁屏期间暂停对应功能，解锁后自动恢复。预检失败时，Git 仍可能使用原来的 SSH 签名程序，SSH 连接也可能使用原来的登录方式。

锁屏时不显示 PIN 或触摸提示。即使开启上述开关，也只能使用已就绪的 PIN Never 或已授权的 PIN Once 密钥。需要触摸时仍需触摸钥匙。**PIN Always 密钥在锁屏时无法签名或登录。** 锁屏不会清除本次 PIN Once 授权。选择“取消授权”、拔出钥匙、退出应用或签名服务重启都会结束本次授权。

在菜单栏应用中，新增、替换或解除涉及 PIN Never 的绑定、替换含此类绑定的设备，以及使用 PIN Never 登录密钥更改接管范围或保存白名单，都需要通过 Mac 身份验证。每次验证只用于对应的更改，设备或编辑会话失效后需重新操作。此检查只保护应用内的设置操作，不会为日常签名额外要求 Mac 身份验证，也无法阻止同一系统用户直接修改本地文件或通过其他软件使用钥匙。

## SSH 登录与 1Password 回退

使用系统 OpenSSH 的 `ssh`、`scp`、`sftp` 和通过 SSH 连接的 Git 远程仓库均可使用此功能。

### 准备钥匙和服务器

1. 已有可用密钥时，直接在“管理密钥绑定…”中为 SSH 登录选择它，核对并确认公钥指纹。请保留原有 1Password 登录方式或其他独立恢复途径。
2. 如果需要新建密钥，可使用 [Yubico PIV 命令](https://docs.yubico.com/software/yubikey/tools/ykman/PIV_Commands.html)。例如，先用 `ykman piv keys info 9a` 核对目标设备的 9A 槽。**仅在确认该槽位为空、设备支持 Ed25519 且决定新建时**，才运行 `ykman piv keys generate --algorithm ED25519 --pin-policy ONCE --touch-policy NEVER 9a -`。这会写入钥匙，可能覆盖原有密钥。请按自己的需求选择槽位和策略，生成后重新扫描并绑定。
3. 选择“SSH 登录 → 登录密钥 → 复制登录公钥”，将公钥作为**认证密钥**添加到目标账号，例如服务器的 `~/.ssh/authorized_keys` 或 Git 托管平台的 SSH 密钥设置。保留原来的公钥。先通过可信渠道核对服务器主机密钥，确保原有连接可用。

### 服务器白名单和 OpenSSH 配置

1. 解锁 Mac，开启“SSH 登录 → 用 YubiKey 处理 SSH 登录”，按提示完成授权。在“SSH 登录”或“登录密钥”中点按“管理指定主机”。
2. 选择接管范围，按登录密钥的策略完成签名。取消或保存失败时原设置继续生效。
   - **仅允许指定主机**默认开启。点按“添加主机…”或“编辑白名单…”，每行填写一个平时传给 `ssh` 的域名或 SSH 别名，点按“保存”。最多 16 个，精确匹配，不支持通配符。只登记已接受登录公钥的主机。名单为空时不接管任何主机。
   - 选用**全部主机**时，关闭“仅允许指定主机”，首次切换时确认“接管全部主机”。无需添加任何主机。已有名单会保留，仍可编辑，重新开启限制后生效。要让所有主机都沿用原配置，请关闭上一级的 SSH 登录接管开关。
3. 首次使用时，将应用安装到 `/Applications/YubiKeyCodeSign.app`，选择“SSH 登录 → 登录密钥 → 复制 SSH 配置行”。手动将以下一行放在 `~/.ssh/config` 开头，保留原有的 `Host`、`IdentityAgent` 和 `IdentityFile` 等设置。如果以前直接粘贴了 `Match originalhost … exec` 片段，用这一行替换旧片段，包含末尾的 `Match all`。

```sshconfig
Include "~/Library/Application Support/YubiKeyCodeSign/ssh-login.conf"
```

**接管全部主机前**，请确认常用服务器能用这把公钥登录。接管时 SSH 可能向不同服务器提供同一把公钥，原先依赖 1Password、密码或交互式 MFA 的连接可能失败。可在“SSH 登录”中临时暂停接管，再发起新连接。

例如，平时执行 `ssh -T git@github.com`，即使原配置将 `HostName` 改为 `ssh.github.com` 且端口为 443，白名单里也只需填写以下一行。

```text
github.com
```

应用只在保存名单或切换接管范围时写入自己的 `ssh-login.conf`，不会改写 `~/.ssh/config`、全局 `SSH_AUTH_SOCK`、`known_hosts` 或 1Password 设置。[OpenSSH](https://man.openbsd.org/ssh_config.5#Match) 优先采用最先匹配的 `IdentityAgent`。新连接先由 `Match originalhost` 匹配指定别名或全部主机，再运行 `yksign-agent --login-ready` 检查对应的 socket、`login.pub` 和服务列出的登录公钥。探测不会签名、提交 PIN 或占用读卡器。

**升级后，已验签的域名白名单仍按原范围生效。** 带服务器指纹的旧名单只会预填主机名，需核对后重新保存。更换登录公钥时，如果服务还保有原公钥且能验证旧名单，也会预填主机名，无法验证时需重新填写。新公钥不会继承旧公钥的“全部主机”授权。已设置 Include 的用户无需重新编辑 SSH 配置。

**从使用 `BatchMode yes` 的版本升级时**，打开“SSH 登录 → 管理指定主机 → 编辑白名单…”，核对后点一次“保存”即可更新配置，无需重新添加主机。

首次连接新主机时，请在交互式终端中运行 `ssh`。OpenSSH 默认会询问是否信任服务器。通过可信渠道核对服务器指纹，确认一致后再输入 `yes`，由 OpenSSH 将主机密钥写入 `known_hosts`。应用会保留你设置的 `BatchMode` 和 `StrictHostKeyChecking`。如果禁止交互或要求预先信任主机，请先按自己的 SSH 策略登记主机密钥。

| 建立新连接时的状态 | 认证方式 |
| --- | --- |
| 别名已登记或已选择全部主机，且登录密钥通过预检 | 选择对应的 agent 和 `login.pub`，关闭 agent 转发，通过 `PreferredAuthentications publickey` 只尝试公钥认证。应用仍可提示输入 PIN 或触摸 |
| 开启限制但名单为空或别名未登记、配置待确认或无法验证、没插钥匙、未完成 Once 授权、暂停或关闭接管、应用退出或探测失败 | 沿用该主机原有设置，包括 1Password 的授权提示和原有密钥文件 |
| OpenSSH 拒绝服务器的主机密钥 | 连接终止。请按原有 SSH 信任策略核实服务器身份 |

原配置中已有的 `IdentityFile` 会累加，命令行参数也可能覆盖配置。用以下只读命令对比开启和关闭接管时的实际选择，将主机名替换为自己的别名。

```sh
ssh -G -T github.com | grep -E '^(hostname|port|identityagent|identityfile|identitiesonly|preferredauthentications|batchmode|stricthostkeychecking|forwardagent) '
```

回退发生在**建立连接前**。探测完成后取消授权、触摸超时、拔出设备、读卡器繁忙、服务器拒绝公钥或要求交互式 MFA 时，本次登录可能失败。应用不会在同一连接中切换到 1Password。可关闭 SSH 接管再建立新连接。移除 Include 即可撤销配置。已建立的连接及其复用会话不会因拔出钥匙而断开。

### SSH 登录授权范围

- 切换接管范围或编辑白名单要求登录密钥已就绪且 Mac 处于解锁状态。拔出设备、暂停 SSH 接管、取消登录密钥依赖的 PIN Once 授权、锁屏或重新检查登录密钥后，编辑窗口关闭，之前的编辑授权失效。即使允许锁屏登录，锁屏时也不能修改范围或名单。
- 服务用登录密钥签署带专用标识的摘要，覆盖接管范围和完整名单。加载时验证签名和生成的配置。RSA 登录密钥固定使用 `rsa-sha2-512` 签署白名单。该签名保护应用接受的范围和名单，无法阻止同一系统用户自行改写 SSH 配置、删除文件或恢复同一密钥签过的旧版本。OpenSSH 会独立读取 Include，请像保护 `~/.ssh/config` 一样保护该文件。
- 登录 socket 仅接受与当前连接绑定的 SSH 用户认证请求。需要支持 [OpenSSH 会话绑定](https://www.openssh.org/agent-restrict.html) 的客户端。支持普通公钥认证和 hostbound 认证，服务器主机密钥支持 Ed25519、ECDSA NIST P-256/384/521、使用 SHA-2 签名的 RSA 2048/3072/4096。当前不支持主机证书或 agent 转发。
- 两种范围下，服务都只为通过预检的系统 `/usr/bin/ssh` 进程开放一次 agent 连接。它通过本地 socket 获取进程身份，核对发起探测的 SSH 进程和实际访问 agent 的进程。探测授权在 60 秒后失效。直接连接 socket 或在其他进程中复用探测结果无法请求签名。其他 SSH 实现或无法确认进程身份时沿用原配置。
- 开启限制时，域名白名单决定哪些 SSH 别名使用已绑定的登录密钥。[服务器身份校验](https://man.openbsd.org/ssh_config.5#StrictHostKeyChecking) 由 OpenSSH 和原有的 `known_hosts` 负责。应用不再固定服务器指纹。别名可以通过 `HostName` 等选项指向其他目的地，拥有本机账户权限的进程也能使用自己的 SSH 配置。请保护 SSH 配置及其信任设置。
- “锁屏时仍允许登录”只控制本应用，不控制 1Password 的授权行为。
- “SSH 登录 → 查看签名记录”显示最近 20 条记录，包括签名时间、结果和远程用户名。指定主机模式显示 SSH 别名。全部主机模式下，OpenSSH 会话绑定不提供别名，授权提示和记录会显示本次会话的服务器主机密钥指纹。重新检查登录密钥或结束授权后仍可查看。签名成功后，服务器仍需决定是否准许登录。
- 展开“已签名”或“签名失败”记录，可查看当时请求的公钥指纹，点按即可复制完整指纹。更换登录密钥后，已有记录的指纹保持不变。旧版记录不补填指纹。
- “未接管”表示登录服务拒绝了预检，后续由 OpenSSH 按原配置处理。预检时还没有会话绑定，只能记录已匹配的别名或“全部主机”。预检也可能来自配置查询。主机不在接管范围内、服务已停止等没有向登录服务发出请求的情况不产生记录。

## Git 配置如何接管和恢复

Git 接管要求应用安装在 `/Applications/YubiKeyCodeSign.app`。开启接管且已绑定的签名密钥就绪时，服务核对签名入口的路径，向全局 Git 配置加入一条指向应用内 `Contents/Resources/git-signing.inc` 的 `include.path`。该文件直接设置 `gpg.ssh.program`。因此 `git status` 等普通操作无需读取应用的私有目录。沙盒内实际签名仍需能够执行签名程序并访问签名服务。

关闭或暂停 Git 接管、解除 Git 绑定、取消签名密钥依赖的 PIN Once 授权、拔出钥匙或正常退出时，服务停止 Git 签名接口，移除自己添加的引用。用户手动添加的引用会保留。移走应用后，Git 会跳过缺失的包含文件。升级时，服务会清理旧版残留的 `git-session.config`。

`gpg.format` 和 `user.signingkey` 始终由 Git 按原有优先级读取。OpenPGP 和 X.509 仓库继续使用各自的签名程序。要在某个仓库使用 YubiKey，可以按下面的示例配置，并将路径换成自己保存的 Git 签名公钥文件。

```sh
git config --local gpg.format ssh
git config --local user.signingkey ~/.ssh/yubikey-git.pub
```

也可以使用 Git 支持的内联公钥，或由 `gpg.ssh.defaultKeyCommand` 动态选钥。仓库或 worktree 单独指定的 `gpg.ssh.program` 优先于应用的全局配置片段。

### Git 签名应用白名单

1. 打开“Git 签名 → 管理指定应用”，点“添加应用…”或“编辑白名单…”。在编辑窗口里点“添加应用…”选择 Git 客户端、编辑器或终端，也可以点应用右侧的减号移除它。点“保存”一次应用所有更改，点“取消”保留原名单。编辑名单不需要插入钥匙。
2. 在“指定应用”页顶部开启“仅允许指定应用”。未列入名单、无法确认来源或代码签名不匹配时，本次请求沿用原 SSH 签名程序。**开启限制但名单为空时，所有请求都转交原程序。** 关闭限制会保留名单，仍可编辑。上一层的“管理指定应用”会显示“全部应用”、允许的应用数量或“全部转交”。
3. 用常用应用发起一次签名，在“Git 签名 → 查看签名记录”核对来源和结果。只有开启限制且请求通过公钥匹配、进入应用检查时，记录才可能包含来源应用名称。

服务从签名入口沿父进程查找运行中的应用，核对其 macOS 代码签名。Xcode 自带的 Git 工具本身不会被识别为 Xcode。通过预检的签名入口只有一次机会让其启动的系统 `ssh-keygen` 连接签名服务，授权在 60 秒后过期。更改生效中的限制会撤销待用授权并断开现有 Git 签名连接。使用临时签名（ad hoc）的应用更新后可能需要移除再添加。

**允许终端或编辑器也可能放行其中运行的脚本、扩展和自动化工具。** 后台服务、进程脱离或沙盒限制可能导致来源无法确认。应用白名单只控制本工具何时接管 Git SSH 签名，不改变 Git 选钥、验签或 SSH 登录设置。

名单保存在 `~/Library/Application Support/YubiKeyCodeSign/git-apps.json`，权限为 `0600`。已有名单无法读取时，服务会限制所有来源并提示重新设置。首次使用或文件不存在时默认关闭限制。绑定免 PIN 的 Git 密钥后，在界面中添加应用或关闭限制需要通过 Mac 身份验证。拥有同一系统账户权限的进程仍可修改本地配置，请妥善保护配置文件。

### 签名前的预检和回退

**自动回退只发生在尝试硬件签名之前。** Git 调用应用的签名入口 `git-ssh-sign`（Helper）时，Helper 先比较 Git 请求的公钥与当前接管的公钥，再查询签名服务是否列出了这把密钥。启用白名单时，服务同步检查来源应用。预检不占用读卡器。

| 情况 | 本次操作 |
| --- | --- |
| 接管已撤下 | Git 沿用自己的签名配置。 |
| 已开启应用限制，来源未获允许或无法确认 | Helper 原样转交给原 SSH 签名程序，不发起 YubiKey 签名。 |
| 请求参数不支持、公钥不匹配或无法读取、签名服务不可达或未列出该公钥、输入文件无法打开或目标 `.sig` 已存在 | Helper 将 Git 的原始参数交给原 SSH 签名程序。能否签成由该程序及其可用密钥决定。 |
| 预检通过，开始尝试硬件签名 | 按密钥策略授权。取消、PIN 错误、触摸超时、读卡器繁忙、拔出钥匙或签名输出失败都会使本次签名失败，不会改用其他程序重签。 |

如果菜单进程或服务单独中断，另一方会尝试清理。突然断电或全局 Git 配置被锁定时，引用可能暂时保留。若服务已退出，下次通过该入口签名时，签名程序会检查服务实例锁，清理失效的接管并提示重新提交。

### 从旧版迁移

旧版菜单复制的命令会直接设置 `gpg.ssh.program`，旧程序没有保存被覆盖的值。先在常用仓库运行以下命令，查看设置及其来源。

```sh
git config --show-origin --get-all gpg.ssh.program
git config --show-origin --get gpg.format
git config --show-origin --get user.signingkey
```

如果全局设置直接指向旧版 `git-ssh-sign`，先将这项恢复为你原来的 SSH 程序，再开启接管。原来使用 Git 默认 SSH 程序的用户可以只删除与旧路径匹配的那一项。下面的路径要替换为上一步显示的实际值。

```sh
git config --global --fixed-value --unset-all gpg.ssh.program '/旧安装路径/YubiKeyCodeSign.app/Contents/MacOS/git-ssh-sign'
```

若原来使用 1Password，可将该项设回 `/Applications/1Password.app/Contents/MacOS/op-ssh-sign`。以前为测试修改过仓库的格式、密钥或签名程序时，也请按实际用途恢复。仍直接配置旧式入口时，Helper 会在需要转交时选择 1Password。

## 查看本次签名会使用什么

在实际提交的仓库和执行环境中运行以下命令。

```sh
helper=/Applications/YubiKeyCodeSign.app/Contents/MacOS/git-ssh-sign
"$helper" --diagnose
"$helper" --recent
```

`--diagnose` 只读检查 Git 的设置、公钥和签名 socket，不发起签名。开启应用限制后，预检对应运行命令的当前应用。在终端执行时，结果可能与图形客户端不同。实际签名时仍要核对钥匙和授权。动态选钥时，需等 Git 发出实际请求才能确定使用的公钥。

`--recent` 与面板中的“Git 签名 → 查看签名记录”显示当前用户最近 20 条 Helper 记录，最新在上。转交记录表示 Helper 已选择原 SSH 程序。接管撤下后直接走原程序的提交，不经过 Helper。执行环境限制写入时，可用 `YKSIGN_TRACE=1` 在直接调用 Helper 时查看标准错误输出。

Git 和 SSH 签名记录分别保存在 `~/Library/Application Support/YubiKeyCodeSign/` 下的 `git-history.json` 和 `ssh-history.json`，各保留最近 20 条。目录权限为 `0700`，记录文件权限为 `0600`。关闭接管、拔出钥匙或退出应用后，记录仍会保留。更新或重新安装时请保留这个目录。

新版应用启动、Helper 记录 Git 签名或查看 Git 记录时，会自动合并旧版临时目录中的 `routes.json`，成功写入后才移除旧文件。旧版 SSH 记录只在内存中，无法从磁盘恢复。

Git 和 SSH 面板按日期分组，时间跟随 macOS 的 12 或 24 小时制。24 小时制的小时数始终显示两位。点开记录可查看完整时间和详情。Git 请求的公钥与 YubiKey 公钥相同时只显示一份指纹，不同时分别显示。点击任一指纹即可复制完整内容。

要用 Git 验证 SSH 签名，请将已绑定的 Git 签名公钥和签名身份加入仓库信任的 `gpg.ssh.allowedSignersFile`，再运行 `git verify-commit HEAD`。在专用测试仓库，也可用临时信任文件核对刚签的提交。请在菜单显示 Git 签名“已接管”时运行以下命令。

```sh
pub="/private/tmp/io.ninzero.YubiKeyCodeSign.$(id -u)/active.pub"
allowed="$(mktemp)"
printf '%s namespaces="git" %s\n' "$(git config --get user.email)" "$(cat "$pub")" > "$allowed"
git -c "gpg.ssh.allowedSignersFile=$allowed" verify-commit HEAD
```

## 运行条件

- macOS 13 或更新版本。需要输入 PIV PIN 的密钥还要求 Mac 配备 Secure Enclave。旧版的真机测试使用 macOS 15.8.3 和固件为 5.8.0 的 YubiKey 5C Nano。
- 允许 USB 智能卡访问、支持 SCP11b 且能读取 PIV 槽位元数据的 YubiKey。应用支持的密钥和策略见上文。
- 签名服务使用 Yubico Swift SDK 和 macOS 系统框架，安装包包含所需的 Swift 代码。原签名程序及其密钥需在使用回退的执行环境中可用。
- 运行 Git 的 Coding Agent 需要获准访问当前用户的本地签名 socket。本机实测中，默认命令沙箱拒绝了该连接，经授权的执行环境完成了签名。
- 多把 YubiKey 同时连接且 USB 信息无法对应到配对序列号时，菜单会提示只保留目标钥匙。

## 授权与安全边界

菜单栏界面和智能卡操作在不同进程。签名服务以固定的 Yubico 信任根验证安全域设备证书链，建立 SCP11b 通道，核对配对的设备证书指纹和序列号。每次签名前，服务重新读取本次所用槽位的公钥及策略，签名后在本机验签。Git 专用的 `agent.sock` 仅接受已绑定的 Git 公钥和 `git` 命名空间的 SSHSIG 签名请求。与 SSH 登录共用密钥时，两项用途仍分别检查请求格式和授权。Git 的 SSH 验签命令由系统 `ssh-keygen` 执行。

每次提示输入 PIN 时，服务创建 Secure Enclave 临时密钥。菜单栏使用其公钥加密 PIN，清空并关闭输入窗口后，经控制管道传送密文。后台仅在验证 PIN 时解密。只有 Once 授权会跨请求保留密文与临时密钥引用。输入控件、系统加密 API 及 Yubico SDK 验证调用会短暂使用明文，Swift 和这些框架无法保证逐份擦除所有内部副本。

每次释放读卡器时，服务通过 CryptoTokenKit 的敏感模式复位卡片。因此 PIN Once 密钥在新会话签名前仍需验证 PIN。仅当剩余尝试次数至少为两次时，服务才会自动提交一次缓存的 PIN。仅剩一次时需手动输入。PIN 错误或剩余次数不足会清除共享的 Once 缓存。服务不会因签名失败或触摸超时自动重试 PIN。

等待输入 PIN 或列出公钥时不占用读卡器。需要用户操作的请求依次提示，PIN 输入窗口最多等待 60 秒。申请读卡器的等待上限为 3 秒，包含排队时间。签名期间等待触摸会占用读卡器，超时由钥匙控制。取消时卡上操作可能已在进行，服务会丢弃迟到的结果。后台监听 USB 实例变化，物理拔插完全被系统漏报且 USB 实例未变时，软件可能继续沿用原授权。

## 从源码构建

构建需要支持 Swift 6.2 或更新版本的 Xcode 工具链，以及用于检出应用图标的 Git LFS。单元测试使用完整版 Xcode 随附的 XCTest。安装并打开 Xcode 完成首次设置后，如果当前终端仍指向 Command Line Tools，可以运行 `export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer`，再用 `xcrun --find xctest` 确认路径。

安装 Git LFS 后，在克隆的仓库中运行以下命令。

```sh
git lfs install --local
git lfs pull
swift test --disable-automatic-resolution
./build.sh --dmg
```

SwiftPM 按 `Package.resolved` 下载依赖。测试使用模拟读卡器、临时 SSH 密钥和独立的 agent，覆盖槽位选择与共享、配对记录迁移、签名与验签、预检与回退、设备选择、授权提示和 PIN 密文传递。不同固件和密钥策略的实际交互、锁屏唤醒和物理拔插需要在目标 Mac 上用实体钥匙验收。

可选的 OpenSSH 集成测试使用 Node.js 和 `ssh2` 模块。运行 `swift test` 时将 `YKSIGN_TEST_NODE` 设为 Node 可执行文件的绝对路径，`NODE_PATH` 设为包含 `ssh2` 的模块目录。测试使用 `ProxyCommand` 管道和临时密钥验证登录与备用 agent 回退，不监听网络端口。

构建入口运行 Swift 打包脚本，也可直接运行 `./Packaging/build.swift`。默认输出到 `build/`，支持指定输出目录。省略 `--dmg` 时仅生成应用。脚本打包当前 Mac 架构的菜单栏应用、Git 签名入口和签名服务，验证应用签名并加载设备信任证书。本地构建使用 ad hoc 签名，尚未经过 Apple 公证。

设备信任证书来自 [Yubico Secure Domain](https://developers.yubico.com/Secure_Domain/Introduction.html)。

## 许可证

项目代码采用 [MIT 许可证](LICENSE)。应用链接的 YubiKit 和 SwiftLog 使用各自的 Apache 2.0 许可证。打包脚本将相应许可证和通知放在应用的 `Contents/Resources/Licenses/` 目录。

ARK-PS Alpha 0.3.0-alpha.1 — Windows 测试版说明（P4 交付）
==========================================================

这是什么
--------
ARK-PS 是一个完全本地运行的 Windows 加密归档工具，界面类似传统压缩软件。
它把文件装入一个 .arkps 归档，归档内容使用分块压缩、认证加密、随机碎片标识、
物理乱序存储和加密索引保护；打开或提取需要密码。本版本是 P4 产品加固后的
Windows 测试版，用于功能、性能与离线验证，不是正式生产版本。

运行要求
--------
- Windows 10/11 64 位。
- Microsoft Edge WebView2 Runtime。
- Windows 11 和较新的 Windows 10 通常已自带 WebView2。
- 本便携包在 runtime\ 子目录附带微软官方签名的 Evergreen Standalone 离线安装器；
  若目标机器没有 WebView2，可先离线运行：
      runtime\MicrosoftEdgeWebView2RuntimeInstallerX64.exe /silent /install
  安装器来自微软官方下载地址，未修改，SHA-256 见 SHA256SUMS.txt。
- 若目标机器完全没有 WebView2 且不允许安装运行时，本程序无法启动；不要把本包
  宣传为“任意 Windows 解压即用”。

快速开始
--------
1. 双击 arkps-desktop.exe。
2. 点“新建归档”，选择要加入的文件/文件夹，设置输出路径和密码。
3. 打开已有归档：点“打开归档”，选择 .arkps 文件，输入密码。
4. 可直接从 Windows 资源管理器把文件/文件夹拖入窗口添加；也可把归档内条目
   拖到桌面或资源管理器目录完成提取。
5. 选中文件后可提取、删除、替换、重命名、移动、复制、查看历史。
6. 修改密码只影响“当前这个归档文件”。此前复制出去的旧归档仍可用旧密码打开；
   已泄露的数据密钥不会因为改密码而失效。

P4 已验证的能力
---------------
- 空闲 GUI 进程树 13 分钟采样 48.2–144.8 MiB Working Set（稳定平台 143–145，
  Private 约 97 MiB），低于 250 MiB 目标。
- 资源管理器双向拖拽：单文件/多文件/文件夹入站，单文件/多文件/512 MiB 出站，
  使用真实 Windows 资源管理器完成。
- 100,000 个 16 B 小文件、100 个目录的归档可打开并显示；虚拟列表只渲染可见行。
- 100% / 125% / 150% / 175% / 200% 设备缩放模拟下主界面、文件列表、密码弹窗、
  右键菜单可用（模拟方式见 P4-DPI-VALIDATION.md，不等同于真实多显示器矩阵）。
- 前端无 fetch/XHR/WebSocket，Rust 依赖树无 HTTP 客户端，CSP 仅允许本地 IPC。
- 附带 WebView2 官方离线运行时安装器，安装包不再依赖联网下载运行时。

重要限制
--------
- 这是 Alpha 测试构建，未做第三方密码学审计，未签名，Windows 可能提示
  SmartScreen 警告。
- 修改密码不会让历史副本、旧备份或已泄露的 DEK 失效。
- “整理”会删除该归档中不再需要的历史版本；执行后无法从新归档恢复这些历史。
  整理不保证 SSD、文件系统快照或外部备份中的旧数据被物理擦除。
- 删除文件只改变归档当前状态，不立即释放磁盘空间；需要“整理”回收。
- 未实现资源管理器右键菜单、虚拟磁盘挂载、自动更新、云同步、账号功能。
- 程序不连接远程服务器；只使用本机 WebView2 的本地 IPC。
- 本版本不提供 HTML/PDF/Office 内嵌预览。
- 未做真实物理断电测试；整体归档回滚仍是已知限制。
- 冷缓存测试未取得可复现的系统级缓存清理证据，结论见 P4-COLD-CACHE-REPORT.md。

文件
----
arkps-desktop.exe   图形界面
arkps.exe           命令行工具（脚本/自动化用）
arkps-recovery.exe  独立恢复/检查工具
runtime\            微软官方 WebView2 Evergreen Standalone 离线安装器
README.txt          本文件
SECURITY-AND-LIMITATIONS.txt  安全边界与已知限制
THIRD-PARTY-NOTICES.txt       第三方组件说明
SHA256SUMS.txt      文件校验值

命令行示例
----------
arkps.exe --help
arkps.exe create --output demo.arkps --password-stdin D:\data
arkps.exe list demo.arkps
arkps.exe verify demo.arkps
arkps-recovery.exe inspect demo.arkps

密码不要写在命令行参数里；使用 --password-stdin、--password-file 或交互输入。

卸载
----
安装版可在“设置 > 应用”中卸载，或运行安装目录下的 uninstall.exe。
卸载不会删除你自己的 .arkps 归档。若启用了文件关联，卸载会移除本程序写入的
HKCU 关联项。卸载不会卸载系统共享的 WebView2 Runtime。

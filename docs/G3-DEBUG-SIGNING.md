# G3 Debug 固定 APK 签名（仅配置一次）

保持 applicationId `io.github.doa2011.g3debug`，版本号递增。签名证书必须与设备已安装版本一致才能覆盖安装。过去 GitHub 托管 Runner 的临时 Debug 密钥不能用于稳定覆盖升级；首次改用固定密钥可能仍需卸载旧版一次。

在自己的 Windows PowerShell（JDK 17 的 keytool 已加入 PATH）运行：

```powershell
keytool -genkeypair -keystore g3-debug-signing.p12 -storetype PKCS12 -alias g3-debug -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=G3 Debug"
[Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path ".\g3-debug-signing.p12").Path)) | Set-Clipboard
```

在本仓库 Settings → Secrets and variables → Actions → New repository secret：
- G3_DEBUG_KEYSTORE_BASE64：粘贴剪贴板中的 Base64。
- G3_DEBUG_KEYSTORE_PASSWORD：输入刚才为 PKCS12 设置的密码。

清空剪贴板，安全备份密钥和密码，不要提交进 Git 或聊天。以后使用同一密钥，不要重新生成。已有固定签名密钥且能转换成上述 PKCS12/alias 的，可沿用原证书。

重新运行 feature/g3-debug-standalone 分支的 Android debug APK CI。只有密钥配置并签名验证成功后，才提供 g3-debug-persistent-signed-apk。临时测试 APK 不保证可覆盖安装。签名步骤仅在本仓库指定分支的非 PR CI 中启用；签名密钥仅放在 Secrets，临时文件构建后删除。注意：能修改受信任分支工作流的人有机会接触仓库 Secrets，需保护分支和写权限。

记住密码：默认关闭，开启后使用 Android Keystore AES-GCM 加密保存，绑定设备地址及用户名。更改地址或用户名会清除记忆凭据。取消勾选会删除已保存密码和加密密钥。应用备份保持关闭。密码不会写入诊断日志。设备 HTTP Basic 认证仍仅适合可信局域网。

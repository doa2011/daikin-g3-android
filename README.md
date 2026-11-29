# Daikin G3 Android BLE provisioning and local migration assistant

Android application for the factory SENSOR3 G3 migration workflow.

## Development branch

`feature/android-all-in-one-migration`

- BLE provisioning: existing FF01/FF02 implementation retained.
- HTTPS compatibility server: Android foreground service, TCP 8443; persistent local self-signed certificate; upstream-compatible CA download, broker CA-info, broker login, device login and no-update check endpoints.
- MQTT TLS: compact MQTT 3.1.1 broker on TCP 8883; bounded five-topic gateway responder implementation.
- OTA: intentionally disabled until real-device validation, matching firmware selection and complete end-to-end checks.

## Network topology

The phone is the TLS service host; the OpenWrt router provides the virtual service address.

1. The Android app reads the phone's current Wi-Fi IPv4 address. The upstream-compatible self-signed certificate uses that **phone IP** as its IP SAN and includes all three upstream DNS names as DNS SANs.
2. OpenWrt adds a session-marked block to `/etc/hosts`, mapping only these names to the router LAN IP:
   - `newlifemulti.daikin-china.com.cn`
   - `newlifemulti-cdh.daikin-china.com.cn`
   - `newlifemulti-cdh-core.daikin-china.com.cn`
3. OpenWrt dnsmasq answers those names locally. DHCP configuration is not changed; the G3 must use the router's DNS resolver for these host overrides to apply.
4. Session-owned firewall redirects send router-LAN TCP 443 to phone TCP 8443 and TCP 8883 to phone TCP 18883. These redirects are **global for LAN clients addressing the router IP and those ports**, not restricted to G3. The three hosts entries scope the intended domain-based traffic; other DNS names are unchanged.
5. Cleanup removes only the session's marked hosts block and the two UCI firewall sections after verifying their owner marker. It does not restore or overwrite unrelated hosts/firewall edits and does not modify DHCP.

The phone IP in the certificate is intentionally different from the router IP in `/etc/hosts`. The HTTPS origin advertised to the device uses the primary upstream DNS name so TLS hostname validation matches the DNS SAN while the name resolves to the router and is forwarded to the phone.

## Build

GitHub Actions builds a debug APK. Artifact name: `g3-provision-debug-apk`.

## Upstream protocol reference

https://github.com/phicomm-io/iotcloud-community-firmware/tree/main/tools/daikin_g3_migrate

This project is experimental. A successful APK build does not prove router forwarding, TLS acceptance by the G3, five gateway acknowledgements, or OTA. Do not trigger firmware update until the app explicitly reports all required preconditions as verified.


## Bundled G3 firmware / 内置 G3 固件

The Android CI build downloads the exact upstream RC7 G3 ESP32 OTA raw application and verifies its SHA-256, byte length, ESP32 image header, G3 model marker and full-application variant before Gradle packages it into the APK assets.

- Upstream release: `v1.0.0-rc.7` (release candidate)
- Asset: `daikin_BRY88BBA15G.ota.bin.raw`
- Device: `BRY88BBA15G / SENSOR3_ESP32`
- Size: `1,288,544` bytes
- SHA-256: `b588e0d33bffe93be509441d39a949f4427a930245bd8b43b13dbb27cca9ecff`
- Factory OTA compatibility label: `V99.00.00` (temporary trigger label; not the installed community firmware version)

The app automatically copies the bundled image to its private files directory and verifies SHA-256 plus the upstream image markers before offering it. Manual firmware selection remains an advanced override. The ESP32 image is bundled; the optional G3 screen MCU application/resource files are not part of this first-stage ESP32 migration APK because the upstream migration guide installs the screen update separately after ESP32 migration.

For local builds, run `bash scripts/prepare_g3_firmware.sh` before `gradle :app:assembleDebug`. GitHub Actions performs this automatically.

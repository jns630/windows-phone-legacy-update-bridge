# Windows Phone Legacy Update Bridge

Local HTTP/HTTPS proxy for update testing old Windows Phone 8.0 / 8.1 devices on a trusted LAN. It is designed for owned Lumia / RM-series devices and narrowly routes Windows Phone update SOAP traffic while leaving account, package download, and ordinary Microsoft traffic alone.

## What It Intercepts

Only this HTTPS tunnel is decrypted:

```text
CONNECT fe2.update.microsoft.com:443
```

Inside that tunnel, decrypted SOAP requests such as `/v6/ClientWebService/client.asmx` and `/v6/UpdateRegulationService/UpdateRegulation.asmx` are forwarded to:

```text
http://wu.wp.waddlegameshq.tk
```

Plain HTTP traffic to `fe2.update.microsoft.com:80` is not redirected. Microsoft CDN/package traffic such as `download.windowsupdate.com` and `ds.download.windowsupdate.com` is not modified. Microsoft account endpoints such as `login.live.com`, `account.live.com`, `oauth.live.com`, and `devicecertificateservice.windowsphone.com` are raw CONNECT passthrough only.

This project does not capture credentials, bypass Microsoft account authentication, redirect all Microsoft traffic, or tamper with downloaded CAB/SPKG files.

## Install

```powershell
pip install cryptography
```

On Windows with multiple Python versions installed, prefer your modern 64-bit Python:

```powershell
py -3.13 -m pip install -r requirements.txt
```

If you are using an old Python such as 3.6, install from the included requirements file instead:

```powershell
pip install -r requirements.txt
```

On very old 32-bit Python installs, upgrade pip first or use a newer 64-bit Python so pip can download a wheel instead of trying to compile `cryptography`.

## Run

From this directory:

```powershell
python main.py
```

On this machine, use Python 3.13 explicitly:

```powershell
py -3.13 main.py
```

Or from the parent directory:

```powershell
python -m wp_update_bridge.main
```

Or:

```powershell
py -3.13 -m wp_update_bridge.main
```

The first run generates:

```text
fe2_root_ca_wp8.key
fe2_root_ca_wp8.pem
fe2_root_ca_wp8.cer
fe2_root_ca_wp8.p7b
fe2_root_ca_wp81_sha256.key
fe2_root_ca_wp81_sha256.pem
fe2_root_ca_wp81_sha256.cer
fe2_root_ca_wp81_sha256.p7b
fe2_update_bridge_dual_roots.p7b
fe2.update.microsoft.com_wp8.key
fe2.update.microsoft.com_wp8.pem
fe2.update.microsoft.com_wp81_sha256.key
fe2.update.microsoft.com_wp81_sha256.pem
```

It also writes compatibility aliases named `fe2_root_ca.cer`, `fe2_root_ca.pem`, `fe2_root_ca.key`, `fe2.update.microsoft.com.pem`, and `fe2.update.microsoft.com.key`. Those aliases point to the WP8.0 known-good set because WP8.0 is the strictest client.

A single X.509 certificate cannot be truly dual-signed with both SHA-1 and SHA-256. This project instead generates both roots automatically and serves both without requiring proxy restart modes. The WP8.0 root matches the known-working installer profile from the original script: SHA-256, RSA 2048, v3 CA, `BasicConstraints CA:TRUE`, keyCertSign/crlSign key usage, SKI, and the `Windows Phone Restoration` subject fields. The WP8.1 root is also SHA-256/RSA 2048.

Existing CA files are not regenerated automatically because doing that breaks trust on the phone. To intentionally replace all generated certs, run:

```powershell
python main.py --regen-ca
```

With the Windows launcher:

```powershell
py -3.13 main.py --regen-ca
```

`--legacy-sha1-ca` is kept as a compatibility alias and also regenerates the dual set:

```powershell
py -3.13 main.py --legacy-sha1-ca
```

Regenerating replaces the local CA files. Any phone that trusted a previous generated certificate must install the new matching root again before update checking.

## Install Certificate On Phone

Open this URL in the Windows Phone browser, using the IP printed by the program:

```text
http://<PC-IP>:8080/
```

The root URL serves the DER certificate directly. A helper page is available at:

```text
http://<PC-IP>:8080/install.html
```

That page links to several variants. For WP8.0, start with the known-good root:

```text
http://<PC-IP>:8080/
http://<PC-IP>:8080/fe2_root_ca.cer
http://<PC-IP>:8080/wp8.cer
http://<PC-IP>:8080/wp8.crt
http://<PC-IP>:8080/wp8.p7b
http://<PC-IP>:8080/dual_roots.p7b
```

Additional WP8.0 MIME/extension variants are:

```text
http://<PC-IP>:8080/root.cer
http://<PC-IP>:8080/root.crt
http://<PC-IP>:8080/root.der
http://<PC-IP>:8080/root_pkix.cer
http://<PC-IP>:8080/root_octet.cer
http://<PC-IP>:8080/root_user.cer
```

For WP8.1, use:

```text
http://<PC-IP>:8080/wp81.cer
http://<PC-IP>:8080/wp81.crt
```

Install/trust the certificate when prompted.

If WP8.0 says "tap to open" but tapping does nothing, try `wp8.p7b` or `dual_roots.p7b`. If the browser still refuses to launch the installer, email `fe2_root_ca_wp8.cer` or `fe2_root_ca_wp8.p7b` to the phone and open it from Mail. WP8.0 can get stuck at the IE download screen even when the certificate itself is valid.

Also check WP8.0 date/time before installing. If the phone clock is wrong after a reset, certificate installation can fail silently or leave you stuck at "tap to open".

The default WP8.0 certificate URLs intentionally mirror the known-working installer script: every path returns the DER root as `application/x-x509-ca-cert`, with `Content-Length`, `Content-Disposition: attachment; filename="fe2_root_ca.cer"`, and `Connection: close`, without extra cache headers.

Optional SMTP helper:

```powershell
$env:SMTP_PASSWORD = "your-smtp-app-password"
py -3.13 send_cert_email.py --smtp-host smtp.example.com --smtp-port 587 --username you@example.com --from-addr you@example.com --to phone-mailbox@example.com
```

The helper attaches both the WP8.0 `.cer` and `.p7b` files. It does not store credentials and reads the password from `SMTP_PASSWORD` by default.

## Configure Phone Wi-Fi Proxy

Set the Windows Phone Wi-Fi proxy to:

```text
Server: <PC-IP>
Port:   8888
```

## Recommended Workflow

For Windows Phone 8.0:

* Use the proxy.
* Check for updates.
* Let the phone find, download, and apply updates.
* Watch for logs such as `[INTERCEPT MATCH]`, `[TLS MITM] Handshake OK`, and `[DECRYPTED SOAP]`.
* If TLS handshake is unreliable on Python 3.13, run the bridge with `py -3.8 main.py`; Python 3.8 uses an older OpenSSL stack that can be friendlier to WP8.0 TLS 1.0 clients.

For Windows Phone 8.1 / Denim:

* If the device is already at WP8.1 / Denim, disable the proxy.
* Direct Microsoft update endpoints may still work over TLS 1.2.
* MITM can fail because WP8.1 / Denim may reject the fake local certificate for this update endpoint.

The expected WP8.1 failure looks like:

```text
[TLS DEBUG] First bytes after CONNECT: 16 03 03 ...
[TLS DEBUG] TLS ClientHello started: TLS 1.2 record
[TLS MITM ERROR] TLS handshake/decrypt failed: ...
```

That is why this bridge is mainly a WP8.0 bootstrap/update bridge.

## Device And Region Note

The available update chain depends on RM/product code/region/variant. If an RM-821 Hong Kong FFU only offers one update, flash a different compatible RM-821 regional FFU such as UK/CV if needed, then repeat the update process.

## Config

Edit `config.py`:

```python
PROXY_PORT = 8888
CERT_SERVER_PORT = 8080
TARGET_HOST = "fe2.update.microsoft.com"
COMMUNITY_SERVER = "wu.wp.waddlegameshq.tk"
INTERCEPT_TARGET_PORT = 443
STUB_REPORTING = False
DROP_TELEMETRY = False
DEBUG_TLS = True
DNS_IP_OVERRIDES = {}
CONNECT_TIMEOUT = 8
HTTP_IO_TIMEOUT = 90
CONNECT_RELAY_TIMEOUT = 300
DOWNLOAD_IO_TIMEOUT = 1800
BACKEND_TIMEOUT = 25
RELAY_BUFFER_SIZE = 262144
```

If `STUB_REPORTING=True`, POSTs to `statsfe2.update.microsoft.com/ReportingWebService/ReportingWebService.asmx` return HTTP 200 with an empty body. The default is passthrough.

If `DROP_TELEMETRY=True`, noisy telemetry CONNECT requests are answered locally. The default is passthrough.

`DNS_IP_OVERRIDES` can be used for local DNS troubleshooting, for example:

```python
DNS_IP_OVERRIDES = {
    "devicecertificateservice.windowsphone.com": "203.0.113.10",
}
```

Leave it empty unless you specifically need it.

Large update package downloads use longer relay timeouts and a larger socket buffer than update metadata/SOAP calls. During a real download, look for:

```text
[DOWNLOAD PASSTHROUGH] GET http://download.windowsupdate.com/...
[DOWNLOAD DONE] http://download.windowsupdate.com/... (<bytes> bytes relayed)
```

If you see `[DECRYPTED SOAP]` but no `[DOWNLOAD PASSTHROUGH]`, the phone has not started the package download yet. If `[DOWNLOAD PASSTHROUGH]` appears but no `[DOWNLOAD DONE]`, keep the proxy running; large CAB/SPKG transfers can stay open for a long time.

## Example Logs

```text
[PASSTHROUGH HTTP] HEAD http://fe2.update.microsoft.com/WP81/MicrosoftUpdate/Selfupdate/5_ussdetection.dll
[PASSTHROUGH HTTP] GET http://fe2.update.microsoft.com/wp8/MicrosoftUpdate/Redir/duredir.cab
[CONNECT PASSTHROUGH] sqm.telemetry.microsoft.com:443
[ACCOUNT PASSTHROUGH] devicecertificateservice.windowsphone.com:443
[INTERCEPT MATCH] Caught secure update tunnel for: fe2.update.microsoft.com:443
[TLS DEBUG] First bytes after CONNECT: 16 03 01 ...
[TLS MITM] Handshake OK
[DECRYPTED REQUEST] POST /v6/ClientWebService/client.asmx HTTP/1.1
-> [DECRYPTED SOAP] POST http://wu.wp.waddlegameshq.tk/v6/ClientWebService/client.asmx -> HTTP 200 (4389 bytes)
```

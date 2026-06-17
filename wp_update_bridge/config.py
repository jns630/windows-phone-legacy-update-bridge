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

ACCOUNT_ENDPOINTS = {
    "devicecertificateservice.windowsphone.com",
    "login.live.com",
    "account.live.com",
    "oauth.live.com",
    "clientconfig.passport.net",
    "api.live.net",
    "auth.gfx.ms",
    "login.microsoftonline.com",
}

TELEMETRY_ENDPOINTS = {
    "sqm.telemetry.microsoft.com",
    "statsfe2.update.microsoft.com",
}

DOWNLOAD_HOSTS = {
    "download.windowsupdate.com",
    "ds.download.windowsupdate.com",
}

REPORTING_HOST = "statsfe2.update.microsoft.com"
REPORTING_PATH = "/ReportingWebService/ReportingWebService.asmx"

import argparse
import os
import smtplib
import ssl
from email.message import EmailMessage

try:
    from . import certs
except ImportError:
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from wp_update_bridge import certs  # type: ignore


def main():
    parser = argparse.ArgumentParser(description="Email fe2_root_ca.cer to a Windows Phone mailbox")
    parser.add_argument("--smtp-host", required=True, help="SMTP server hostname")
    parser.add_argument("--smtp-port", type=int, default=587, help="SMTP server port")
    parser.add_argument("--username", required=True, help="SMTP username")
    parser.add_argument("--password-env", default="SMTP_PASSWORD", help="Environment variable containing SMTP password")
    parser.add_argument("--from-addr", required=True, help="Sender email address")
    parser.add_argument("--to", required=True, help="Windows Phone mailbox address")
    parser.add_argument("--ssl", action="store_true", help="Use implicit SMTP SSL, usually port 465")
    parser.add_argument("--no-starttls", action="store_true", help="Disable STARTTLS for non-SSL SMTP")
    args = parser.parse_args()

    password = os.environ.get(args.password_env)
    if not password:
        raise SystemExit(f"Set {args.password_env} before running this helper.")

    certs.ensure_certificates(False)
    cert_bytes = certs.WP8_CA_DER_PATH.read_bytes()
    bundle_bytes = certs.WP8_CA_P7B_PATH.read_bytes()

    msg = EmailMessage()
    msg["Subject"] = "Windows Phone Update Bridge root certificate"
    msg["From"] = args.from_addr
    msg["To"] = args.to
    msg.set_content(
        "Open the attached fe2_root_ca_wp8.cer on the Windows Phone and install/trust it.\n"
        "If the .cer does not open on WP8.0, try the attached .p7b bundle.\n"
        "This message contains only the local test root certificate.\n"
    )
    msg.add_attachment(
        cert_bytes,
        maintype="application",
        subtype="x-x509-ca-cert",
        filename="fe2_root_ca_wp8.cer",
    )
    msg.add_attachment(
        bundle_bytes,
        maintype="application",
        subtype="x-pkcs7-certificates",
        filename="fe2_root_ca_wp8.p7b",
    )

    if args.ssl:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL(args.smtp_host, args.smtp_port, context=context) as smtp:
            smtp.login(args.username, password)
            smtp.send_message(msg)
    else:
        with smtplib.SMTP(args.smtp_host, args.smtp_port) as smtp:
            smtp.ehlo()
            if not args.no_starttls:
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            smtp.login(args.username, password)
            smtp.send_message(msg)

    print(f"Sent {certs.CA_DER_PATH.name} to {args.to}")


if __name__ == "__main__":
    main()

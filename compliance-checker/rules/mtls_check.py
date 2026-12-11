import os
import socket
import ssl

TRAEFIK_HOST = os.environ.get("TRAEFIK_HOST", "localhost")
TRAEFIK_PORT = int(os.environ.get("TRAEFIK_PORT", "443"))
# Hostname of one mTLS-protected router. Must match a Host() rule in dynamic.yml,
# otherwise Traefik answers with its default cert instead of a step-ca one.
TRAEFIK_SNI = os.environ.get("TRAEFIK_SNI", "grafana.bastion.local")
# Path to the BastionCA root cert (exported from step-ca).
ROOT_CA_PATH = os.environ.get("BASTION_ROOT_CA", "")
EXPECTED_CA = "BastionCA"


def check_mtls():
    return {
        "container": "traefik",
        "image": "traefik",
        "findings": [_verify_mtls()],
    }


def _result(status, detail):
    return {"check": "mtls_enforced", "status": status, "detail": detail}


def _verify_mtls():
    """PASS only if Traefik's server cert chains to BastionCA AND a request
    without a client cert gets no HTTP response."""
    if not ROOT_CA_PATH:
        return _result("FAIL", "BASTION_ROOT_CA not set (path to BastionCA root cert)")

    try:
        ctx = ssl.create_default_context(cafile=ROOT_CA_PATH)
        with socket.create_connection((TRAEFIK_HOST, TRAEFIK_PORT), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=TRAEFIK_SNI) as s:
                cert = s.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                ca_name = issuer.get("organizationName", "")
                if EXPECTED_CA not in ca_name:
                    return _result("FAIL", f"cert_issuer='{ca_name}', expected='{EXPECTED_CA}'")

                # No client cert was presented. With RequireAndVerifyClientCert
                # the server must drop us instead of answering.
                request = f"GET / HTTP/1.1\r\nHost: {TRAEFIK_SNI}\r\nConnection: close\r\n\r\n"
                try:
                    s.sendall(request.encode())
                    data = s.recv(1024)
                except (ssl.SSLError, ConnectionError):
                    data = b""
                if data.startswith(b"HTTP/"):
                    return _result("FAIL", "server answered a request with no client cert")
                return _result("PASS", f"cert_issuer='{ca_name}', no-client-cert request rejected")
    except ConnectionRefusedError:
        return _result("FAIL", f"traefik not reachable on {TRAEFIK_HOST}:{TRAEFIK_PORT}")
    except ssl.SSLCertVerificationError as e:
        return _result("FAIL", f"cert not trusted by BastionCA root: {e.verify_message}")
    except (ssl.SSLError, OSError) as e:
        return _result("FAIL", f"tls check failed: {e}")
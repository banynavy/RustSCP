"""HTTPS server of https_pin.rs, for WebDAV and S3. Usage: server.py CERTIFICATE

Prints its port and the SHA-256 fingerprint of its certificate, and then every request that it gets:
the method, and whether there is a login in it. Ends with its standard input.
"""
import hashlib
import os
import socket
import ssl
import sys
import threading

BEGIN, END = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
DAV = b"""<D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href>
<D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
</D:response></D:multistatus>"""
S3 = b"""<ListAllMyBucketsResult><Buckets><Bucket><Name>bucket</Name></Bucket></Buckets>
</ListAllMyBucketsResult>"""

certificate = sys.argv[1]
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(certificate)
with open(certificate, encoding="ascii") as file:
    text = file.read()
pem = text[text.index(BEGIN):text.index(END) + len(END)]
fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def serve(connection):
    with tls.wrap_socket(connection, server_side=True) as client:
        client.settimeout(10)
        reader = client.makefile("rb")
        method = reader.readline().decode().partition(" ")[0]
        if not method:
            return
        length, has_login = 0, False
        while line := reader.readline().strip():
            name, _, value = line.decode().partition(":")
            if name.lower() == "content-length":
                length = int(value)
            has_login |= name.lower() == "authorization"
        # Closing with unread data would reset the connection.
        reader.read(length)
        print(method, "login" if has_login else "anonymous", flush=True)
        status, body = {
            "PROPFIND": ("207 Multi-Status", DAV),
            "GET": ("200 OK", S3),
        }.get(method, ("401 Unauthorized", b""))
        head = f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        client.sendall(head.encode() + body)


def guarded(connection):
    try:
        serve(connection)
    except OSError:
        # The client does not trust the certificate.
        pass


def accept(listener):
    while True:
        connection, _ = listener.accept()
        threading.Thread(target=guarded, args=(connection,), daemon=True).start()


server = socket.create_server(("127.0.0.1", 0))
print("ready", server.getsockname()[1], fingerprint, flush=True)
threading.Thread(target=accept, args=(server,), daemon=True).start()
sys.stdin.read()
os._exit(0)

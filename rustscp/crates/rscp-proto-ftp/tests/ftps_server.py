"""FTPS server of ftps.rs. Usage: ftps_server.py implicit|explicit CERTIFICATE [OPTION]

As vsftpd, ProFTPD and FileZilla Server by default, it accepts a data connection only if that
resumes the TLS session of the control connection, not the one of another client. Files are kept in
memory; /commands has the names of all commands so far. Ends with its standard input.

Options:
tls1.3         accepts no older version, and data connections with a new session as well
no-prot        refuses PROT and does not encrypt data connections, as `rclone serve ftp`
needless-prot  refuses PROT, but encrypts data connections all the same
"""
import os
import socket
import ssl
import sys
import threading

mode, certificate = sys.argv[1:3]
option = sys.argv[3] if len(sys.argv) > 3 else ""
files = {"/file": b"old content", "/empty": b""} if option == "no-prot" else {}
commands = []


def new_context():
    # A session can be resumed only with the context that it was made with.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if option == "tls1.3":
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(certificate)
    return tls


def secure(tls, connection):
    # Without close_notify the end of the data is an error.
    return tls.wrap_socket(connection, server_side=True, suppress_ragged_eofs=False)


def transfer(tls, listener, protected, use):
    data, _ = listener.accept()
    data.settimeout(10)
    if option == "no-prot":
        return transfer_plain(data, use)
    if not protected and option != "needless-prot":
        data.close()
        return "522 Data connections must be encrypted."
    try:
        data = secure(tls, data)
        if option != "tls1.3" and not data.session_reused:
            return "522 SSL connection failed; session reuse required"
        use(data)
        try:
            data.unwrap()
        except OSError:
            # Only an upload needs the close_notify of the client, and there it was received.
            pass
        return "226 Transfer complete."
    except OSError as error:
        return "426 " + repr(error)
    finally:
        data.close()


def transfer_plain(data, use):
    try:
        use(data)
        data.shutdown(socket.SHUT_WR)
        while data.recv(65536):
            pass
    except OSError:
        pass
    finally:
        data.close()
    return "226 Transfer complete."


def receive(data, name):
    content = b""
    while part := data.recv(65536):
        content += part
    files[name] = content


def serve(control):
    tls = new_context()
    if mode == "implicit":
        control = secure(tls, control)
    reader = control.makefile("rb")

    def reply(text):
        control.sendall(text.encode() + b"\r\n")

    reply("220 ready")
    listener, protected = None, False
    while line := reader.readline():
        command, _, argument = line.decode().rstrip("\r\n").partition(" ")
        commands.append(command)
        if command == "AUTH":
            reply("234 go")
            control = secure(tls, control)
            reader = control.makefile("rb")
        elif command == "PROT" and option.endswith("-prot"):
            reply("550 PROT is not supported here.")
        elif command == "PROT":
            protected = argument == "P"
            reply("200 ok")
        elif command == "FEAT":
            reply("211-Features\r\n MLST type*;size*;\r\n211 End")
        elif command == "PWD":
            reply('257 "/"')
        elif command == "PASV":
            listener = socket.create_server(("127.0.0.1", 0))
            listener.settimeout(10)
            port = listener.getsockname()[1]
            reply(f"227 Passive (127,0,0,1,{port >> 8},{port & 255})")
        elif command == "MLST" and argument in files:
            reply(f"250-Listing\r\n type=file;size={len(files[argument])}; {argument}\r\n250 End")
        elif command == "MLST":
            reply("550 No such file.")
        elif command in ("MLSD", "LIST"):
            lines = [f"type=file;size={len(files[name])}; {name[1:]}\r\n" for name in files]
            reply("150 here it comes")
            content = "".join(lines).encode()
            reply(transfer(tls, listener, protected, lambda data: data.sendall(content)))
        elif command == "RETR":
            content = " ".join(commands).encode() if argument == "/commands" else files[argument]
            reply("150 here it comes")
            reply(transfer(tls, listener, protected, lambda data: data.sendall(content)))
        elif command == "STOR":
            reply("150 send it")
            reply(transfer(tls, listener, protected, lambda data: receive(data, argument)))
        elif command == "QUIT":
            reply("221 bye")
            return
        else:
            known = {"USER": "331 password", "PASS": "230 in", "CWD": "250 ok"}
            reply(known.get(command, "200 ok"))


def guarded(control):
    try:
        serve(control)
    except OSError:
        pass
    finally:
        control.close()


def accept(listener):
    while True:
        control, _ = listener.accept()
        threading.Thread(target=guarded, args=(control,), daemon=True).start()


server = socket.create_server(("127.0.0.1", 0))
threading.Thread(target=accept, args=(server,), daemon=True).start()
print("ready", server.getsockname()[1], flush=True)
sys.stdin.read()
os._exit(0)

# RustSCP (`rustscp`)

Phiên bản tái thiết kế hoàn chỉnh của **WinSCP** viết bằng **Rust** (Cargo Workspace 10 crate), hỗ trợ đa nền tảng **Windows, macOS và Linux**, tách biệt rõ lớp tích hợp hệ điều hành (`rscp-win-shell`), lớp lõi bất đồng bộ (`rscp-core`), các backend giao thức (`SFTP`, `SCP`, `FTP/FTPS`, `WebDAV`, `S3`), lớp lưu trữ bảo mật (`rscp-storage`), trình chạy kịch bản tương thích WinSCP (`rscp-script`), giao diện dòng lệnh (`rscp-cli`) và ứng dụng Desktop GUI chuẩn WinSCP (`rscp-gui`).

## Kiến trúc Workspace (10 Crates)

| Crate | Mô tả |
|---|---|
| `rscp-win-shell` | Tích hợp OS: bảo vệ khoá **Windows DPAPI**, **Recycle Bin / Trash** (`SHFileOperationW` trên Windows, `~/.Trash` trên macOS, FreeDesktop Trash trên Linux), Clipboard tệp (`CF_HDROP` / `osascript` / `wl-copy` / `xclip`), mở thư mục ngoài và mở **SSH Terminal** ngoài có PTY |
| `rscp-core` | Trait `RemoteFileSystem` (có `exec_cancellable`), `ReconnectingFileSystem` tự kết nối lại, `LocalFileSystem`, `FileMask`, `TransferEngine` (`.filepart` resume, ASCII/Binary, `OverwritePolicy::Overwrite/Skip/NewerOnly/Resume/Rename`, `preserve_timestamp` & `preserve_permissions`, giới hạn băng thông, tạm dừng giữa chừng), `TransferQueue` ưu tiên + Move, `SyncEngine` + `KeepUpToDateWatcher`, `EditorManager`, Checksum (MD5/SHA-1/SHA-256/SHA-512), tầng **SOCKS5 & HTTP CONNECT Proxy** |
| `rscp-storage` | Site Manager, Vault mã hoá kép (**Windows DPAPI** / **macOS Keychain & Linux Secret Service / khóa `vault.key` `0o600`** + `Argon2id` + `AES-256-GCM` + `Zeroize`), Known Hosts (TOFU), Bookmarks, trình nhập `WinSCP.ini` & `~/.ssh/config` |
| `rscp-proto-sftp` | SSH2 + SFTP pipelining (`russh` + `russh-sftp`, hỗ trợ OpenSSH & `.ppk`, `copy_remote` với fallback SFTP stream), `SCP`, chạy lệnh đúng thư mục `cwd` + hủy lệnh, xác thực qua **Pageant / Windows OpenSSH Agent / Unix `SSH_AUTH_SOCK`**, Proxy và **SSH Jump Host / Tunneling** |
| `rscp-proto-ftp` | FTP, Explicit FTPS, Implicit FTPS (`suppaftp` + `native-tls`) hỗ trợ Proxy và truyền lỗi stream chuẩn xác |
| `rscp-proto-webdav` | WebDAV / WebDAVS (`reqwest` + `quick-xml`, PROPFIND/GET/PUT/MKCOL/DELETE/MOVE/COPY/LOCK) hỗ trợ HTTP & SOCKS5 Proxy |
| `rscp-proto-s3` | Amazon S3 & S3-compatible (MinIO, Cloudflare R2, DigitalOcean Spaces) với AWS SigV4, Multipart Upload, hỗ trợ cả **path-style** và **virtual-hosted-style** |
| `rscp-script` | Trình phân tích & thực thi WinSCP Script, bộ kết nối tự động bọc `ReconnectingFileSystem`, xuất XML Session Log (`xmlns="http://winscp.net/schema/session/1.0"`) |
| `rscp-cli` | Binary `rscp` hỗ trợ subcommand, interactive REPL và cờ tương thích WinSCP (`/script=...`, `/command ...`, `/xmllog=...`) |
| `rscp-gui` | Binary `rscp-gui` (Pure Rust `eframe`/`egui`) với giao diện **WinSCP Classic Light/Dark**, **Commander** (2 khung) & **Explorer Directory Tree**, song ngữ **EN/VI**, asset icon độc lập trong `crates/rscp-gui/assets/` và chế độ chụp ảnh kiểm định (`--audit-screenshots`) |

## Tính năng nổi bật

- **Xác thực, Mạng & Độ bền kết nối**:
  - Hỗ trợ **Pageant**, **Windows OpenSSH Agent** và Unix **`SSH_AUTH_SOCK`**.
  - Hỗ trợ **SOCKS5**, **HTTP CONNECT Proxy**, **SSH Jump Host / Tunneling** và tự động kết nối lại (`ReconnectingFileSystem`) khi rớt mạng tạm thời.
- **Bảo mật thông tin đăng nhập đa nền tảng**:
  - Windows: **DPAPI Vault** (`vault.dpapi`) + `Argon2id` + `AES-256-GCM` + `Zeroize`.
  - macOS / Linux: **Keychain (`security`) / Secret Service (`secret-tool`)** hoặc tệp khóa ngẫu nhiên `vault.key` quyền `0o600`, kết hợp Master Password tuỳ chọn.
- **Giao diện WinSCP Classic (`rscp-gui`)**:
  - Chủ đề **WinSCP Classic Light** & **Dark**, song ngữ đầy đủ **Tiếng Anh (EN)** và **Tiếng Việt (VI)**.
  - Chế độ **Commander** (Local/Remote 2 khung) và **Explorer** kèm **Directory Tree**, tự động làm mới thư mục sau khi Upload/Download/Move hoàn tất.
  - **Copy (`F5`)** & **Move (`F6`)** (chuyển rồi xóa nguồn sau khi thành công), **Duplicate** hỗ trợ cả SFTP, **Recycle Bin / Trash** cho xóa file cục bộ.
  - **Transfer Settings**: chế độ Binary/ASCII/Automatic, `.filepart` Resume, chính sách ghi đè (**Overwrite / Skip / Newer only / Resume / Rename**), giới hạn băng thông, bảo toàn timestamp & permissions.
  - **Kéo thả hai chiều với Explorer**: kéo từ khung Remote thả thẳng vào thư mục hoặc Desktop. Explorer đọc tệp trực tiếp từ máy chủ, không tải tạm trước, giữ cây thư mục và ngày giờ.
  - **Transfer Queue 7 cột**: tạm dừng giữa chừng (mid-transfer pause), đổi thứ tự ưu tiên (▲/▼), hủy từng mục.
  - **Console & SSH Terminal**: chạy lệnh trong đúng thư mục remote hiện tại (`cwd`), hỗ trợ `cd`, lịch sử lệnh phím ↑/↓, timeout 60s + nút **Stop**, gợi ý khi chạy lệnh interactive (`top`), và nút **Open SSH Terminal** mở terminal PTY thật của hệ điều hành.
  - Đầy đủ Find Files, Bookmarks, Synchronize Checklist, Keep Remote Directory up to Date, Internal/External Editor, Chmod/Properties & Checksum.

## Khác biệt đã biết so với WinSCP gốc

- Kéo tệp từ khung Remote ra ngoài (Windows) luôn là **sao chép**, chế độ Binary. Chương trình nhận phải hiểu "tệp ảo" như Explorer; chương trình chỉ nhận đường dẫn tệp có sẵn thì dùng `Ctrl+C` rồi dán.
- Chưa có: thẻ Local–Local, preset truyền tệp có tên kèm quy tắc tự chọn, màu theo loại tệp, thùng rác phía máy chủ, mã hóa tệp (`EncryptKey`), xác thực GSSAPI, WebDAV Digest/NTLM, chứng thư TLS phía máy khách.
- Chế độ Explorer dùng phím tắt của Commander.
- Script báo lỗi rõ ràng, không lẳng lặng bỏ qua, với: `-append`, `-preservetime=all`, `-criteria=checksum`, `-newpassword`, `-clientcert`.

## Cấu hình portable

Đặt biến môi trường `RUSTSCP_CONFIG_DIR` để lưu site, khóa máy chủ, tùy chọn và kho mật khẩu vào một thư mục riêng. Kho mật khẩu bảo vệ bằng DPAPI chỉ mở được bằng đúng tài khoản Windows đã tạo; muốn mang sang máy khác thì đặt Master Password.

## Biên dịch & Kiểm thử

### Windows (PowerShell)
```powershell
cargo check --workspace --all-targets
cargo test --workspace
cargo build --release --workspace
```

### macOS & Linux
Trên Linux cần cài sẵn thư viện hệ thống trước khi biên dịch (ví dụ Debian/Ubuntu):
```bash
sudo apt-get install -y build-essential pkg-config libssl-dev libgtk-3-dev libxkbcommon-dev libwayland-dev
```
Sau đó biên dịch và kiểm thử:
```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo build --release --workspace
```

## Chạy ứng dụng & Đóng gói phát hành

```powershell
# Windows: chạy GUI / CLI
.\target\release\rscp-gui.exe
.\target\release\rscp.exe --help
.\target\release\rscp.exe /script=deploy.txt /xmllog=session.xml

# Windows: tạo gói Portable ZIP & bộ cài Inno Setup 6
powershell -ExecutionPolicy Bypass -File .\scripts\package-portable.ps1
iscc .\deployment\RustSCP.iss
```

```bash
# macOS / Linux: tạo gói portable .tar.gz trong dist/
chmod +x ./scripts/package-unix.sh
./scripts/package-unix.sh 0.1.0
```

## Cụm server Docker tuỳ chọn cho kiểm thử ngoài

```powershell
docker compose -f tests/docker-compose.yml up -d
```

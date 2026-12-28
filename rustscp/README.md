# RustSCP (`rustscp`)

Phiên bản tái thiết kế hoàn chỉnh của **WinSCP** viết bằng **Rust** (Cargo Workspace 10 crate), hỗ trợ đa nền tảng **Windows, macOS và Linux**, tách biệt rõ lớp tích hợp hệ điều hành (`rscp-win-shell`), lớp lõi bất đồng bộ (`rscp-core`), các backend giao thức (`SFTP`, `SCP`, `FTP/FTPS`, `WebDAV`, `S3`), lớp lưu trữ bảo mật (`rscp-storage`), trình chạy kịch bản tương thích WinSCP (`rscp-script`), giao diện dòng lệnh (`rscp-cli`) và ứng dụng Desktop GUI chuẩn WinSCP (`rscp-gui`).

## Kiến trúc Workspace (10 Crates)

| Crate | Mô tả |
|---|---|
| `rscp-win-shell` | Tích hợp OS: bảo vệ khoá **Windows DPAPI**, **Recycle Bin / Trash** (`SHFileOperationW` trên Windows, `~/.Trash` trên macOS, FreeDesktop Trash trên Linux), Clipboard tệp (`CF_HDROP` / `osascript` / `wl-copy` / `xclip`), mở thư mục ngoài và mở **SSH Terminal** ngoài có PTY |
| `rscp-core` | Trait `RemoteFileSystem` (chạy lệnh có kết quả hiện dần và hủy được), `ReconnectingFileSystem` tự kết nối lại, `LocalFileSystem`, `FileMask`, `TransferEngine` (`.filepart` resume, ASCII/Binary, `OverwritePolicy::Overwrite/Skip/NewerOnly/Resume/Rename`, `preserve_timestamp` & `preserve_permissions`, giới hạn băng thông, tạm dừng giữa chừng), `TransferQueue` ưu tiên + Move, `SyncEngine` + `KeepUpToDateWatcher`, `EditorManager`, Checksum (MD5/SHA-1/SHA-256/SHA-512), tầng **SOCKS5 & HTTP CONNECT Proxy** |
| `rscp-storage` | Site Manager, Vault mã hoá kép (**Windows DPAPI** / **macOS Keychain & Linux Secret Service / khóa `vault.key` `0o600`** + `Argon2id` + `AES-256-GCM` + `Zeroize`), Known Hosts (TOFU), Bookmarks, trình nhập `WinSCP.ini` & `~/.ssh/config` |
| `rscp-proto-sftp` | SSH2 + SFTP pipelining (`russh` + `russh-sftp`, hỗ trợ OpenSSH & `.ppk`, `copy_remote` lùi về chép qua luồng SFTP khi máy chủ không cho chạy lệnh), `SCP`, chạy lệnh đúng thư mục `cwd` + hủy lệnh, xác thực qua **Pageant / Windows OpenSSH Agent / Unix `SSH_AUTH_SOCK`**, Proxy và **SSH Jump Host / Tunneling** |
| `rscp-proto-ftp` | FTP, Explicit FTPS, Implicit FTPS (`suppaftp` + `native-tls`), dùng lại phiên TLS cho kênh dữ liệu như vsftpd, ProFTPD và FileZilla Server đòi hỏi; hỗ trợ Proxy |
| `rscp-proto-webdav` | WebDAV / WebDAVS (`reqwest` + `quick-xml`, PROPFIND/GET/PUT/MKCOL/DELETE/MOVE/COPY/LOCK) hỗ trợ HTTP & SOCKS5 Proxy |
| `rscp-proto-s3` | Amazon S3 & S3-compatible (MinIO, Cloudflare R2, DigitalOcean Spaces) với AWS SigV4, Multipart Upload, hỗ trợ cả **path-style** và **virtual-hosted-style** |
| `rscp-script` | Trình phân tích & thực thi WinSCP Script, bộ kết nối tự động bọc `ReconnectingFileSystem`, xuất XML Session Log (`xmlns="http://winscp.net/schema/session/1.0"`) |
| `rscp-cli` | Binary `rscp` hỗ trợ subcommand, interactive REPL và cờ tương thích WinSCP (`/script=...`, `/command ...`, `/xmllog=...`) |
| `rscp-gui` | Binary `rscp-gui` (Pure Rust `eframe`/`egui`) với giao diện **WinSCP Classic Light/Dark**, **Commander** (2 khung) & **Explorer Directory Tree**, song ngữ **EN/VI**, asset icon độc lập trong `crates/rscp-gui/assets/` và chế độ chụp ảnh kiểm định (`--audit-screenshots`) |

## Tính năng nổi bật

- **Xác thực, Mạng & Độ bền kết nối**:
  - Hỗ trợ **Pageant**, **Windows OpenSSH Agent** và Unix **`SSH_AUTH_SOCK`**.
  - Hỗ trợ **SOCKS5**, **HTTP CONNECT Proxy**, **SSH Jump Host / Tunneling**.
  - Rớt mạng giữa hai lệnh hay giữa lúc đang truyền tệp đều tự kết nối lại. SFTP và FTP chép tiếp phần còn thiếu; tệp đích được so nội dung trước khi nối thêm. Khi đang truyền, chương trình nối lại trong 120 giây (chỉnh ở **Tùy chỉnh > Truyền**, 0 là không giới hạn).
  - Site dùng khóa riêng hoặc agent vẫn giữ được mật khẩu: mật khẩu được dùng khi máy chủ không nhận khóa hoặc đòi cả hai.
  - Chứng thư tự ký của FTPS, WebDAVS và S3 được chấp nhận bằng **vân tay** (SHA-256 hoặc SHA-1): ô ở **Cài đặt nâng cao > TLS**, hoặc `-certificate=<vân tay>` trong script. Khi chứng thư bị từ chối, thông báo lỗi in ra vân tay thật để chép. Mật khẩu không được gửi trước khi vân tay khớp. Qua proxy HTTP thì WebDAVS và S3 chưa dùng được vân tay, và thông báo lỗi cũng không in được vân tay; dùng SOCKS5.
  - Tên tệp trên máy chủ không phải UTF-8 (GBK, TCVN3...) mở, tải, đổi tên và xóa được. Giao diện hiện tên theo bảng mã của Windows; tệp tải về máy giữ một dạng tên không mất mát nên có thể hiện ô vuông trong Explorer.
  - Một tệp lỗi (bị khóa, không đủ quyền) không làm dừng cả lượt: các tệp khác vẫn chép, cuối cùng có báo cáo nêu từng tệp lỗi và nút **Retry**.
- **Bảo mật thông tin đăng nhập đa nền tảng**:
  - Windows: **DPAPI Vault** (`vault.dpapi`) + `Argon2id` + `AES-256-GCM` + `Zeroize`.
  - macOS / Linux: **Keychain (`security`) / Secret Service (`secret-tool`)** hoặc tệp khóa ngẫu nhiên `vault.key` quyền `0o600`, kết hợp Master Password tuỳ chọn.
  - Đã đặt Master Password thì kho mật khẩu khóa sẵn mỗi lần mở chương trình; site lưu lúc đang khóa cũng được bảo vệ bằng Master Password.
  - Nhiều cửa sổ RustSCP cùng mở không ghi đè site của nhau (khóa ghi `sites.json.lock`). Bản cũ của tệp được giữ lại một lần dưới tên `sites.json.before-0.1.1`.
  - Nhập từ `WinSCP.ini` hoặc `~/.ssh/config`: site đã có thì được bỏ qua; muốn thay thì chọn ghi đè trong hộp nhập, hoặc thêm `--overwrite` ở dòng lệnh. `WinSCP.ini` có Master Password thì chương trình hỏi mật khẩu đó, hoặc nhập site mà không lấy mật khẩu. Tệp `.reg` do regedit xuất (UTF-16) nhập được trực tiếp.
  - `sites.json` hoặc `custom_commands.json` bị hỏng hay đang bị khóa: chương trình báo lỗi kèm đường dẫn và giữ nguyên tệp. Tệp hỏng được giữ một bản sao `.damaged-<giờ>` khi bạn lưu lần sau.
  - **Xuất/nhập** danh sách site có thể đặt mật khẩu cho tệp xuất, để mang sang máy khác hoặc dùng sau khi cài lại Windows.
- **Giao diện WinSCP Classic (`rscp-gui`)**:
  - Chủ đề **WinSCP Classic Light** & **Dark**, song ngữ đầy đủ **Tiếng Anh (EN)** và **Tiếng Việt (VI)**.
  - Chế độ **Commander** (Local/Remote 2 khung) và **Explorer** kèm **Directory Tree**, tự động làm mới thư mục sau khi Upload/Download/Move hoàn tất.
  - **Hộp thoại dùng được bằng bàn phím**: `Enter` = nút mặc định, `Esc` = Hủy, `Tab` và phím mũi tên đi giữa các nút của hộp; nút đang chọn có viền.
  - **Copy (`F5`)** & **Move (`F6`)** (chuyển rồi xóa nguồn sau khi thành công), **Duplicate** hỗ trợ cả SFTP, **Recycle Bin / Trash** cho xóa file cục bộ.
  - **Transfer Settings**: chế độ Binary/ASCII/Automatic, `.filepart` Resume, chính sách ghi đè (**Overwrite / Skip / Newer only / Resume / Rename**), giới hạn băng thông, bảo toàn timestamp & permissions.
  - **Kéo thả hai chiều với Explorer**: kéo từ khung Remote thả thẳng vào thư mục hoặc Desktop. Explorer đọc tệp trực tiếp từ máy chủ, không tải tạm trước, giữ cây thư mục và ngày giờ.
  - **Transfer Queue 7 cột**: tạm dừng giữa chừng (mid-transfer pause), đổi thứ tự ưu tiên (▲/▼), hủy từng mục. Với FTP/FTPS, hàng đợi tự mở thêm kết nối để khung duyệt không phải chờ; máy chủ không cho thêm kết nối thì dùng chung kết nối chính. Đồng bộ, Keep up to Date và truyền tiền cảnh vẫn dùng kết nối chính.
  - Hủy giữa chừng thì phần đã tải nằm lại dưới dạng `.filepart` để lần sau chép tiếp.
  - **Hàng đợi không mất khi thoát hay sập**: các lượt chưa xong được ghi vào thư mục `queue` của cấu hình (không có mật khẩu). Lần sau nối vào đúng máy chủ và tài khoản đó, chương trình hỏi chạy tiếp, bỏ, hay để sau. Tệp đã sang đủ không truyền lại; tệp dở được hoàn tất sau khi so nội dung; tệp khác nội dung vẫn được hỏi như thường. Tắt được ở **Tùy chỉnh**.
  - **Báo khi xong**: cửa sổ đang ở phía sau mà truyền hoặc đồng bộ xong thì có thông báo của hệ điều hành và nháy trên thanh tác vụ. "Khi hết hàng đợi" có thêm **Ngủ** và **Tắt máy**: chỉ có hiệu lực một lần, đếm ngược 60 giây và hủy được; còn tài liệu chưa lưu thì không tắt máy, và cửa sổ RustSCP khác còn việc thì chờ.
  - **Console & SSH Terminal**: chạy lệnh trong đúng thư mục remote hiện tại (`cwd`), hỗ trợ `cd`, lịch sử lệnh phím ↑/↓, kết quả hiện dần, không giới hạn thời gian, có nút **Stop**, gợi ý khi chạy lệnh interactive (`top`), và nút **Open SSH Terminal** mở terminal PTY thật của hệ điều hành. Nút này từ chối kèm lý do khi terminal ngoài không đi đúng đường của site: site qua proxy, khóa `.ppk` mà terminal không phải PuTTY, hoặc PuTTY với site dùng SSH tunnel.
  - **Lệnh tùy chỉnh**: `!` và `!.` chạy mỗi tệp một lần, `!&` chạy một lần cho mọi tệp; tên tệp được thoát theo dấu nháy của lệnh. Chỉ chạy cho mục đang chọn và đang hiện trong khung; ô "Áp dụng cho thư mục" quyết định có lấy cả thư mục hay không.
  - **Thùng rác phía máy chủ** (theo từng site, **Cài đặt nâng cao**): tệp bị xóa và bản cũ của tệp bị ghi đè được chuyển vào một thư mục trên máy chủ, tên có thêm ngày giờ như WinSCP (`báo cáo-20261228-135415.txt`). `Shift+F8` xóa hẳn. Không chuyển được vào thùng thì tệp giữ nguyên và báo lỗi, không xóa và không ghi đè. Áp dụng cho cả tệp lưu từ trình soạn thảo, đồng bộ, Keep up to Date, script và `rscp sync`; đồng bộ không bao giờ đụng tới chính thư mục thùng.
  - **Hồ sơ đồng bộ**: lưu cặp thư mục, chiều, bộ lọc, độ lệch múi giờ dưới một tên; mở lại từ hộp Đồng bộ hoặc menu. Chọn từ menu thì chương trình nối vào site rồi chỉ so sánh; bạn xem danh sách rồi mới bấm Đồng bộ. Dòng lệnh dùng chung: `rscp sync --profile <tên>`.
  - Đầy đủ Find Files, Bookmarks, Synchronize Checklist, Keep Remote Directory up to Date, Internal/External Editor, Chmod/Properties & Checksum. Đổi quyền nhiều tệp: ô có gạch ngang nghĩa là giữ nguyên quyền của từng tệp. Xóa, chuyển và đổi quyền trên máy chủ dừng được giữa chừng; phần đã làm không được hoàn tác.

## Khác biệt đã biết so với WinSCP gốc

- Kéo tệp từ khung Remote ra ngoài (Windows) luôn là **sao chép**, chế độ Binary. Chương trình nhận phải hiểu "tệp ảo" như Explorer; chương trình chỉ nhận đường dẫn tệp có sẵn thì dùng `Ctrl+C` rồi dán.
- Chưa có: thẻ Local–Local, preset truyền tệp có tên kèm quy tắc tự chọn, màu theo loại tệp, mã hóa tệp (`EncryptKey`), xác thực GSSAPI, WebDAV Digest/NTLM, chứng thư TLS phía máy khách.
- Chế độ Explorer dùng phím tắt của Commander.
- Tải một liên kết tới thư mục thì tải nội dung thư mục đích (WinSCP bỏ qua). Chuyển (`F6`) liên kết như vậy chỉ sao chép và giữ nguồn.
- Bộ lọc tệp áp cả cho mục bạn chọn trực tiếp; mục bị bỏ qua có dòng `Skipped` trong nhật ký. Mục bị ô lọc hoặc thiết lập tệp ẩn che đi thì rời khỏi lựa chọn.
- Lệnh chuyển không xóa nguồn nếu nguồn đã đổi trong lúc truyền.
- Tệp máy chủ chép bằng `Ctrl+C` nằm trong `%TEMP%\rustscp_clipboard`, bị xóa khi chép lần sau và khi thoát chương trình, nên phải dán xong rồi mới thoát. Mất kết nối khi đang chép thì chương trình chờ nối lại trong hạn đã đặt; quá hạn thì dừng, các tệp đã chép xong vẫn dán được. Hộp Dọn dẹp không xóa thư mục `rustscp-edit-*`, chỉ nêu đường dẫn, vì bản sửa chưa tải lên có thể chỉ còn ở đó.
- Đang sửa một site đã lưu thì nút Đăng nhập tắt; bấm Lưu hoặc hủy sửa trước, giống WinSCP.
- Tích "dùng cấu hình AWS" rồi Lưu thì khóa đã lưu bị xóa khỏi site.
- Workspace không lưu proxy hay SSH tunnel của phiên chưa lưu thành site; mở lại thì chương trình đưa phiên đó vào hộp Đăng nhập thay vì nối thẳng. Workspace do 0.1.1 trở về trước ghi không có dấu này, nên hãy lưu lại workspace nếu phiên đi qua proxy.
- URL phiên và mẫu mã sinh ra không kèm mật khẩu thì bỏ hẳn phần đó; khi mở, chương trình sẽ hỏi. Trong URL có `?privatekey=`, phần mật khẩu là passphrase của khóa; mật khẩu gửi máy chủ ghi thêm bằng `;x-PasswordPlain=` trước dấu `@`.
- Đổi giao thức trong hộp Đăng nhập chỉ đổi cổng khi ô cổng trống hoặc đang là cổng mặc định của giao thức cũ.
- Đường dẫn khóa và thư mục cục bộ của site có thể chứa biến dạng `%USERPROFILE%` (Windows). Biến được mở rộng lúc dùng, chữ lưu trong site giữ nguyên.
- Đồng bộ có so thời gian luôn giữ thời gian sửa đổi của tệp, kể cả khi thiết lập truyền tắt nó. Chỉ so kích thước thì theo thiết lập truyền.
- Ô "Độ lệch múi giờ" khi đồng bộ được tính cả lúc đặt giờ cho tệp vừa truyền, nên lần sau không truyền lại. Bản 0.1.2 trở về trước không tính, và đồng bộ hai chiều có thể chép bản cũ đè lên bản vừa sửa. Keep up to Date có ô riêng, điền sẵn theo hộp Đồng bộ của cùng thẻ; `rscp sync` có `--time-offset <giây>`, hoặc lấy từ hồ sơ. Lệnh `synchronize` của script không có độ lệch này, nên đừng dùng nó trên cùng thư mục. Lần đồng bộ đầu tiên bằng bản này có độ lệch khác 0 thì nên bấm xem trước và kiểm danh sách.
- Phần truyền dở chỉ được truyền tiếp với đúng máy chủ và tài khoản đã bắt đầu.
- Hàng đợi được giữ lại chỉ gồm lượt truyền trong hàng đợi. Lượt có cửa sổ tiến độ, đồng bộ, lệnh đang chạy và lượt đã báo lỗi thì không. Trả lời "Ghi đè tất cả" của lần trước không được nhớ.
- Thùng rác phía máy chủ: thùng ghi bằng đường dẫn tương đối thì tính từ thư mục nhà của tài khoản; máy chủ không cho biết thư mục nhà thì phải ghi đường dẫn tuyệt đối. Trên S3, thư mục được chuyển từng tệp nên lâu hơn. Tài khoản chỉ có quyền ghi thì không dùng được thùng cho tệp ghi đè. Chương trình không tự dọn thùng. Chính thư mục thùng và thư mục chứa nó chỉ xóa được bằng `Shift+F8`; thùng không được là `/` hay thư mục nhà. Chuyển (`F6`) từ máy chủ về máy này thì xóa hẳn nguồn, vì bản đủ đã ở máy này. Đồng bộ một thư mục qua liên kết mà thùng nằm trong thư mục thật thì chương trình không nhận ra thùng; hãy ghi hai đường dẫn cùng một kiểu.
- S3 không giữ ngày sửa tệp. WebDAV giữ được nếu máy chủ cho đặt giờ; không thì đồng bộ hai chiều có thể tải ngược tệp về, như WinSCP.
- `Enter` không trả lời thay ở ba chỗ, phải bấm nút: chấp nhận khóa máy chủ, thoát khi còn tài liệu chưa lưu, dừng lượt truyền đang chạy. Câu hỏi tự hiện lên bỏ qua phím trong 0,25 giây đầu. Đang mở hộp thoại mà bấm chuột vào bảng tệp thì hộp chỉ còn nhận `Esc`, tới khi bấm lại vào hộp. Hộp Thuộc tính và Lệnh tùy chỉnh chưa có nút mặc định cho `Enter`.
- Lệnh tùy chỉnh: `!.` đứng trước chữ hoặc số là tên tệp cộng phần đuôi (`!.bak`), còn lại là tên bỏ đuôi. `!/` không có dấu `/` ở cuối. Chưa hỗ trợ `!s`, `!e`, `!@`, `!u`, `!p`, `!k`, `!#`, `!n`, `!^!` và mẫu `` !`lệnh` ``; gặp thì báo lỗi, không chạy.
- Máy chủ chỉ cho SFTP, không cho chạy lệnh: chép trên máy chủ (`cp`, Duplicate) đi qua máy này nên chậm hơn, và báo lỗi nêu tên các mục không chép được (ví dụ tệp thiết bị).
- FTPS không bao giờ truyền dữ liệu dạng rõ. Máy chủ từ chối mã hóa kênh dữ liệu (`PROT P`) thì báo lỗi và dừng.
- Script báo lỗi rõ ràng, không lẳng lặng bỏ qua, với: `-append`, `-preservetime=all`, `-criteria=checksum`, `-newpassword`, `-clientcert`.

## Nâng cấp và quay lại bản cũ

- Bản này đọc nguyên site, khóa máy chủ, tùy chọn và kho mật khẩu của 0.1.0. Lần đầu ghi `sites.json`, nó giữ bản cũ dưới tên `sites.json.before-0.1.1`.
- Muốn quay lại: đóng mọi cửa sổ RustSCP rồi chạy bản 0.1.0; bản cũ vẫn đọc được `sites.json` hiện tại. Muốn lấy lại đúng danh sách trước khi nâng cấp thì chép `sites.json.before-0.1.1` đè lên `sites.json`.
- Từ bản 0.1.1: site S3 chạy http nhập bằng bản cũ bị ghi nhầm là https; hãy nhập lại và chọn ghi đè. Lối tắt Desktop nay ghi tên site kèm thư mục; đổi tên hoặc chuyển thư mục site thì tạo lại lối tắt.
- Script viết cho 0.1.1 cần xem lại nếu nó đọc kết quả in ra: `ls`, `stat` và `/xmllog` nay theo định dạng của WinSCP, `put`/`get` thư mục và `synchronize` in thêm một dòng cho mỗi tệp.
- Script viết cho 0.1.2 cần xem lại nếu nó mở phiên kèm thư mục chưa có: `open` nay báo lỗi ngay và nêu tên thư mục, như WinSCP. Với S3, điều này cũng áp dụng cho "thư mục" chưa có tệp nào; hãy mở phiên ở bucket rồi `put` tới đường dẫn đầy đủ. Bucket không tồn tại thì tới lệnh sau mới lộ ra. Tài khoản S3 chỉ có quyền ghi vẫn mở được phiên.
- Site đã nhập từ WinSCP, PuTTY hoặc FileZilla bằng bản cũ không tự đổi khoảng giữ kết nối và kiểu mã hóa FTP; hãy nhập lại và chọn ghi đè, hoặc sửa tay. Tệp truyền dở do 0.1.2 để lại được truyền lại từ đầu.
- Từ bản 0.2.0: ba thiết lập thùng rác của WinSCP được nhập từ `WinSCP.ini`. Site đã nhập bằng bản cũ thì nhập lại và chọn ghi đè, hoặc đặt tay. Bản cũ đọc được `sites.json` của 0.2.0 nhưng không biết thùng rác, nên sẽ xóa hẳn.
- Nếu sau khi nâng cấp bạn đặt hoặc đổi Master Password thì bản sao trên cũng được mã hóa lại bằng Master Password đó.

## Chạy theo lịch và trong script

- Tác vụ chạy theo lịch nên có `/nointeractiveinput` và kết thúc script bằng `exit`, để chương trình báo lỗi và thoát thay vì đợi người trả lời. Không có tùy chọn này thì câu hỏi Master Password, mật khẩu, mã xác thực và khóa máy chủ trong script hoặc `rscp sync` tự hết hạn sau 10 giây nếu không ai bắt đầu gõ.
- Script dùng site đã lưu khi kho có Master Password: ghi `open "site" -password=<tệp> -passwordsfromfiles`, hoặc chạy với `--master-password-file <tệp>` đứng trước lệnh con (dòng đầu của tệp là Master Password). Chỉ cho tài khoản chạy tác vụ quyền đọc tệp đó. Dùng cùng `/ini=WinSCP.ini` thì đó là Master Password của WinSCP.
- Khóa máy chủ lạ được hỏi trên console khi gõ tay: nhận và lưu, chỉ nhận lần này, hoặc hủy. Khóa khác khóa đã lưu luôn bị từ chối; hãy chấp nhận trong cửa sổ RustSCP hoặc ghi `-hostkey=`.
- `option batch continue`: tệp lỗi được bỏ qua và in ra, script vẫn thoát mã 0 như WinSCP. Cần mã khác 0 khi có tệp lỗi thì dùng `option batch abort`, hoặc tìm `success="false"` và `<failure>` trong tệp `/xmllog`.
- `/xmllog` theo lược đồ của WinSCP: mỗi tệp một `<upload>` hoặc `<download>`, danh sách của `ls` là `<files>`, lỗi nằm trong `<message>`, lệnh hỏng có `<failure>`. Các thẻ riêng `<synchronize>`, `<find>`, `<ln>`, `<rmdir>` và thuộc tính `message="..."` của bản cũ không còn. `get -delete` ghi thêm `<rm>` cho từng tệp và thư mục nguồn đã xóa trên máy chủ. Chương trình không khởi động được (không đọc được script, kho khóa máy chủ hỏng) cũng ghi `<failure>`, nên tệp của lần chạy trước không còn nằm lại. Không ghi `keepuptodate`.
- `/log` ghi nhật ký phiên. `/loglevel=1` thêm chi tiết của RustSCP, `/loglevel=2` thêm chi tiết của thư viện giao thức (với FTP là từng lệnh và trả lời). Mật khẩu được thay bằng `***`; vẫn nên đọc lại nhật ký trước khi gửi cho người khác. `/logsize=5*10M` đổi tên nhật ký thành `.1`, `.2`… khi đạt 10 MB và giữ 5 tệp cũ.
- Cảnh báo của chương trình, ví dụ mất kết nối rồi nối lại, ra stderr và không lẫn vào kết quả lệnh ở stdout.
- Thư mục lưu sẵn của site SFTP, SCP, S3 không mở được thì có cảnh báo và phiên ở thư mục nhà. `cd` không tham số về thư mục nhà, cả khi phiên mở kèm thư mục.
- Các công tắc sau của `winscp.com` chưa có; gặp thì báo lỗi nêu tên công tắc và không chạy script: `/stdout`, `/stdin`, `/xmlgroups`, `/batchsettings`, `/keygen`, `/copyid`, `/fingerprintscan`, `/info`, `/update`, và các công tắc mở cửa sổ (`/newinstance`, `/edit`, `/explore`, `/synchronize`, `/keepuptodate`, `/refresh`, `/defaults`).
- Máy chủ từ chối `-permissions` là lỗi, dù tệp đã tải lên đủ. Muốn bỏ qua thì thêm `-rawtransfersettings IgnorePermErrors=1`.
- `sites.json` không đọc được: có cảnh báo, chỉ lệnh `open` bằng tên site báo lỗi, script dùng URL vẫn chạy.
- Mất kết nối, đăng nhập hỏng và lệnh sai luôn cho mã 1.
- `rscp sync` chép tiếp khi một tệp lỗi. Lượt đó không xóa gì và trả mã 1.
- `rscp sync --list-profiles` liệt kê hồ sơ đồng bộ; `rscp sync --profile <tên>` chạy một hồ sơ, thêm `--dry-run` để chỉ xem. Site của hồ sơ có mật khẩu và kho đặt Master Password thì thêm `--master-password-file <tệp>`.
- Thùng rác phía máy chủ trong script: `-rawsettings DeleteToRecycleBin=1 OverwrittenToRecycleBin=1 RecycleBinPath=<thư mục>`, hoặc mở bằng site đã đặt sẵn. `rm`, `rmdir`, `put`, `synchronize` và `keepuptodate` đều theo.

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
./scripts/package-unix.sh 0.2.0
```

## GitHub Actions

`.github/workflows/rustscp.yml` chạy clippy và toàn bộ test trên Windows, Linux và macOS mỗi khi `rustscp/` đổi. Chạy tay hoặc đẩy nhãn `rustscp-v<phiên bản>` thì có thêm gói cho ba hệ điều hành trong mục Artifacts của lần chạy; không có gì được tự đăng lên Releases.

## Cụm server Docker tuỳ chọn cho kiểm thử ngoài

```powershell
docker compose -f tests/docker-compose.yml up -d
```

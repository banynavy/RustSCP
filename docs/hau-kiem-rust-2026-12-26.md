# Hậu kiểm bản Rust (rustscp) — 26/12/2026

> **Cập nhật 27/12/2026:** cả 42 lỗi nghiêm trọng và cao (nhóm A, B, C, D) đã sửa trong bản 0.1.1. Cả 43 lỗi trung bình đã sửa: `chinh-18`, `luu-06` và `core-17` trong bản 0.1.1, 40 lỗi còn lại trong bản 0.1.2 (28/12/2026). Cả 14 lỗi thấp đã xử lý trong bản 0.1.3 (28/12/2026). Mọi lỗi trong báo cáo này đã đóng. Phần dưới giữ nguyên như lúc hậu kiểm bản 0.1.0; số dòng trong các liên kết là của bản đó.

## Kết quả sửa nhóm thấp (28/12/2026, bản 0.1.3)

- **Đã sửa 12 lỗi;** `luu-18` và `script-14` đã hết từ các đợt trước, nay có phép thử chứng minh.
- **Rà độc lập tìm thêm một lỗi mức cao, có từ 0.1.0, đã sửa:** đồng bộ hai chiều với "Độ lệch múi giờ" khác 0 có thể chép bản cũ đè lên bản vừa sửa mà không hỏi.
- **Test tự động:** 1175 qua, 3 bỏ qua. **Chạy thật** trên exe lấy từ gói: 158 ca của bảy kịch bản đều đúng; chi tiết ở `nhat-ky-2026-12-28.md`.
- **Còn hở:** `open` tới bucket S3 không tồn tại vẫn báo thành công, tới lệnh sau mới lỗi. Tài khoản, máy chủ và thao tác chưa kiểm vẫn như danh sách ở phần dưới.

## Kết quả sửa nhóm trung bình (28/12/2026, bản 0.1.2)

- **Rà lại độc lập:** hai lượt. Lượt đầu nêu 16 điểm, trong đó `chinh-17` còn hở với một kiểu máy chủ FTP; lượt hai chỉ còn một chỗ hở mức thấp ở `core-18`. Tất cả đã sửa.
- **Test tự động:** 1139 qua, 3 bỏ qua.
- **Chạy thật** trên exe lấy từ gói `RustSCP-0.1.2-win64-portable.zip`: đầu-cuối bốn giao thức 94/94, FTP lỗi mạng và tệp dở 18/18, SSH 13/13, console ẩn 5/5, vân tay chứng thư WebDAVS và S3 8/8, đồng bộ có tệp khóa.
- **Chưa kiểm:** `WinSCP.ini` thật có Master Password; thao tác tay trên giao diện; các máy chủ thật nêu ở phần dưới.
- **Phát hiện thêm, chưa giải quyết:** ghi đè liên tiếp nhiều tệp có sẵn trên máy thì phần mềm diệt virus tắt tiến trình giữa chừng (người dùng đã xác nhận). Bản 0.1.1 cũng bị. Chi tiết ở `nhat-ky-2026-12-28.md`.

## Kết quả sửa (27/12/2026)

- **Rà lại độc lập:** bốn người đọc lại từng lỗi trên mã mới. 41 lỗi đã đóng, `core-04` còn hở ở lệnh `rscp sync`; chỗ đó đã sửa và chạy thật đúng.
- **Test tự động:** 803 qua, 0 hỏng, 2 bỏ qua (trước khi sửa: 296).
- **Chạy thật** trên `rscp.exe` lấy từ gói `RustSCP-0.1.1-win64-portable.zip`, máy chủ thử trên máy này:

| Phép thử | Kết quả | Lỗi được kiểm bằng cách chạy thật |
|---|---|---|
| SSH: đường chậm, im lặng, đứt giữa chừng, SCP bị từ chối hoặc đầy đĩa, ghim khóa | 13/13 | `core-05`, `proto-05`, `proto-07`, `proto-10` |
| FTP và FTPS: dùng lại phiên TLS, ngầm định, im lặng, đứt giữa chừng, tệp bị khóa | 12/12 | `core-04`, `core-05`, `proto-06`, `proto-08`, `proto-09` |
| Đồng bộ lại sau khi máy chủ FTP lỗi giữa chừng; thư mục chỉ cho ghi | 6/6 | phát hiện trong lúc sửa |
| Kịch bản đầu-cuối SFTP, FTP, WebDAV, S3 | 94/94 | |
| WebDAV và S3 tải lên 40 giây; S3 khác vùng | đúng | `proto-01`, `proto-11` |
| Keep up to Date: tạo, xóa, đổi tên, sửa, lưu kiểu tệp tạm | 5/5 | `core-01` |
| Phiên FTP đứt rồi tải lên với tệp trên máy chủ mới hơn | đúng | `core-02` |
| Đổi tên sang tên đã có, chỉ đổi hoa thường | 3/3 | `proto-03` (phần giao thức) |
| Kho site: 8 tiến trình cùng ghi, nhập trùng tên, đọc và ghi qua lại với 0.1.0 | 8/8 | `luu-01`, `moi-04` |

- **Bấm thử giao diện bằng chuột và phím thật** với hai máy chủ thử, đúng ở: `proto-03`, `moi-01`, `moi-05`, `chinh-01`, `chinh-04`, `chinh-05`, `chinh-10`, `chinh-11`, `chinh-13`, `chinh-16`, `back-09`, `back-15`, `core-03`, `core-06`, `core-10`, `core-14`, `luu-02`. Các lỗi giao diện còn lại (`chinh-03`, `chinh-12`, `back-10`, `hop-03`, `hop-09`, `luu-03`, `luu-05`, `moi-02`, `moi-03`, `core-07`) kiểm bằng test tự động và đọc mã.
- **Bấm thử còn ra bốn lỗi có từ 0.1.0, chưa nằm trong danh sách, đã sửa:** ô lọc mất tiêu điểm sau chữ đầu; hộp Tùy chỉnh và cửa sổ soạn thảo tự cao dần; nút Add của hộp Lệnh tùy chỉnh xóa trắng nội dung vừa gõ; tự ngắt phiên mà dải thông báo ghi đang kết nối lại.
- **Chưa kiểm:** OpenSSH, vsftpd, ProFTPD, FileZilla Server và Amazon S3 thật; Windows 11 (FTPS với TLS 1.3); Pageant; 2FA; macOS và Linux.

**Còn hở, đã biết:**

- Tệp FTP chép dở chỉ được nhớ khi chương trình còn mở. Đóng rồi mở lại, đồng bộ hai chiều vẫn có thể coi tệp cụt trên máy chủ là bản mới hơn, như WinSCP gốc.
- Sửa tệp bằng trình soạn thảo ngoài: tệp cùng chủ vẫn được thay bằng tệp mới, nên hard link và ACL không giữ được.
- Lệnh tùy chỉnh cục bộ dạng `cmd /c "... "!""` với tên tệp chứa `&`: phần sau dấu `&` bị chạy như một lệnh. Lỗi có từ trước.
- Lệnh cục bộ khi khung Local ở đường dẫn mạng (`\\máy\thư mục`): `cmd` chạy trong thư mục Windows. Lỗi có từ trước.
- Phiên SCP tới tài khoản chỉ cho SFTP có thể treo ở lần liệt kê đầu. Kết luận từ đọc mã.

**Kết luận:** bản Rust chạy được các việc cơ bản nhưng chưa nên dùng thay WinSCP với dữ liệu thật. Còn 4 lỗi nghiêm trọng làm mất tệp mà không cảnh báo và 38 lỗi mức cao. Đợt này chỉ kiểm, chưa sửa dòng mã nào.

| Mức | Số lỗi | Nghĩa là |
|---|---|---|
| Nghiêm trọng | 4 | Mất tệp trong lúc dùng bình thường, không cảnh báo |
| Cao | 38 | Việc thường làm bị hỏng, treo, sai kết quả; hoặc mất dữ liệu trong tình huống ít gặp hơn |
| Trung bình | 43 | Sai trong tình huống ít gặp, hoặc tùy chọn không có tác dụng |
| Thấp | 14 | Còn lại |

Hầu hết là lỗi có từ trước đợt sửa hôm nay.

## Đã kiểm thế nào

- **Test có sẵn:** 296 qua, 0 hỏng, 2 bỏ qua (cần hiện cửa sổ). Clippy không có lỗi, 4 cảnh báo về cách viết. Bộ test này không bắt được lỗi nào trong báo cáo.
- **Chạy thật `rscp.exe` bản phát hành** với máy chủ rclone cục bộ qua SFTP, FTP, WebDAV, S3: đúng ở phần tải lên, tải xuống, ghi tệp ngắn đè tệp dài, tên tiếng Việt, `-delete`, đồng bộ kèm xóa, thư mục gốc không tồn tại, sai mật khẩu, sai khóa máy chủ, chế độ văn bản, giữ ngày giờ. Hai phép thử hỏng ở mỗi giao thức là do tên tệp thử có dấu `;`, vốn là dấu phân cách mặt nạ ở cả bản gốc.
- **FTPS explicit:** chạy đúng với máy chủ thử không đòi dùng lại phiên TLS.
- **Tốc độ SFTP trên máy cục bộ:** tải lên 24 MB/s, tải xuống 50 MB/s, trong lúc máy đang bận việc khác.
- **Giao diện:** 17 ảnh `--audit-screenshots` đều đúng bố cục.
- **Rà mã:** 7 người rà theo mảng, đối chiếu mã C++ gốc; 126 báo cáo gộp còn 94. 6 người khác tìm cách bác bỏ từng mục: 91 đúng, 3 đúng một phần. Họ tìm thêm 5 lỗi mới, thành 99. Mỗi mục ghi rõ "đã chạy" hay "đọc hết đường đi".

**Chưa kiểm:** thao tác tay trên giao diện (các lỗi giao diện đều kết luận từ đọc mã), OpenSSH thật, máy chủ FTPS thật, Amazon S3 thật, Pageant, 2FA thật, macOS và Linux.

## Những điều nhật ký hoặc README nói nhưng chưa đúng

Kiểm 53 khẳng định, 6 chưa đúng hẳn:

- **Tự nối lại khi rớt mạng** (README, và `option reconnecttime` ở mục 15:02): chỉ đúng khi mất kết nối giữa hai lệnh. Rớt giữa lúc đang truyền tệp thì dừng luôn.
- **Hỗ trợ Implicit FTPS** (README): đăng nhập được, nhưng không liệt kê hay truyền được tệp.
- **`copy_remote` lùi về SFTP** (README): chỉ lùi khi máy chủ từ chối chạy lệnh; `cp` báo lỗi thì dừng luôn.
- **Xác thực SSH nhiều phương thức** (mục 15:02): khóa riêng và mật khẩu đã lưu không dùng cùng nhau được.
- **Ctrl+C/Ctrl+V** (mục 14:47): đúng ở khung tệp, còn hộp Đăng nhập thì Ctrl+V vẫn là phím chết.

## Thứ tự sửa đề xuất

1. **Nhóm A và B** (mất hoặc sai dữ liệu). Nhiều lỗi chung gốc: thao tác ghi đè, đổi tên, xóa không đi qua một chỗ xác nhận chung; trình soạn thảo coi "đã gửi lệnh" là "đã lưu".
2. **Nhóm C** (kết nối, truyền tệp). Sửa phân loại lỗi trước, vì mất kết nối đang bị biến thành `NotFound` hoặc `Io`, rồi mới thêm truyền lại tự động.
3. **Nhóm D**, rồi mức trung bình và thấp.

**Tạm tránh cho tới khi sửa xong:** Keep up to Date trên thư mục có người khác cùng sửa; sửa tệp trên 16 MB bằng trình soạn thảo trong; đổi tên hoặc di chuyển sang tên đã có; đăng nhập máy khác khi cửa sổ soạn thảo còn mở; chạy hai cửa sổ RustSCP cùng lúc.

## Nhóm nghiêm trọng và cao

### A. Nghiêm trọng: mất dữ liệu không cảnh báo

#### proto-03 — Đổi tên hoặc di chuyển tệp trong giao diện sang tên đã có thì tệp cũ mất ngay, không hỏi; qua FTP trên máy chủ Windows, chỉ đổi chữ hoa thường cũng có thể làm mất tệp.

- **Mã:** [rscp-gui/src/backend.rs:835](../rustscp/crates/rscp-gui/src/backend.rs#L835). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Chỉ GUI bị; lệnh `mv` trong script dùng overwrite=false và báo `Already exists` (đã chạy). WinSCP gốc cũng xóa đích trước khi đổi tên với SFTP và FTP trên IIS (Terminal.cpp:5044-5054), nhưng chỉ sau khi người dùng đồng ý, nên lỗi chính là không hỏi. Kéo thả trong khung Remote có hộp nhập đường dẫn đích, nhưng hộp đó không nói gì về tệp trùng.
- **Bản gốc:** source/core/Terminal.cpp:4943-4970 hỏi FILE_OVERWRITE trước khi đổi tên đè; source/core/FtpFileSystem.cpp:2569-2588 chỉ gửi RNFR/RNTO, không xóa đích.
- **Cách sửa:** GUI gọi rename với overwrite=false, gặp AlreadyExists thì hỏi người dùng. FTP: thử RNFR/RNTO trước, chỉ xóa đích khi máy chủ từ chối vì trùng tên và người dùng đã đồng ý. *Người kiểm chứng:* Đúng: gọi overwrite=false trước, gặp AlreadyExists thì hỏi. Tên chỉ khác hoa thường phải đi đường riêng, vì trên máy chủ không phân biệt hoa thường `stat` đích sẽ thấy chính tệp nguồn.

#### core-01 — Đang bật Keep up to Date, chỉ cần tạo hay đổi tên một tệp trong thư mục con là cả thư mục con đó bị tải lên lại, đè mất bản mới hơn trên máy chủ mà không hỏi.

- **Mã:** [rscp-core/src/sync.rs:1360](../rustscp/crates/rscp-core/src/sync.rs#L1360). **Chứng cứ:** đã chạy.
- **Giới hạn:** Xóa tệp không gây ra lỗi này trong 2 lần thử. Lưu đè tại chỗ chỉ tải đúng tệp đó. Tạo tệp ngay ở thư mục gốc đang theo dõi cũng không sao. Lỗi chỉ xảy ra khi tạo tệp, đổi tên hoặc lưu kiểu tệp tạm bên trong thư mục con.
- **Chạy lại:** Phiên chính chạy lại 5 kiểu thao tác: đổi tên và lưu kiểu tệp tạm bị lần nào cũng thấy; lưu đè tại chỗ cũng bị trong một lần thử 4 lượt lưu; tạo tệp thì lần thử này không bị. NTFS báo thay đổi của thư mục không đều, nên lỗi lúc có lúc không.
- **Bản gốc:** source/core/Script.cpp:2170-2172 và source/forms/CustomScpExplorer.cpp:6085-6106: mỗi thay đổi chỉ chạy Synchronize(smRemote, spNoRecurse) cho đúng thư mục đó, có so thời gian (Terminal.cpp:6536-6547), nên tệp mới hơn trên máy chủ được giữ.
- **Cách sửa:** Chỉ duyệt đệ quy khi thư mục vừa được tạo hoặc đổi tên tới (Create, Modify(Name)). Với Modify của thư mục đã có thì bỏ qua, hoặc so sánh một cấp như SyncEngine rồi mới tải. *Người kiểm chứng:* Đúng hướng, nên chọn cách so sánh một cấp theo thời gian như bản gốc, vì cách này còn bù được tệp tải lỗi trước đó; nếu chỉ bỏ qua Modify của thư mục thì lỗi 'không thử lại' (mục missed) còn nguyên.

#### chinh-03 — F4 mở tệp lớn hơn 16 MB, sửa một chữ rồi Ctrl+S: tệp chỉ còn 16 MB đầu, phần sau mất hẳn mà chương trình vẫn báo Saved.

- **Mã:** [rscp-gui/src/backend.rs:2315](../rustscp/crates/rscp-gui/src/backend.rs#L2315). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Đúng hết. Dấu hiệu duy nhất là một dòng vàng trong thẻ nhật ký ghi 'opened truncated preview'. Tệp trên 16 MB sửa bằng trình soạn trong không phải việc hằng ngày, nhưng hễ lưu là chắc chắn mất phần đuôi.
- **Bản gốc:** Tệp lớn thì hỏi xác nhận rồi nạp đủ, không cắt: source/forms/Editor.cpp:1468-1482.
- **Cách sửa:** Tệp vượt ngưỡng thì không mở bằng trình soạn trong (hỏi và chuyển sang trình soạn ngoài), hoặc truyền cờ truncated và khóa Lưu. *Người kiểm chứng:* Đúng: truyền cờ truncated và khóa cả Lưu lẫn Lưu thành, hoặc từ chối mở. Phải sửa cả nhánh cục bộ, và cả hai hàm đọc cùng kiểu ở backend.rs:315 và 1338.

#### moi-01 — Mở tệp trên máy A bằng trình soạn thảo trong, rồi dùng chính thẻ đó đăng nhập máy B và bấm Ctrl+S: nội dung của máy A đè lên tệp cùng đường dẫn trên máy B, không hỏi, và báo Saved.

- **Mã:** [rscp-gui/src/app.rs:8741](../rustscp/crates/rscp-gui/src/app.rs#L8741). **Chứng cứ:** đọc hết đường đi (người kiểm chứng và phiên chính).
- **Giới hạn:** Tài liệu chỉ nhớ `owner_tab_id` và đường dẫn. Lỗi 'New Session dùng lại thẻ' (chinh-11) làm tình huống này dễ gặp.
- **Cách sửa:** Gắn tài liệu với phiên (mã kết nối), không khớp thì chặn lưu và hỏi; đóng hoặc tách tài liệu khi thẻ đổi máy chủ.

### B. Cao: có thể mất hoặc sai dữ liệu

#### chinh-01 — Xem trước đồng bộ ở thư mục a rồi đóng hộp, sang thư mục b mở lại và bấm Đồng bộ: danh sách của a được chạy trên b, có thể xóa và ghi đè tệp chưa hề so sánh.

- **Mã:** [rscp-gui/src/app.rs:3361](../rustscp/crates/rscp-gui/src/app.rs#L3361). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Lỗi có thật, nhưng 'critical' hơi quá: danh sách cũ hiện rõ tên tệp và người dùng phải tự bấm Thực hiện mà không bấm Xem trước. Phần xóa chỉ có khi đã bật xóa tệp thừa. Còn hai đường khác dẫn tới cùng lỗi: bấm Xem trước lần hai rồi bấm Thực hiện trong lúc đang quét, và đăng nhập máy chủ khác trong cùng thẻ (tab_id không đổi nên danh sách không bị xóa).
- **Bản gốc:** Mỗi lần đồng bộ đều quét lại rồi mới dựng danh sách của đúng hai thư mục đó: source/forms/CustomScpExplorer.cpp:6671-6781.
- **Cách sửa:** Lưu gốc kèm danh sách, chỉ đổi gốc khi bấm Xem trước. Mở hộp ở thư mục khác thì xóa danh sách. Thêm gốc vào SyncChecklistReady và bỏ kết quả lệch gốc. *Người kiểm chứng:* Đúng hướng: xóa checklist khi mở hộp hoặc bấm Xem trước, và gắn cặp gốc vào SyncChecklistReady; ít rủi ro.

#### core-02 — Phiên FTP bị đứt rồi nhấn F5 tải lên thì tệp trên máy chủ bị đè mà không có hộp hỏi, còn tải xuống thì báo sai là không tìm thấy tệp.

- **Mã:** [rscp-core/src/transfer.rs:875](../rustscp/crates/rscp-core/src/transfer.rs#L875). **Chứng cứ:** đã chạy.
- **Giới hạn:** Mức critical hơi quá: RustSCP gửi NOOP mỗi 30 giây theo mặc định nên ít khi đứt chỉ vì để rảnh. Lỗi cần máy chủ ngắt, máy ngủ hoặc đổi mạng. Báo cáo còn thiếu: tải xuống báo 'Path not found' và gọi lần hai vẫn lỗi, vì stat không bao giờ kích hoạt nối lại, phải liệt kê thư mục mới hết.
- **Chạy lại:** Phiên chính chạy lại: đúng, tệp mới hơn trên máy chủ bị đè dù có `-neweronly`.
- **Bản gốc:** source/core/Terminal.cpp:3182-3340: luôn xác nhận hoặc so thời gian trước khi ghi đè; mất kết nối thì mở lại phiên rồi thử lại (Terminal.cpp:7771-7801).
- **Cách sửa:** Trong stat (và lstat) của FTP, trả ConnectionLost khi gặp FtpError::ConnectionError, chỉ trả NotFound khi máy chủ thật sự trả lời 550. Ở transfer.rs:875 chỉ coi NotFound là 'chưa có tệp', lỗi khác thì dừng. *Người kiểm chứng:* Đúng, cần sửa cả hai chỗ; ở transfer.rs:875 chỉ coi NotFound là chưa có tệp, vì WebDAV trả lỗi 5xx cho PROPFIND dưới dạng Protocol (webdav/lib.rs:190) cũng đang bị hiểu là chưa có tệp.

#### moi-02 — Bấm 'Ghi đè tất cả' cho một lượt truyền thì mọi lượt khác thêm vào khi hàng đợi còn chạy cũng ghi đè luôn, không hỏi; 'Bỏ qua tất cả' thì các tệp mới lẳng lặng không được chép.

- **Mã:** [rscp-core/src/queue.rs:647](../rustscp/crates/rscp-core/src/queue.rs#L647). **Chứng cứ:** đọc hết đường đi (người kiểm chứng và phiên chính).
- **Cách sửa:** Tạo ô nhớ lựa chọn riêng cho từng thao tác của người dùng, không dùng chung theo hàng đợi.

#### chinh-04 — Sửa tệp máy chủ, ngắt phiên rồi Ctrl+S: dấu chưa lưu biến mất nhưng không ghi gì và không báo; đóng cửa sổ là mất phần sửa.

- **Mã:** [rscp-gui/src/app.rs:8748](../rustscp/crates/rscp-gui/src/app.rs#L8748). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Phần im lặng hoàn toàn chỉ xảy ra khi người dùng chủ động ngắt phiên; tùy chọn tự ngắt khi hàng đợi rỗng mặc định tắt. Khi máy chủ từ chối ghi thì có hộp lỗi, nhưng tài liệu vẫn bị coi là đã lưu nên đóng không bị hỏi.
- **Bản gốc:** Phiên đã đóng thì hỏi nối lại hoặc báo lỗi EDIT_SESSION_CLOSED2: source/forms/CustomScpExplorer.cpp:4002-4078.
- **Cách sửa:** Thêm sự kiện kết quả ghi (ok/lỗi), chỉ mark_saved khi ok. Phiên không còn thì trả lỗi rõ ràng. *Người kiểm chứng:* Đúng, nhưng sự kiện kết quả phải kèm đúng nội dung đã gửi: gọi mark_saved lúc nhận kết quả sẽ coi cả chữ gõ thêm trong lúc chờ là đã lưu.

#### core-06 — Sửa tệp máy chủ bằng trình soạn thảo ngoài mà tải lên thất bại thì không có hộp báo, đóng thẻ hay bấm Reconnect là bản sửa bị xóa luôn.

- **Mã:** [rscp-core/src/editor.rs:175](../rustscp/crates/rscp-core/src/editor.rs#L175). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Mức critical là quá: cần tải lên lỗi và người dùng không nhìn bảng nhật ký, và nếu trình soạn thảo còn mở thì nội dung vẫn còn trong đó. PENDING_EDITORS của bản gốc chỉ hỏi khi thoát chương trình, không phải khi đóng thẻ, nhưng bản gốc dùng trình quản lý chung nên đóng phiên không xóa tệp tạm.
- **Bản gốc:** source/windows/EditorManager.cpp:588-597 ném lỗi ra cho người dùng thấy; source/forms/CustomScpExplorer.cpp:5687-5693 cảnh báo PENDING_EDITORS trước khi đóng.
- **Cách sửa:** Lỗi tải lên phải hiện hộp thoại có Retry. Trước khi ngắt phiên, nếu có tệp chưa tải được hoặc còn mở thì hỏi, và giữ lại tệp tạm chưa đồng bộ. *Người kiểm chứng:* Đúng; quan trọng nhất là ghi lỗi mức Error và không xóa thư mục tạm khi còn tệp chưa tải lên được, EditorManager nên sống qua các lần nối lại.

#### core-03 — Sửa bằng trình soạn thảo ngoài, bấm lưu lần hai khi lần một còn đang tải lên thì bản sau không lên máy chủ mà nhật ký vẫn báo đã tải.

- **Mã:** [rscp-core/src/editor.rs:162](../rustscp/crates/rscp-core/src/editor.rs#L162). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Lần lưu thứ hai phải rơi vào lúc đang tải (từ khoảng 0,3 giây sau lần lưu đầu tới khi tải xong). Tệp nhỏ trên mạng nhanh thì hiếm gặp. Chỉ ảnh hưởng trình soạn thảo ngoài, mặc định F4 mở trình soạn trong.
- **Bản gốc:** source/windows/EditorManager.cpp:526-532 đặt Reupload = true khi tệp đổi trong lúc tải; 417-421 tải lại ngay khi xong; 567 ghi dấu thời gian lấy trước khi tải.
- **Cách sửa:** Gán last_synced = current_stamp (dấu lấy trước khi tải). Nếu dấu sau khi tải khác thì tải lại ngay. *Người kiểm chứng:* Đúng: gán last_synced bằng dấu trước khi tải là đủ để sự kiện đang chờ tự kích hoạt lần tải sau; nên so lại dấu sau khi tải để chắc chắn.

#### chinh-16 — Đang sửa dở một tệp mà bấm Ctrl+R, nhấp đúp lại chính tệp đó, đóng thẻ phiên hoặc thoát chương trình: phần sửa mất mà không được hỏi.

- **Mã:** [rscp-gui/src/app.rs:4316](../rustscp/crates/rscp-gui/src/app.rs#L4316). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Khi cửa sổ soạn thảo đang mở, phím tắt của khung bị khóa (app.rs:2391, 2707) nên F4, Ctrl+W, F10 không gây lỗi; phải dùng chuột: nút F4, nhấp đúp, menu chuột phải, nút X của thẻ hoặc của cửa sổ. Đóng thẻ chỉ mất khi có từ hai thẻ trở lên. Nút đóng của chính trình soạn thì có hỏi.
- **Bản gốc:** Khi thoát: CanCloseQueue rồi CloseInternalEditors hỏi từng tài liệu: source/forms/CustomScpExplorer.cpp:5664-5674.
- **Cách sửa:** Trong close_tab và khi thoát, có tài liệu dirty thì mở trình soạn ở trạng thái confirm_discard và hoãn đóng. Thoát thì hỏi thêm nếu hàng đợi còn chạy. *Người kiểm chứng:* Đúng: tài liệu dirty thì chỉ đưa lên trước, không nạp lại; Reload, đóng thẻ và thoát phải hỏi. Cần hoãn đóng thẻ cho tới khi có câu trả lời.

#### back-09 — Double-click một liên kết trỏ tới tệp mã GBK, TCVN3 hoặc Windows-1252, sửa rồi lưu, thì mọi chữ có dấu trong tệp trên máy chủ hỏng vĩnh viễn.

- **Mã:** [rscp-gui/src/backend.rs:327](../rustscp/crates/rscp-gui/src/backend.rs#L327). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Người dùng thấy ký tự thay thế trong trình soạn thảo trước khi lưu, nên không hoàn toàn im lặng; bấm Reload thì đọc lại đúng. F4 trên liên kết không bị vì đi qua ReadFileForEditor, chỉ double-click hoặc Enter mới bị. Nhánh này còn bỏ qua tùy chọn hành động double-click và trình soạn thảo ngoài.
- **Cách sửa:** Cho OpenRemoteSymlink dùng chung đường ReadFileForEditor/decode_editor_bytes, bỏ RemoteTextLoaded và LocalTextLoaded. *Người kiểm chứng:* Đúng: sau khi cd thất bại thì đi cùng đường với tệp thường. Lưu ý hàm này có bản cắt 16 MB riêng (backend.rs:318-326); nếu chỉ sửa lỗi cắt tệp ở 2315 thì mở qua liên kết vẫn mất đuôi tệp.

#### moi-04 — Nhập lại WinSCP.ini để lấy thêm site mới thì mọi site trùng tên bị thay bằng bản trong INI: mất mật khẩu, dấu trang, ghi chú đã lưu trong RustSCP, không cảnh báo.

- **Mã:** [rscp-storage/src/sites.rs:897](../rustscp/crates/rscp-storage/src/sites.rs#L897). **Chứng cứ:** đã chạy (người kiểm chứng và phiên chính).
- **Cách sửa:** Site đã có thì mặc định bỏ qua như bản gốc, hoặc cho chọn từng site.

#### luu-01 — Mở hai cửa sổ RustSCP, lưu site ở cửa sổ này rồi đóng thẻ hoặc lưu gì đó ở cửa sổ kia thì site vừa lưu biến mất mà không báo.

- **Mã:** [rscp-storage/src/sites.rs:828](../rustscp/crates/rscp-storage/src/sites.rs#L828). **Chứng cứ:** đã chạy.
- **Giới hạn:** Phần hai cửa sổ GUI chỉ đọc code, chưa chạy. Với known_hosts.json hậu quả nhẹ: chỉ bị hỏi lại khóa máy chủ.
- **Bản gốc:** Chỉ ghi site có Modified (core/SessionData.cpp:4951), mỗi site một khóa riêng; nạp lại danh sách bằng StoredSessions->Reload() trước khi dùng (windows/TerminalManager.cpp:1797, forms/NonVisual.cpp:1387 và 1512)
- **Cách sửa:** Khi lưu: lấy khóa tệp, đọc lại tệp, áp riêng thay đổi của site vừa sửa rồi mới ghi. Làm tương tự cho known_hosts.json. *Người kiểm chứng:* Hướng sửa đúng; phải áp riêng từng thay đổi, kể cả xóa site, và phải nhận ra cửa sổ kia vừa đổi Master Password, nếu không sẽ ghi blob mã hóa bằng khóa cũ.

#### luu-02 — Chưa đặt Master Password mà gõ gì đó rồi bấm Mở khóa thì chương trình báo thành công, site cũ hết đọc được và site lưu mới bị khóa bằng chuỗi vừa gõ.

- **Mã:** [rscp-gui/src/dialogs.rs:3628](../rustscp/crates/rscp-gui/src/dialogs.rs#L3628). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Không phải mất hẳn trong mọi trường hợp. Lần mở sau, gợi ý 'Nhập Master Password rồi bấm Mở khóa' vẫn hiện và gõ lại đúng chuỗi cũ thì đọc được. Chỉ mất thật khi gõ nhầm hoặc quên chuỗi. Site cũ đọc lại được sau khi khởi động lại.
- **Bản gốc:** Chỉ hỏi khi UseMasterPassword và bắt buộc qua ValidateMasterPassword (windows/WinConfiguration.cpp:1935-1941, windows/ConsoleRunner.cpp:1992-2012)
- **Cách sửa:** Ẩn hoặc khóa ô này khi has_master_password() là false; không gọi vault.unlock nếu chưa kiểm được với verifier. *Người kiểm chứng:* Đúng hướng nhưng phải làm cùng luu-05: hiện nay đây là cách duy nhất để đọc bản sao lưu lấy từ máy có Master Password, khóa ô này mà chưa kèm verifier thì mất luôn cách đó.

#### luu-03 — Đã đặt Master Password, mở lại chương trình và lưu site trước khi bấm Mở khóa thì mật khẩu đó không được Master Password bảo vệ, mở khóa xong lại không đọc được.

- **Mã:** [rscp-gui/src/app.rs:449](../rustscp/crates/rscp-gui/src/app.rs#L449). **Chứng cứ:** đã chạy.
- **Giới hạn:** Chữ 'mãi' chỉ đúng trong phiên đã mở khóa: khởi động lại mà chưa mở khóa thì các site đó đọc được. Mật khẩu không mất, nhưng tệp lẫn hai khóa và không đổi hay gỡ Master Password được nữa cho tới khi nhập lại mật khẩu các site đó.
- **Bản gốc:** windows/WinConfiguration.cpp:1849-1856 và windows/CustomWinConfiguration.cpp:387-396: đang dùng Master Password mà chưa nhập thì hỏi trước khi mã hóa
- **Cách sửa:** Khởi động bằng Vault::new_locked() khi has_master_password(); hỏi Master Password trước khi lưu, nhập hay mở site có bí mật. *Người kiểm chứng:* Đúng; phải kèm chỗ hỏi Master Password lúc lưu, nhập và mở site cho cả GUI lẫn rscp.exe, nếu không két khóa sẽ làm các lệnh này báo lỗi. Tệp đã lẫn khóa cần thử cả hai khóa.

#### luu-05 — Xuất bản sao lưu rồi cài lại Windows hoặc đổi máy thì nhập lại vẫn báo thành công nhưng mọi mật khẩu đã lưu không dùng được.

- **Mã:** [rscp-storage/src/sites.rs:1299](../rustscp/crates/rscp-storage/src/sites.rs#L1299). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** README (mục Cấu hình portable) có ghi kho DPAPI chỉ mở được bằng đúng tài khoản Windows, nhưng trên giao diện xuất không có cảnh báo. Nếu đã đặt Master Password thì sau khi nhập vẫn mở được bằng cách gõ đúng mật khẩu đó (nhờ lỗ hổng luu-02).
- **Bản gốc:** core/Configuration.cpp:500-522 (Export) và 533 trở đi (Import): INI chứa mật khẩu dạng giải mã lại được trên máy khác, kèm FMasterPasswordVerifier (windows/WinConfiguration.cpp:1268)
- **Cách sửa:** Khi xuất, hỏi một mật khẩu và mã hóa lại bí mật bằng mật khẩu đó kèm verifier. Khi nhập, thử giải mã trước, giữ bí mật cũ nếu không mở được và báo số site bị mất mật khẩu. *Người kiểm chứng:* Đúng hướng; cách ít việc nhất là đưa master_password_verifier vào bản sao lưu, bắt đặt mật khẩu khi chưa có, và không thay mật khẩu đang dùng bằng blob không giải mã được.

#### core-07 — Đồng bộ về máy kèm xóa tệp thừa thì tệp cục bộ bị xóa vĩnh viễn, dù tùy chọn Thùng rác đang bật.

- **Mã:** [rscp-core/src/sync.rs:557](../rustscp/crates/rscp-core/src/sync.rs#L557). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Người dùng phải tự tích 'Xóa tập tin thừa' và danh sách xem trước liệt kê từng tệp sẽ xóa, có ô bỏ chọn. Mất mát xảy ra khi chọn nhầm thư mục hoặc bỏ sót trong danh sách. Script của bản gốc cũng xóa thẳng nên chỉ GUI cần sửa.
- **Bản gốc:** source/core/Terminal.cpp:6957-6959 → DeleteLocalFiles → OnDeleteLocalFile; source/windows/TerminalManager.cpp:237 và 1286 dùng WinConfiguration->DeleteToRecycleBin (mặc định true, WinConfiguration.cpp:537).
- **Cách sửa:** Thêm vào SyncOptions một hàm hoặc cờ xóa cục bộ do GUI cung cấp, dùng move_to_trash khi use_recycle_bin bật. *Người kiểm chứng:* Đúng; truyền hàm xóa từ GUI vào, giữ xóa thẳng cho script, và nếu đưa vào Thùng rác thất bại thì phải báo lỗi chứ không tự xóa hẳn.

#### chinh-05 — Bấm Shift+F8 ở khung Local: hộp xác nhận nói tệp sẽ vào Thùng rác nhưng thực tế bị xóa vĩnh viễn.

- **Mã:** [rscp-gui/src/app.rs:8524](../rustscp/crates/rscp-gui/src/app.rs#L8524). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Đúng hết, kể cả việc Shift+Delete là phím chết trên Windows (egui-winit 0.35 lib.rs:1001-1003 và 1394-1397 đổi nó thành Event::Cut, không nơi nào trong GUI xử lý). Người cố ý bấm Shift+F8 vốn muốn xóa hẳn, nên người chịu thiệt chủ yếu là người bấm nhầm và tin vào câu trong hộp.
- **Bản gốc:** Câu hỏi chọn theo chính cờ Recycle đã đảo: source/forms/CustomScpExplorer.cpp:2952-2983.
- **Cách sửa:** Đưa use_trash vào DeleteConfirmState và dùng nó khi dựng câu cảnh báo. *Người kiểm chứng:* Đúng và nhỏ: thêm use_trash vào DeleteConfirmState hoặc truyền pending_delete.use_trash; bắt Event::Cut kèm Shift cho Shift+Delete.

#### hop-03 — Có lệnh riêng kiểu rm -rf ! mà bấm phím tắt khi chưa chọn tệp nào thì xóa cả thư mục đang mở, không hỏi lại.

- **Mã:** [rscp-gui/src/app.rs:3918](../rustscp/crates/rscp-gui/src/app.rs#L3918). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Chỉ mất dữ liệu với lệnh phá hủy do người dùng tự thêm; sáu lệnh có sẵn (tar, du, tail, grep, stat) không xóa gì. Vùng chọn rỗng dễ gặp vì luôn bị xóa khi vào thư mục mới (app.rs:1893-1911). Ngoài ra AnyFileSelected của bản gốc tính cả tệp đang có con trỏ, RustSCP không có khái niệm này.
- **Bản gốc:** source/forms/CustomScpExplorer.cpp:2001-2006: lệnh có mẫu tệp chỉ bật khi AnyFileSelected đúng, ngược lại trả 0 (mờ đi).
- **Cách sửa:** Bỏ hai nhánh push thư mục. Nếu mẫu có !, !&, !. mà vùng chọn rỗng thì không chạy và báo cần chọn tệp; làm mờ mục menu tương ứng. *Người kiểm chứng:* Đúng; chỉ chặn với !, !& và !., vẫn cho chạy lệnh chỉ dùng !/ hoặc không có mẫu, và phải chặn cả nút Run trong hộp quản lý lệnh (đặt kiểm tra trong run_custom_command là đủ).

#### hop-09 — Chỉnh thiết lập truyền tải cho một lần F5 thì thiết lập đó dính luôn cho mọi lần sau và mọi lần đồng bộ, dễ chép thiếu tệp hoặc hỏng tệp nén, ảnh.

- **Mã:** [rscp-gui/src/app.rs:8804](../rustscp/crates/rscp-gui/src/app.rs#L8804). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Hộp F5 có hiện kiểu truyền, tiếp tục, giữ thời gian và cách ghi đè trong dòng tóm tắt, nên chế độ Văn bản còn sót thì F5 lần sau nhìn thấy được; hộp Đồng bộ thì không hiện gì. Trường hợp dễ dính và kín hơn báo cáo nêu là bộ lọc tệp hoặc giới hạn tốc độ: không hiện ở đâu, hôm sau chép cả thư mục sẽ lẳng lặng thiếu tệp. Khi tải lên ở chế độ Văn bản, bản cục bộ vẫn nguyên, chỉ bản trên máy chủ hỏng.
- **Bản gốc:** source/forms/Copy.cpp:411-416: chỉ ghi DefaultCopyParam khi người dùng chọn dùng lại cho lần sau (cooSaveSettings); GUIConfiguration->CurrentCopyParam giữ nguyên.
- **Cách sửa:** Từ hộp Copy thì sửa một bản sao gắn với PendingTransfer, chỉ lưu khi người dùng tích "dùng cho lần sau". Nạp đủ upload_chmod và resume khi mở hộp, và liệt kê mọi giá trị khác mặc định trong dòng tóm tắt. *Người kiểm chứng:* Đúng; làm bản sao gắn với PendingTransfer thì phải truyền nó vào cả execute_transfer và start_foreground_transfer, và nút mẫu 'Mặc định' nên đặt lại cả bộ lọc, quyền, tốc độ (hiện dialogs.rs:8208-8214 không làm).

#### moi-03 — Đang bật Keep up to Date, tệp nào tải lên lỗi một lần (mạng chớp, tệp bị khóa) thì bị bỏ hẳn; GUI chỉ ghi nhật ký mức Info.

- **Mã:** [rscp-core/src/sync.rs:1523](../rustscp/crates/rscp-core/src/sync.rs#L1523). **Chứng cứ:** đã chạy (người kiểm chứng).
- **Cách sửa:** Giữ tệp lỗi lại để thử ở lượt sau, báo lỗi mức Error.

### C. Cao: kết nối và truyền tệp

#### proto-01 — Tải lên WebDAV bất kỳ tệp nào mất quá 30 giây là luôn thất bại và có thể để lại tệp cụt trên máy chủ; S3 cũng hỏng khi đường lên chậm.

- **Mã:** [rscp-proto-webdav/src/lib.rs:61](../rustscp/crates/rscp-proto-webdav/src/lib.rs#L61). **Chứng cứ:** đã chạy.
- **Giới hạn:** Mức critical hơi quá vì chương trình có báo lỗi. Tệp cũ bị cắt cụt chỉ thấy trên rclone; máy chủ ghi qua tệp tạm (nginx, Nextcloud) thường giữ được bản cũ, phần này chưa thử. S3 chỉ hỏng khi một phần 5 MiB mất quá 30 giây (dưới khoảng 170 KB/s cho mỗi tệp). Tăng Timeout của site là cách né tạm.
- **Chạy lại:** Phiên chính chạy lại WebDAV: đứt ở giây 30,2; tệp trên máy chủ từ 3.000 byte thành 1.474.500 byte (bản đầy đủ là 1.945.600). S3 với giới hạn tốc độ 48 KB/s trong 39,8 giây thì vẫn qua.
- **Bản gốc:** source/core/WebDAVFileSystem.cpp:1376 dùng ne_put; thời hạn của neon chỉ tính lúc chờ đọc phản hồi, không tính thời gian gửi thân.
- **Cách sửa:** Bỏ read_timeout ở client dùng cho PUT/POST có thân lớn; thay bằng thời hạn không có tiến triển, chỉ tính khi không đẩy được byte nào, và thời hạn riêng cho lúc chờ phản hồi sau khi gửi xong. *Người kiểm chứng:* Đúng hướng: bỏ read_timeout cho PUT/POST có thân lớn, thay bằng hạn không có tiến triển và hạn chờ phản hồi. Nên xem lại luôn `.timeout(metadata_timeout)` 30 giây tổng của CompleteMultipartUpload, COPY và MOVE.

#### core-05 — Mạng chớp một giây giữa lúc đang truyền tệp lớn là tệp đó báo lỗi và script dừng, dù README nói tự nối lại.

- **Mã:** [rscp-core/src/transfer.rs:2393](../rustscp/crates/rscp-core/src/transfer.rs#L2393). **Chứng cứ:** đã chạy.
- **Giới hạn:** Phần đã tải không mất: trong GUI bấm Retry thì truyền tiếp từ .filepart. Tuy vậy với thư mục thì Retry duyệt lại từ đầu và hỏi ghi đè lại.
- **Chạy lại:** Phiên chính chạy lại bằng cách cắt kết nối giữa chừng, `option reconnecttime 20`: `put` và `get` đều dừng sau chưa tới 1 giây.
- **Bản gốc:** source/core/Terminal.cpp:7771-7801 (SourceRobust) và 8353-8400 (SinkRobust): mở lại phiên rồi truyền tiếp với tfAutoResume.
- **Cách sửa:** Bọc truyền một tệp trong vòng thử lại: lỗi I/O của phía máy chủ thì gọi nối lại, chạy lại tệp với Resume, không hỏi ghi đè lần nữa. *Người kiểm chứng:* Đúng hướng, nhưng phải tách lỗi đọc/ghi phía cục bộ khỏi lỗi mạng (hiện đều là CoreError::Io), và FTP không dùng .filepart khi tải lên, ASCII, WebDAV, S3 thì phải có cách truyền lại riêng.

#### core-04 — Tải hay đồng bộ một thư mục mà có một tệp đang bị chương trình khác khóa thì mọi tệp phía sau không được chép.

- **Mã:** [rscp-core/src/transfer.rs:1699](../rustscp/crates/rscp-core/src/transfer.rs#L1699). **Chứng cứ:** đã chạy.
- **Giới hạn:** Với chế độ batch mặc định (abort) bản gốc cũng dừng ở tệp lỗi đầu. Khác biệt chỉ nằm ở batch continue và ở GUI, nơi bản gốc cho chọn Skip hoặc Skip all.
- **Bản gốc:** source/core/Terminal.cpp:7853-7879: ESkipFile của một tệp chỉ được ghi nhật ký rồi chuyển sang tệp kế tiếp; GUI cho chọn Skip, Skip all hoặc Retry.
- **Cách sửa:** Trong vòng duyệt thư mục và execute_checklist, gom lỗi của từng tệp (trừ Cancelled và ConnectionLost), làm tiếp, cuối cùng trả lỗi tổng hợp hoặc hỏi Skip/Retry qua hook. *Người kiểm chứng:* Đúng; phải giữ dừng ngay với Cancelled và ConnectionLost, và khi Move thì không xóa thư mục nguồn còn tệp lỗi (remove_dir không đệ quy hiện đã an toàn).

#### core-10 — Bấm Ngắt hoặc đóng thẻ khi hàng đợi còn việc thì chương trình tự đăng nhập lại và truyền tiếp, không còn chỗ nào để hủy ngoài thoát chương trình.

- **Mã:** [rscp-core/src/queue.rs:109](../rustscp/crates/rscp-core/src/queue.rs#L109). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Hộp hỏi ghi đè của các mục này vẫn hiện ra, nên không hoàn toàn vô hình khi trùng tên. Với FTP thì sau khi ngắt, stat trả NotFound (core-02) nên mục tải lên còn đè tệp mà không hỏi.
- **Bản gốc:** source/forms/CustomScpExplorer.cpp:5459-5466: còn mục trong hàng đợi thì hỏi PENDING_QUEUE_ITEMS2 trước khi đóng.
- **Cách sửa:** Trong Disconnect gọi queue.cancel_all() và đánh dấu phiên đã đóng để không nối lại; dùng Weak cho q_ref. Hỏi người dùng nếu hàng đợi chưa rỗng. *Người kiểm chứng:* Đúng, cần đủ ba phần: cancel_all khi ngắt, cờ đã đóng trong ReconnectingFileSystem, Weak cho q_ref; Connect đè cùng thẻ cũng phải đi qua đường này.

#### proto-04 — Hủy hoặc đứt một lượt truyền FTP xong, các lệnh sau trong cùng phiên đọc nhầm kết quả của lệnh trước cho tới khi nối lại.

- **Mã:** [rscp-proto-ftp/src/lib.rs:1134](../rustscp/crates/rscp-proto-ftp/src/lib.rs#L1134). **Chứng cứ:** đã chạy.
- **Giới hạn:** Không phải lần hủy nào cũng lệch: máy chủ trả 426 trước thì vẫn khớp. Lệch khi máy chủ trả 226 rồi mới xử lý ABOR, gồm hủy tải lên trên máy chủ xử lý tuần tự và hủy tải xuống lúc máy chủ đã gửi hết dữ liệu. Phiên không tự khớp lại cho tới khi nối lại.
- **Cách sửa:** Sau khi hủy, đóng hẳn kết nối và đánh dấu phiên đã chết để lệnh kế tiếp trả ConnectionLost rồi nối lại; làm tương tự khi NOOP quá hạn. *Người kiểm chứng:* Đúng và an toàn: sau khi hủy thì bỏ kết nối, trả ConnectionLost cho lệnh kế để tự nối lại; làm tương tự khi NOOP quá 10 giây.

#### proto-05 — Tải xuống SFTP qua đường chậm (dưới khoảng 136-270 KB/s mỗi tệp) luôn báo Timeout giữa chừng dù dữ liệu vẫn đang về.

- **Mã:** [rscp-proto-sftp/src/sftp.rs:184](../rustscp/crates/rscp-proto-sftp/src/sftp.rs#L184). **Chứng cứ:** đã chạy.
- **Giới hạn:** Ngưỡng tính theo từng tệp: khoảng 136 KB/s với 30 giây, 272 KB/s với 15 giây. Site nhập từ WinSCP có ghi Timeout=15 thì theo ngưỡng cao hơn; site không ghi thì RustSCP dùng 30. Phần .filepart được giữ nên bấm thử lại sẽ tải tiếp, không mất dữ liệu.
- **Bản gốc:** source/core/SecureShell.cpp:1901-1945: thời hạn chỉ tính khi không có dữ liệu nào về, và còn hỏi người dùng có chờ tiếp không.
- **Cách sửa:** Đặt request_timeout rất dài và tự canh thời hạn "không nhận được byte nào" ở luồng SSH, hoặc giảm cửa sổ đọc theo tốc độ đo được. *Người kiểm chứng:* Đúng: chỉ tính hạn khi không nhận được byte nào, như SecureShell.cpp:1901. Đặt request_timeout rất dài mà không có bộ canh riêng thì mất mạng sẽ treo.

#### proto-06 — Đang truyền FTP mà mất mạng kiểu im lặng thì lượt truyền đứng mãi, script không bao giờ thoát, tùy chọn timeout không có tác dụng.

- **Mã:** [rscp-proto-ftp/src/lib.rs:1114](../rustscp/crates/rscp-proto-ftp/src/lib.rs#L1114). **Chứng cứ:** đã chạy.
- **Giới hạn:** Nút hủy vẫn có tác dụng khi đang chờ đọc dữ liệu (nhánh cancel_rx, tối đa 10 giây cho ABOR), nhưng lệnh kế tiếp trên kết nối chết đó lại chờ không hạn.
- **Bản gốc:** source/filezilla/FtpControlSocket.cpp:1562-1585 (CheckForTimeout) hủy và báo lỗi khi kênh điều khiển hoặc kênh dữ liệu im quá thời hạn.
- **Cách sửa:** Bọc từng lần đọc/ghi dữ liệu và từng lệnh điều khiển bằng timeout_secs; quá hạn thì đóng kết nối và trả ConnectionLost. *Người kiểm chứng:* Đúng: bọc từng lần đọc/ghi và từng lệnh bằng timeout_secs, quá hạn thì bỏ kết nối và trả ConnectionLost. Không tính thời gian khi phía nhận đang tạm dừng.

#### proto-07 — Tải tệp lớn hơn khoảng 2 MB qua SCP vào chỗ không ghi được hoặc đĩa đầy thì treo mãi, không báo lỗi và không hủy được.

- **Mã:** [rscp-proto-sftp/src/scp.rs:611](../rustscp/crates/rscp-proto-sftp/src/scp.rs#L611). **Chứng cứ:** đã chạy.
- **Giới hạn:** Đúng. Chỉ giao thức SCP, và chỉ khi tệp lớn hơn cửa sổ kênh cộng ống 256 KB (khoảng 2 MB). copy_stream gọi write ngoài select nên hủy không thoát được, và việc đó chiếm luôn một luồng của hàng đợi.
- **Bản gốc:** source/core/ScpFileSystem.cpp:1883,2044,2112: đọc trả lời của scp sau từng bước nên lỗi hiện ngay.
- **Cách sửa:** Trong vòng ghi, select giữa `command.data()` và `command.wait()`; nhận ExitStatus/Close thì dừng và trả lỗi kèm stderr. *Người kiểm chứng:* Đúng: select giữa `command.data()` và `command.wait()`. Cần giữ lại ExitStatus và stderr đọc được giữa chừng để thông báo cuối không mất nội dung.

#### proto-08 — Nối FTPS tới máy chủ đòi dùng lại phiên TLS (mặc định đã biết của vsftpd, ProFTPD, FileZilla Server) thì đăng nhập được nhưng không liệt kê hay truyền được tệp nào.

- **Mã:** [rscp-proto-ftp/src/lib.rs:189](../rustscp/crates/rscp-proto-ftp/src/lib.rs#L189). **Chứng cứ:** đã chạy.
- **Giới hạn:** Phần quan sát đúng. Việc vsftpd, ProFTPD, FileZilla Server 1.x mặc định đòi dùng lại phiên là theo mặc định đã biết của chúng, chưa thử với bản thật. Máy chủ không đòi thì không bị.
- **Bản gốc:** source/core/SessionData.cpp:338 `SslSessionReuse = true`; source/filezilla/AsyncSslSocketLayer.cpp:826-840 gắn phiên của kênh điều khiển cho kênh dữ liệu.
- **Cách sửa:** Dùng một connector giữ thông tin xác thực chung cho cả phiên, hoặc chuyển FTPS sang rustls/OpenSSL với kho phiên dùng chung cho cùng tên máy chủ. *Người kiểm chứng:* Cách thứ nhất trong báo cáo không đủ: dùng chung một native_tls::TlsConnector vẫn xin thông tin xác thực mới mỗi lần nối. Phải giữ một SchannelCred chung qua crate schannel, hoặc chuyển sang rustls với kho phiên chung; đổi sang rustls thì thử lại phần chấp nhận chứng thư.

#### proto-09 — Nối FTPS ngầm định (cổng 990) đăng nhập được nhưng liệt kê và truyền tệp đều bị máy chủ đúng chuẩn từ chối.

- **Mã:** [rscp-proto-ftp/src/lib.rs:250](../rustscp/crates/rscp-proto-ftp/src/lib.rs#L250). **Chứng cứ:** đã chạy.
- **Giới hạn:** Đúng. Có cách né tạm đã chạy được: đặt lệnh sau đăng nhập (PostLoginCommands) là `PBSZ 0` và `PROT P`. Máy chủ luôn mã hóa kênh dữ liệu mà không cần PROT thì không bị.
- **Chạy lại:** Phiên chính chạy lại với máy chủ thử viết theo RFC 4217, `curl` làm đối chứng: `curl` qua, `rscp` hỏng cả liệt kê, tải lên, tải xuống. Máy chủ dễ tính thì tệp đích bị thay bằng 153 byte rác. FTPS explicit chạy đúng.
- **Bản gốc:** source/filezilla/FtpControlSocket.cpp:778-783 và 630-635: gửi PBSZ 0 rồi PROT P cho cả SSL implicit lẫn explicit.
- **Cách sửa:** Sau khi nối implicit, gửi `PBSZ 0` và `PROT P` bằng custom_command; máy chủ từ chối thì chỉ ghi nhật ký rồi đi tiếp. *Người kiểm chứng:* Đúng: gửi PBSZ 0 rồi PROT P sau khi nối, máy chủ từ chối thì ghi nhật ký rồi đi tiếp. WinSCP gửi sau đăng nhập (FtpControlSocket.cpp:778-783).

#### proto-10 — Script hoặc site WinSCP cũ ghi vân tay khóa RSA đúng vẫn bị từ chối khi máy chủ có thêm khóa Ed25519.

- **Mã:** [rscp-proto-sftp/src/ssh.rs:480](../rustscp/crates/rscp-proto-sftp/src/ssh.rs#L480). **Chứng cứ:** đã chạy.
- **Giới hạn:** Site tạo mới trong RustSCP không bị vì luôn ghim Ed25519 ngay từ đầu. Chỉ gặp với script hay site cũ ghi khóa RSA/ECDSA, hoặc máy chủ thêm loại khóa sau này. Thông báo lỗi có nêu vân tay nhận được nên sửa tay được.
- **Bản gốc:** source/core/SecureShell.cpp:2816-2846 (HaveHostKey) cùng source/putty/ssh/transport2.c:783: đưa loại khóa đã biết hoặc đã cấu hình lên đầu.
- **Cách sửa:** Trước khi bắt tay, lấy loại khóa từ expected_hostkey và từ known_hosts của host:port rồi đưa lên đầu `preferred.key`. *Người kiểm chứng:* Đúng, giống PuTTY transport2.c:783: đưa loại khóa trong -hostkey và known_hosts lên đầu. Với ssh-rsa phải kèm rsa-sha2-256/512, và giữ các loại còn lại phía sau.

#### proto-11 — Site Amazon S3 để trống vùng thì thấy danh sách bucket nhưng mở bucket ngoài us-east-1 báo lỗi 400/301 khó hiểu.

- **Mã:** [rscp-proto-s3/src/lib.rs:1118](../rustscp/crates/rscp-proto-s3/src/lib.rs#L1118). **Chứng cứ:** đã chạy.
- **Giới hạn:** Đúng. Chưa thử với AWS thật. Điền Region trong Advanced > S3 của site thì dùng được, nhưng mỗi site chỉ một vùng nên tài khoản có bucket ở nhiều vùng phải tạo nhiều site.
- **Bản gốc:** source/core/S3FileSystem.cpp:1041-1131 dò vùng và điểm cuối cho từng bucket rồi nhớ lại; 1476-1479 đổi vùng xác thực theo trả lời của máy chủ.
- **Cách sửa:** Khi gặp 301/307/400 có thông tin vùng, đọc vùng và điểm cuối từ header hoặc XML, nhớ theo bucket, ký lại và gửi lại một lần. *Người kiểm chứng:* Đúng, S3FileSystem.cpp:1041-1131 làm như vậy: đọc x-amz-bucket-region hoặc <Region>/<Endpoint>, nhớ theo bucket rồi ký lại. Trước mắt nên thêm mã lỗi và tên vùng vào thông báo.

### D. Cao: giao diện và thao tác

#### chinh-10 — Mở tệp lớn bằng trình soạn ngoài, hoặc ngắt một phiên FTP đang tải hay đã mất mạng: mọi thẻ khác không liệt kê, không hủy, không kết nối được cho tới khi việc đó xong, có khi là mãi mãi.

- **Mã:** [rscp-gui/src/backend.rs:2208](../rustscp/crates/rscp-gui/src/backend.rs#L2208). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Đúng, và có trường hợp nặng hơn báo cáo: ngắt hoặc đóng một phiên FTP đã chết mạng thì khóa bị giữ vô hạn, mọi thẻ và cả kết nối mới đứng cho tới khi mở lại chương trình. Ngược lại, mở tệp nhỏ bằng trình soạn ngoài chỉ nghẽn trong chốc lát. Trình soạn ngoài chỉ chạy khi đã đặt quy tắc hoặc chọn lệnh đó. Cửa sổ chương trình không treo, chỉ các lệnh tới máy chủ bị chờ. Phần khóa trong GUI là đọc mã, phần FTP close treo là chạy thật.
- **Cách sửa:** Lấy bản sao Arc của fs/editor rồi thả khóa trước mọi await tới máy chủ; Disconnect tách `let rt = sessions.lock().await.remove(..);` thành câu riêng. *Người kiểm chứng:* Đúng: đưa EditorManager vào Arc, tách `let rt = sessions.lock().await.remove(..);` thành câu riêng, và đặt thời hạn vài giây cho close().

#### back-15 — Bấm Thực hiện đồng bộ rồi phát hiện chọn nhầm chiều thì không có nút dừng, không biết đang tới đâu, và đóng thẻ cũng chưa chắc dừng được.

- **Mã:** [rscp-gui/src/backend.rs:1679](../rustscp/crates/rscp-gui/src/backend.rs#L1679). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Báo cáo thứ hai nói ngắt phiên thì dừng được: không chắc. Disconnect (backend.rs:580-584) chỉ gọi close(), còn lượt đồng bộ vẫn giữ Arc của ReconnectingFileSystem; thao tác kế tiếp gặp ConnectionLost sẽ tự đăng nhập lại (reconnect.rs:177-199) và làm tiếp, kể cả xóa. Chỉ khi đứt giữa lúc đang chép một tệp thì lượt chạy mới dừng vì lỗi. S3 và WebDAV không có phiên nên chạy tiếp. Mặt khác, người dùng luôn phải xem trước danh sách rồi mới bấm Execute. Dẫn chiếu SynchronizeProgress.cpp là cửa sổ lúc so sánh; lúc thực hiện dùng TProgressForm, cũng có nút Cancel.
- **Bản gốc:** source/forms/SynchronizeProgress.cpp:96, 139-146: cửa sổ tiến độ có nút Cancel, kiểm sau mỗi bước.
- **Cách sửa:** Lưu CancellationToken theo tab_id, thêm lệnh CancelSync, chuyển progress_tx ra giao diện, khóa Execute khi đang chạy và hủy khi Disconnect. *Người kiểm chứng:* Đúng hướng; cần hủy token cả khi Disconnect, đóng thẻ và thoát, và cờ đang chạy phải được gỡ ở cả SyncFinished lẫn SyncFailed.

#### chinh-11 — Đang nối máy A, bấm nút New Session và đăng nhập máy B: thẻ A bị thay bằng B, hàng đợi của A chạy ngầm không hủy được.

- **Mã:** [rscp-gui/src/app.rs:8159](../rustscp/crates/rscp-gui/src/app.rs#L8159). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Đúng. Ctrl+T, Ctrl+N và nút '+' trên thanh thẻ vẫn tạo thẻ mới đúng cách, chỉ nút và mục menu New Session bị lỗi. Cảnh 'khung hiện thư mục của A trong khi lệnh đi tới B' chỉ có khi hàng đợi của A còn mục đang chạy.
- **Bản gốc:** Luôn mở phiên mới thành thẻ riêng: source/windows/TerminalManager.cpp:1792-1845 (ReplaceExisting chỉ dùng cho trình duyệt cục bộ ngầm định).
- **Cách sửa:** Trong LoginAction::Connect, thẻ đang nối (hoặc đang kết nối) thì tạo thẻ mới như ConnectMultiple. *Người kiểm chứng:* Đúng: thẻ đang connected thì tạo thẻ mới như ConnectMultiple. Nên thêm mã phiên vào sự kiện và đóng phiên cũ khi insert, vì thẻ đã ngắt vẫn được dùng lại.

#### chinh-12 — Làm việc trong thư mục như D:\Trường học hay D:\中文资料: F8 vào Thùng rác và dán tệp báo lỗi, Ctrl+C và Mở trong Explorer không có phản ứng gì.

- **Mã:** [rscp-win-shell/src/lib.rs:102](../rustscp/crates/rscp-win-shell/src/lib.rs#L102). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Chỉ hỏng khi ký tự nhiều byte vắt đúng qua byte thứ 8, không phải mọi đường dẫn có dấu: D:\Tài liệu, D:\Dữ liệu, D:\Dự án và mọi thứ dưới C:\Users\ đều chạy được. Thư mục chữ Hán từ hai chữ trở lên ở gốc ổ đĩa thì luôn hỏng. Lỗi xóa có hộp báo, tệp không mất; Shift+F8 (xóa hẳn) vẫn chạy.
- **Cách sửa:** Dùng `raw.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(..))`; thêm test với thư mục tiếng Việt. *Người kiểm chứng:* Đúng: `raw.get(..8).is_some_and(..)` là đủ, không có rủi ro; thêm test với đường dẫn tiếng Việt và chữ Hán.

#### chinh-13 — Bấm mũi tên xuống quá mép, nhấn End hoặc Ctrl+F tìm tên: mục được chọn nằm ngoài vùng nhìn thấy, bảng đứng yên.

- **Mã:** [rscp-gui/src/app.rs:2405](../rustscp/crates/rscp-gui/src/app.rs#L2405). **Chứng cứ:** đọc hết đường đi.
- **Bản gốc:** Khung tệp cuộn tới mục đang trỏ (ItemFocused->MakeVisible): source/forms/CustomScpExplorer.cpp:5856, 10897, 11949.
- **Cách sửa:** Các hàm đổi vị trí ghi lại chỉ số cần hiện, render_file_table gọi `builder.scroll_to_row(..)` một lần. Thêm PageUp/PageDown. *Người kiểm chứng:* Đúng: ghi lại chỉ số cần hiện rồi gọi scroll_to_row một lần. Nhớ cộng 1 vì dòng 0 là '..', và chỉ gọi khi phím vừa đổi vị trí để không cản cuộn chuột.

#### core-14 — Chọn 5 tệp rồi chạy lệnh tùy chỉnh dạng ! thì chỉ tệp đầu được xử lý, còn lệnh chép từ WinSCP viết "!" thì chạy sai tên tệp.

- **Mã:** [rscp-core/src/custom_cmd.rs:240](../rustscp/crates/rscp-core/src/custom_cmd.rs#L240). **Chứng cứ:** đọc hết đường đi.
- **Giới hạn:** Cụm này gồm ba lỗi; nặng nhất là chỉ xử lý tệp đầu tiên. Lệnh có sẵn của RustSCP dùng ! không nháy nên với một tệp thì chạy đúng. Hệ quả chưa nêu: tên tệp đặt trong "'...'" vẫn bị shell diễn giải $(...) và dấu nháy ngược, nên tên tệp lạ có thể chạy lệnh trên máy chủ.
- **Bản gốc:** source/core/FileMasks.cpp:997-1017 nhận dấu nháy bao quanh rồi chỉ thoát ký tự bên trong; 1285-1310 là danh sách mẫu; source/windows/WinConfiguration.cpp:813-823 là các lệnh mặc định dùng "!".
- **Cách sửa:** Nếu mẫu nằm giữa hai dấu nháy giống nhau thì chỉ thoát ký tự theo loại nháy đó. Báo lỗi rõ ràng cho mẫu chưa hỗ trợ. *Người kiểm chứng:* Đúng; khi ! nằm trong nháy kép phải thoát cả \, $, dấu nháy ngược và nháy kép như DelimitStr của bản gốc, không chỉ bỏ nháy đơn.

#### moi-05 — Lệnh tùy chỉnh chạy quá 60 giây (nén thư mục lớn, tính dung lượng) bị cắt và mất toàn bộ kết quả; tệp .tar.gz dở dang dễ bị tưởng là bản sao lưu.

- **Mã:** [rscp-gui/src/backend.rs:1084](../rustscp/crates/rscp-gui/src/backend.rs#L1084). **Chứng cứ:** đọc hết đường đi (người kiểm chứng và phiên chính).
- **Giới hạn:** README có ghi giới hạn 60 giây cho Console, nhưng không ghi cho lệnh tùy chỉnh.
- **Cách sửa:** Bỏ giới hạn cho lệnh tùy chỉnh (đã có nút Stop), hiện kết quả dần dần.

#### back-10 — Double-click ở khung Local một tệp như R&D.txt thì không mở được; tệp tải từ máy chủ lạ có tên kiểu report&calc&.txt thì chạy luôn lệnh nằm trong tên.

- **Mã:** [rscp-gui/src/backend.rs:2164](../rustscp/crates/rscp-gui/src/backend.rs#L2164). **Chứng cứ:** đã chạy.
- **Giới hạn:** Chỉ xảy ra khi cả đường dẫn không có dấu cách; `R & D.txt` hoặc thư mục có dấu cách thì được bọc nháy và an toàn. Để chạy lệnh lạ, người dùng phải tự tải rồi double-click một tệp có tên trông bất thường. Mặc định của WinSCP cho double-click là Edit (WinConfiguration.cpp:548), của RustSCP là Open nên đường này dùng nhiều hơn. Đã thử bằng echo, chưa thử bằng chính rscp-gui.exe.
- **Bản gốc:** source/windows/GUITools.cpp:812-825 dùng ShellExecuteEx, không qua cmd.
- **Cách sửa:** Gọi rscp_win_shell::open_path_with_default_app thay cho cmd. *Người kiểm chứng:* Đúng, nhưng phải sửa trước hoặc cùng lúc lỗi panic ở win-shell lib.rs:102 (`raw[..8]` cắt giữa ký tự nhiều byte): open_path_with_default_app đi qua hàm đó, nếu không thì đường dẫn tiếng Việt đang mở được sẽ thành không mở được.

## Nhóm trung bình

| Mã | Làm gì thì bị gì | Vị trí | Chứng cứ | Cách sửa |
|---|---|---|---|---|
| core-08 | Đã bật 'Loại trừ tập tin ẩn' nhưng khi đồng bộ hoặc Keep up to Date thì .env và .git vẫn bị đẩy lên máy chủ. | [rscp-core/src/sync.rs:953](../rustscp/crates/rscp-core/src/sync.rs#L953) | đã chạy | Trong hai hàm quét và bộ theo dõi, đưa tệp ẩn vào blocked khi exclude_hidden bật (để -delete không xóa phía bên kia), và bỏ thư mục rỗng khi exclude_empty_dirs. |
| core-11 | Chọn 'Chỉ đồng bộ thời gian sửa đổi' khi tệp phía đích có ngày mới hơn thì danh sách trống, không sửa được gì. | [rscp-core/src/sync.rs:291](../rustscp/crates/rscp-core/src/sync.rs#L291) | đọc hết đường đi | Đổi điều kiện ở 291 và 316 thành options.mirror \|\| options.timestamps_only. |
| core-12 | Đặt bộ lọc *.php rồi chọn hết tệp và nhấn F5 thì mọi tệp khác ở cấp ngoài, kể cả .env, vẫn bị tải lên. | [rscp-core/src/queue.rs:867](../rustscp/crates/rscp-core/src/queue.rs#L867) | đọc hết đường đi | Kiểm mask và exclude_hidden cho tệp cấp đầu trong upload/download của hàng đợi và của truyền nền trước (backend.rs:2634, 2686), trả Skipped khi không khớp. |
| core-13 | Đang tải tệp lớn được 90% mà bấm Hủy thì phần đã tải bị xóa, lần sau phải tải lại từ đầu. | [rscp-core/src/transfer.rs:1017](../rustscp/crates/rscp-core/src/transfer.rs#L1017) | đọc hết đường đi | Khi bị hủy, giữ .filepart và bản ghi nếu đã truyền được ít nhất một byte. |
| core-16 | Mở phiên Local với hai khung cùng thư mục rồi F5 một tệp nhỏ và đồng ý ghi đè thì tệp còn 0 byte, F6 thì tệp biến mất. | [rscp-core/src/transfer.rs:951](../rustscp/crates/rscp-core/src/transfer.rs#L951) | đọc hết đường đi | Khi fs.protocol() == Local, so đường dẫn đã canonicalize của nguồn và đích ở đầu upload/download_file_with_hooks, trả InvalidPath nếu trùng. |
| core-17 | Chép nhiều tệp trùng tên ở chế độ không chạy nền, bấm 'Ghi đè tất cả' thì chương trình vẫn hỏi lại từng tệp. | [rscp-gui/src/backend.rs:2599](../rustscp/crates/rscp-gui/src/backend.rs#L2599) | đọc hết đường đi | Tạo một sticky_overwrite cho mỗi lượt chuyển nền trước và truyền nó qua mọi mục trong fg_pending_queue. |
| core-18 | Mất Wi-Fi vài giây thì GUI bỏ cuộc gần như ngay, các mục trong hàng đợi lần lượt báo lỗi và phải bấm Retry từng mục. | [rscp-core/src/reconnect.rs:14](../rustscp/crates/rscp-core/src/reconnect.rs#L14) | đọc hết đường đi | Đặt giới hạn theo thời gian cho GUI (ví dụ 120 giây như script), giãn cách 2-5 giây, cho hủy được trong lúc chờ. |
| proto-12 | Đang tải nền một tệp FTP lớn mà bấm sang thư mục khác thì khung Remote đứng im, không báo gì, tới khi tệp xong. | [rscp-proto-ftp/src/lib.rs:1108](../rustscp/crates/rscp-proto-ftp/src/lib.rs#L1108) | đọc hết đường đi | Mở phiên FTP riêng cho hàng đợi (mỗi luồng một phiên), giữ phiên chính cho việc duyệt. |
| proto-13 | Bucket S3 có khóa chứa hai dấu gạch chéo liền nhau thì xóa thư mục đó làm chương trình sập, còn tải về thì chạy vô tận. | [rscp-proto-s3/src/lib.rs:905](../rustscp/crates/rscp-proto-s3/src/lib.rs#L905) | đã chạy | Chỉ bỏ đúng một dấu `/` cuối; phần còn lại sau prefix rỗng hoặc bắt đầu bằng `/` thì bỏ qua mục đó như bản gốc. |
| proto-14 | Tải lên WebDAV luôn gửi kiểu không báo trước kích thước, nên máy chủ hoặc proxy không nhận kiểu này sẽ từ chối hoặc có thể lưu tệp rỗng. | [rscp-proto-webdav/src/lib.rs:750](../rustscp/crates/rscp-proto-webdav/src/lib.rs#L750) | đã chạy | Cài đặt open_write_sized: đặt header Content-Length bằng tổng kích thước và báo lỗi nếu số byte gửi khác; chỉ dùng chunked khi không biết trước kích thước (chế độ Text). |
| proto-15 | Tệp trên máy chủ có tên không phải UTF-8 (GBK, TCVN3...) hiện ký tự lỗi và không mở, tải hay xóa được. | [rscp-proto-sftp/src/sftp.rs:341](../rustscp/crates/rscp-proto-sftp/src/sftp.rs#L341) | đã chạy | Bật `raw-string` và giữ byte gốc cho đường dẫn, hoặc chuyển qua bảng mã cấu hình được; FTP: gửi OPTS UTF8 ON khi FEAT có UTF8 và đặt Encoding theo kết quả dò. |
| proto-16 | Nhân bản tệp trên tài khoản chỉ dùng SFTP thì báo lỗi, còn với máy chủ ép internal-sftp thì treo mãi. | [rscp-proto-sftp/src/sftp.rs:651](../rustscp/crates/rscp-proto-sftp/src/sftp.rs#L651) | đã chạy | Dùng copy-data/copy-file nếu máy chủ có; nếu không, gửi EOF ngay sau exec, đặt thời hạn, và lùi về sao chép luồng khi mã thoát là 1/126/127 mà đích chưa được tạo. |
| proto-17 | Script mở SFTP bằng cả khóa riêng lẫn mật khẩu thì mật khẩu bị bỏ, nên máy chủ đòi cả hai hoặc không nhận khóa sẽ không đăng nhập được. | [rscp-proto-sftp/src/auth.rs:136](../rustscp/crates/rscp-proto-sftp/src/auth.rs#L136) | đã chạy | Cho cấu hình SSH mang đồng thời khóa, passphrase và mật khẩu; agent luôn thử trước mật khẩu trừ khi người dùng tắt. |
| proto-18 | Tải lên WebDAV không giữ ngày sửa tệp, nên lần đồng bộ hai chiều kế tiếp tải ngược tệp về và làm mất ngày gốc trên máy. | [rscp-proto-webdav/src/lib.rs:571](../rustscp/crates/rscp-proto-webdav/src/lib.rs#L571) | đã chạy | Cài set_modified bằng PROPPATCH getlastmodified (thêm X-OC-Mtime khi PUT cho Nextcloud); máy chủ từ chối thì báo một lần và để đồng bộ bỏ tiêu chí thời gian. |
| script-04 | Gõ tay `open sftp://user@máy/` trong rscp thì không được hỏi mật khẩu, mã 2FA hay khóa máy chủ, chỉ nhận lỗi. | [rscp-cli/src/main.rs:374](../rustscp/crates/rscp-cli/src/main.rs#L374) | đã chạy | Thêm verifier cho console: hỏi mật khẩu/passphrase/mã (không hiện ký tự) và khóa lạ khi stdin là terminal và không có /nointeractiveinput. Nếu chưa làm thì ghi vào README. |
| script-08 | Công cụ đọc /xmllog không thấy danh sách tệp của `ls`, thấy tệp bị bỏ qua là đã tải lên, và không thấy lỗi khi mở phiên thất bại. | [rscp-script/src/xmllog.rs:149](../rustscp/crates/rscp-script/src/xmllog.rs#L149) | đã chạy | Ghi theo lược đồ gốc: <files> cho ls, <message> con, <failure>, mỗi tệp một <upload>/<download>, không ghi tệp bị bỏ qua. Nếu chưa làm thì sửa README và phần trợ giúp. |
| script-09 | Đồng bộ bằng script có -delete thì không biết tệp nào đã bị xóa hay truyền, và khi lỗi không biết tệp nào hỏng. | [rscp-script/src/engine.rs:2554](../rustscp/crates/rscp-script/src/engine.rs#L2554) | đã chạy | Báo từng mục đã làm qua một hàm gọi lại và in ra; gắn đường dẫn vào mọi lỗi của từng mục. |
| script-10 | Tải tệp bí mật với -permissions=600 mà máy chủ từ chối đổi quyền thì script vẫn báo thành công, tệp giữ quyền mặc định. | [rscp-core/src/transfer.rs:1061](../rustscp/crates/rscp-core/src/transfer.rs#L1061) | đã chạy | Khi người dùng yêu cầu quyền rõ ràng mà chmod lỗi thì trả lỗi 'đã tải lên nhưng không đặt được quyền', trừ khi có IgnorePermErrors. |
| script-11 | Script nối FTPS/WebDAVS có chứng thư tự ký bằng vân tay thì không chạy được, buộc phải tắt kiểm chứng thư. | [rscp-script/src/engine.rs:1567](../rustscp/crates/rscp-script/src/engine.rs#L1567) | đã chạy | Thêm bước so vân tay SHA-256 của chứng thư ở FTPS và HTTP. Trước mắt ghi rõ vào README. |
| script-12 | Dùng `ls` trong rscp không thấy ngày sửa và số byte chính xác, script phân tích danh sách kiểu winscp.com sẽ hỏng. | [rscp-script/src/engine.rs:1877](../rustscp/crates/rscp-script/src/engine.rs#L1877) | đã chạy | In theo định dạng ListingStr của bản gốc cho cả ls và stat: byte nguyên, ngày sửa, chủ/nhóm, 'L' và ' -> đích' cho liên kết. |
| script-05 | Đặt Master Password trong giao diện xong thì mọi script mở site có lưu mật khẩu đều lỗi, không có cách nhập mật khẩu đó. | [rscp-cli/src/main.rs:640](../rustscp/crates/rscp-cli/src/main.rs#L640) | đã chạy | Khi SiteStore có Master Password thì hỏi trên console, hoặc nhận qua tệp/biến môi trường. `site add` phải từ chối nếu kho chưa mở bằng Master Password. |
| luu-14 | Chép URL phiên hoặc mở lại workspace của phiên nối nhanh thì chương trình gửi mật khẩu '***' tới máy chủ, tốn lượt đăng nhập sai. | [rscp-script/src/url.rs:1035](../rustscp/crates/rscp-script/src/url.rs#L1035) | đã chạy | Bỏ hẳn ':***' trong URL dùng lại được; chỉ che '***' ở chuỗi ghi log. |
| luu-04 | Khi sites.json hỏng, chương trình hiện danh sách trống không giải thích và site nhập lại được lưu vào thư mục tạm của Windows. | [rscp-gui/src/app.rs:455](../rustscp/crates/rscp-gui/src/app.rs#L455) | đã chạy | Báo lỗi rõ (đường dẫn, lý do), đổi tên giữ lại tệp hỏng, không lưu vào thư mục tạm. CLI phải dừng với lỗi đọc cấu hình. |
| luu-06 | Mở chương trình rồi vào Tùy chỉnh đổi hoặc gỡ Master Password thì gõ đúng mật khẩu hiện tại vẫn báo sai, trừ khi đã bấm Mở khóa ở hộp Đăng nhập trước. | [rscp-gui/src/app.rs:8667](../rustscp/crates/rscp-gui/src/app.rs#L8667) | đọc hết đường đi | Sau khi verify, dùng Vault::from_master_password(&current) làm khóa cũ; với từng blob lỗi thì bỏ qua và liệt kê tên site. |
| luu-08 | Nhập WinSCP.ini đang bật Master Password thì báo nhập thành công nhưng không site nào có mật khẩu và không nói gì. | [rscp-storage/src/import.rs:251](../rustscp/crates/rscp-storage/src/import.rs#L251) | đã chạy | Đếm các mật khẩu không giải mã được, ghi vào note của site và vào thông báo nhập; tốt hơn là hỏi Master Password của WinSCP. |
| luu-09 | Site có cả khóa riêng và mật khẩu, nhập từ WinSCP hoặc bấm Lưu thì mật khẩu bị bỏ, lần nào nối cũng phải gõ lại. | [rscp-storage/src/import.rs:267](../rustscp/crates/rscp-storage/src/import.rs#L267) | đã chạy | Thêm trường mật khẩu phụ vào SessionConfig/SiteEntry, dùng cho keyboard-interactive và password sau bước khóa; ít nhất phải cảnh báo khi bỏ. |
| luu-10 | Nhập từ WinSCP một site S3/MinIO chạy http thì RustSCP nối bằng https và báo lỗi. | [rscp-storage/src/import.rs:233](../rustscp/crates/rscp-storage/src/import.rs#L233) | đã chạy | Coi Ftps vắng mặt là 0 với S3 (map.get("Ftps") khác "1", "2", "3" thì là HTTP). |
| luu-12 | Nhập ~/.ssh/config có 'ProxyJump bastion' thì tunnel trỏ tới máy tên 'bastion' cổng 22, không có người dùng, nên không nối được. | [rscp-storage/src/import.rs:727](../rustscp/crates/rscp-storage/src/import.rs#L727) | đã chạy | Sau khi đọc hết, với mỗi ProxyJump tìm entry cùng alias và điền hostname, port, user, identity còn thiếu. |
| luu-13 | Chọn tệp .reg do regedit xuất ra để nhập site PuTTY thì luôn báo lỗi, không nhập được site nào. | [rscp-gui/src/dialogs.rs:3476](../rustscp/crates/rscp-gui/src/dialogs.rs#L3476) | đọc hết đường đi | Đọc byte rồi giải mã theo BOM như decode_script trong rscp-script; áp dụng cho mọi chỗ nhập tệp trong GUI. |
| luu-15 | Bấm Mở Terminal SSH với site có proxy thì ssh nối thẳng không qua proxy, còn site dùng khóa .ppk thì ssh không đọc được khóa. | [rscp-gui/src/backend.rs:1210](../rustscp/crates/rscp-gui/src/backend.rs#L1210) | đọc hết đường đi | Truyền proxy (ProxyCommand cho ssh, -proxycmd hoặc phiên tạm cho PuTTY) và jump host; nếu không hỗ trợ được thì từ chối kèm lý do thay vì nối thẳng. Với .ppk thì báo cần PuTTY. |
| hop-10 | Bấm Đặt làm mặc định khi chưa gõ tên người dùng thì từ đó mọi Site mới SFTP đều bị khóa ô tên và mật khẩu. | [rscp-gui/src/dialogs.rs:3704](../rustscp/crates/rscp-gui/src/dialogs.rs#L3704) | đọc hết đường đi | Với SFTP/SCP không suy ra Anonymous mà dùng Password(""). creds_enabled chỉ xét anonymous với giao thức có ô tích đó. Nạp mẫu mặc định khi mở chương trình. |
| hop-12 | Site S3 đang có khóa mà tích dùng cấu hình AWS thì hai ô khóa mờ đi nhưng chương trình vẫn đăng nhập bằng khóa cũ, tức sai tài khoản. | [rscp-gui/src/dialogs.rs:1040](../rustscp/crates/rscp-gui/src/dialogs.rs#L1040) | đã chạy | Trong build_config: use_aws_env thì tạo AwsCredentials rỗng; hoặc trong S3 crate ưu tiên aws_profile khi có. |
| hop-13 | Sửa site có mật khẩu, tích dùng SSH Agent hoặc khóa riêng rồi Lưu thì mật khẩu đã lưu bị xóa mà không báo. | [rscp-gui/src/dialogs.rs:1054](../rustscp/crates/rscp-gui/src/dialogs.rs#L1054) | đọc hết đường đi | Lưu mật khẩu song song với khóa/agent (encrypted_password độc lập với auth_kind) và đưa vào chuỗi thử đăng nhập. Sửa nhãn tiếng Anh thành "Try authentication with SSH agent / Pageant". |
| hop-16 | Có hai site trùng tên ở hai thư mục, tạo lối tắt Desktop cho site thứ hai thì bấm vào lại mở site thứ nhất. | [rscp-gui/src/dialogs.rs:1453](../rustscp/crates/rscp-gui/src/dialogs.rs#L1453) | đọc hết đường đi | Dùng "thư mục/tên" (find_index_by_name đã hiểu dạng này) hoặc id của site, và đưa thư mục vào tên tệp .lnk khi trùng. |
| hop-17 | Bấm nhầm Khôi phục mặc định thì mọi lệnh tùy chỉnh bị xóa ngay, và đang sửa site mà bấm site khác thì mất hết thay đổi, đều không hỏi. | [rscp-gui/src/dialogs.rs:8814](../rustscp/crates/rscp-gui/src/dialogs.rs#L8814) | đọc hết đường đi | Thêm bước xác nhận cho Khôi phục mặc định và Xóa. Khi editing_saved_site và form khác bản đã lưu thì hỏi trước khi chuyển site. |
| chinh-06 | Chọn tất cả rồi mới gõ bộ lọc, hoặc chọn theo mask khi đang ẩn tệp ẩn: F8, F5, F6 vẫn tác động lên cả những tệp không nhìn thấy. | [rscp-gui/src/app.rs:3596](../rustscp/crates/rscp-gui/src/app.rs#L3596) | đọc hết đường đi | Khi đổi bộ lọc hoặc chế độ ẩn, bỏ khỏi tập chọn các mục không hiển thị. Ba hàm chọn theo mask, đuôi, so sánh chỉ xét mục đang hiển thị. |
| chinh-14 | Dùng giao diện Explorer, mở chương trình, đăng nhập rồi nhấn F7 ngay: thư mục được tạo ở ổ cục bộ đang ẩn chứ không phải trên máy chủ. | [rscp-gui/src/app.rs:508](../rustscp/crates/rscp-gui/src/app.rs#L508) | đọc hết đường đi | Đặt active_pane=Remote khi view_mode là Explorer (lúc khởi tạo và đầu mỗi khung hình). |
| chinh-15 | Chọn hàng trăm tệp trên FTP rồi F8: mỗi tệp kéo theo một lần tải lại cả thư mục, khung máy chủ bận rất lâu và không có nút dừng. | [rscp-gui/src/app.rs:3642](../rustscp/crates/rscp-gui/src/app.rs#L3642) | đọc hết đường đi | Một lệnh DeleteRemoteBatch chạy tuần tự trong một tác vụ, có CancellationToken và tiến độ, làm mới một lần ở cuối, gộp lỗi. |
| chinh-17 | Chọn một liên kết trỏ tới thư mục (như current hoặc public_html) rồi F5: báo lỗi, không tải được gì, dù nhấp đúp vẫn vào được. | [rscp-gui/src/app.rs:3426](../rustscp/crates/rscp-gui/src/app.rs#L3426) | đọc hết đường đi | Với mục Symlink, phía backend phân giải bằng resolve_remote_link trước khi chọn DownloadDir/DownloadFile; phía cục bộ dùng path.is_dir(). |
| chinh-18 (**đã sửa 27/12/2026**) | Bấm F5 hoặc F8 rồi Enter hay Esc như thói quen ở WinSCP thì không có gì xảy ra, phải dùng chuột bấm nút. | [rscp-gui/src/dialogs.rs:4853](../rustscp/crates/rscp-gui/src/dialogs.rs#L4853) | đọc hết đường đi | Hộp truyền: đặt con trỏ vào ô đích khi mở. Cả hai hộp: Enter = OK, Esc = Hủy khi là cửa sổ trên cùng và không phải phím lặp. |
| back-16 | Chép 50 tệp ở chế độ tiền cảnh mà tệp thứ 3 lỗi thì 47 tệp sau bị bỏ, chỉ thấy lỗi của một tệp. | [rscp-gui/src/app.rs:2199](../rustscp/crates/rscp-gui/src/app.rs#L2199) | đọc hết đường đi | Khi một mục lỗi thì hỏi bỏ qua/dừng hoặc chạy tiếp và tổng kết. Đưa mục đang chạy vào hàng đợi khi chạy nền. Giữ lựa chọn của người dùng cho cả lô, phân biệt 'không giới hạn' với 'không đổi', cộng dồn tiến độ. |
| back-17 | Mỗi lần Ctrl+C tệp trên máy chủ là một bản sao đầy đủ nằm lại trong %TEMP% mãi, kể cả tệp .env hay khóa riêng. | [rscp-gui/src/backend.rs:1528](../rustscp/crates/rscp-gui/src/backend.rs#L1528) | đọc hết đường đi | Xóa thư mục đệm cũ khi chép lần mới và khi thoát hoặc khởi động. Đặt thư mục soạn thảo dưới một gốc có tên riêng để dọn được. |
| hop-04 | Chọn nhiều tệp khác quyền rồi tích thêm một ô thì tất cả bị đặt theo quyền của tệp đầu, tệp bí mật 0600 có thể thành ai cũng đọc được. | [rscp-gui/src/dialogs.rs:7332](../rustscp/crates/rscp-gui/src/dialogs.rs#L7332) | đọc hết đường đi | Giữ mặt nạ bit bật/tắt/chưa xác định cho nhiều mục và gửi cặp (đặt, xóa) để tính quyền từng mục. add_x mặc định tắt. Khóa nút Áp dụng khi ô bát phân sai. |

## Nhóm thấp

| Mã | Làm gì thì bị gì | Vị trí | Chứng cứ | Cách sửa |
|---|---|---|---|---|
| core-09 | Tải cùng một tệp lên hai máy chủ, lần đầu bị ngắt và máy thứ hai còn phần dở của bản cũ thì tệp ở máy thứ hai có thể hỏng mà vẫn báo thành công. | [rscp-core/src/transfer.rs:376](../rustscp/crates/rscp-core/src/transfer.rs#L376) | đã chạy | Đưa user@host:port của phiên vào khóa và nội dung bản ghi (thêm hàm định danh phiên vào RemoteFileSystem). |
| core-15 | Tắt giữ thời gian sửa đổi rồi đồng bộ hai chiều theo thời gian thì tệp cứ bị chuyển qua lại mỗi lần chạy. | [rscp-core/src/sync.rs:412](../rustscp/crates/rscp-core/src/sync.rs#L412) | đọc hết đường đi | Trong execute_checklist, đặt xfer_opts.preserve_timestamp = true khi criterion là Time hoặc Both. |
| script-06 | Đặt -rawsettings trước URL, gõ thiếu dấu gạch chéo, hoặc mật khẩu có dấu '/' thì mật khẩu nằm nguyên văn trong tệp /log. | [rscp-script/src/engine.rs:503](../rustscp/crates/rscp-script/src/engine.rs#L503) | đã chạy | Đếm đúng n tham số của -rawsettings[n], và luôn kiểm tra '://' trước nhánh raw_settings. Che theo dấu '@' cuối cùng cho cả dạng không có '//'. |
| script-13 | Khi phiên phải nối lại, kết quả lệnh ghi ra tệp bị chen dòng cảnh báo có mã màu. | [rscp-cli/src/main.rs:607](../rustscp/crates/rscp-cli/src/main.rs#L607) | đã chạy | Đặt with_writer(std::io::stderr) và chỉ bật màu khi stderr là terminal. |
| script-14 | Script nhiều lệnh có /xmllog chạy chậm hơn hẳn vì mỗi lệnh ghi lại cả tệp XML hai lần. | [rscp-cli/src/main.rs:740](../rustscp/crates/rscp-cli/src/main.rs#L740) | đã chạy | Bỏ lần flush thừa và ghi nối thêm phần mới, hoặc chỉ ghi lại khi có sự kiện mới. |
| script-15 | Đặt /loglevel=2 để tìm lỗi kết nối thì tệp log vẫn y như cũ, không có thêm chi tiết nào. | [rscp-cli/src/main.rs:664](../rustscp/crates/rscp-cli/src/main.rs#L664) | đã chạy | Nối mức log với tracing của các crate giao thức và ghi vào tệp log, hoặc báo rõ rằng mức này chưa có tác dụng. |
| script-16 | Mở phiên SFTP tới thư mục không tồn tại vẫn báo thành công, lệnh sau mới lỗi mà không nói thư mục nào. | [rscp-proto-sftp/src/sftp.rs:198](../rustscp/crates/rscp-proto-sftp/src/sftp.rs#L198) | đã chạy | Sau khi kết nối, kiểm thư mục đầu có tồn tại (stat hoặc cd) và trả lỗi nêu tên thư mục. |
| script-17 | Mở phiên kèm thư mục rồi gõ `cd` không tham số thì báo lỗi và script dừng, thay vì về thư mục nhà. | [rscp-script/src/engine.rs:1840](../rustscp/crates/rscp-script/src/engine.rs#L1840) | đã chạy | Lấy thư mục nhà từ giao thức lúc cần (SFTP: realpath '.', FTP: PWD ngay sau khi đăng nhập) thay vì dựa vào URL. |
| script-18 | Chuyển tác vụ định kỳ có /logsize hoặc /stdout từ winscp.com sang rscp thì cả script không chạy, và README không báo trước. | [rscp-cli/src/main.rs:157](../rustscp/crates/rscp-cli/src/main.rs#L157) | đã chạy | Liệt kê các công tắc này trong README. Với /logsize nên chấp nhận kèm cảnh báo thay vì dừng cả script. |
| luu-11 | Site nhập từ WinSCP có đường dẫn khóa kiểu %USERPROFILE%\... thì không đăng nhập được cho tới khi sửa lại đường dẫn. | [rscp-proto-sftp/src/auth.rs:265](../rustscp/crates/rscp-proto-sftp/src/auth.rs#L265) | đã chạy | Mở rộng %BIẾN% cho khóa chính, khóa tunnel và thư mục cục bộ ngay trước khi dùng, giữ nguyên chuỗi gốc khi lưu. |
| luu-16 | Site WinSCP đặt keepalive 60 giây, nhập sang RustSCP thì keepalive bị tắt nên phiên để yên dễ bị ngắt. | [rscp-storage/src/import.rs:291](../rustscp/crates/rscp-storage/src/import.rs#L291) | đã chạy | Dùng chung phép tính của url.rs:625-632, kèm PingType. |
| luu-17 | Site FileZilla chọn 'Only use plain FTP' nhập sang thành FTPS nên không nối được vào máy chủ không có TLS. | [rscp-storage/src/import.rs:1068](../rustscp/crates/rscp-storage/src/import.rs#L1068) | đã chạy | Ánh xạ 6 thành Protocol::Ftp. |
| luu-18 | Nhập một tệp INI sửa tay có dấu % đứng trước ký tự như € hoặc tên mục có dấu thì chương trình sập. | [rscp-storage/src/import.rs:85](../rustscp/crates/rscp-storage/src/import.rs#L85) | đã chạy | Giải mã hai chữ số hex từ mảng byte như percent_decode trong url.rs:847. |
| hop-18 | Đổi giao thức của site thì cổng tự đặt bị thay bằng cổng mặc định, và site đang dùng khóa SSH đổi sang FTP thì báo lỗi dù đã nhập mật khẩu. | [rscp-gui/src/dialogs.rs:3668](../rustscp/crates/rscp-gui/src/dialogs.rs#L3668) | đọc hết đường đi | Nhớ giao thức cũ, chỉ đổi cổng khi đang là cổng mặc định của nó. Chỉ xét use_private_key và use_agent khi giao thức là SFTP/SCP. |

## Mã trùng đã gộp

core-02 = proto-02; core-03 = back-07; core-04 = script-03; core-05 = script-01; core-06 = chinh-07, chinh-08, back-03; core-10 = chinh-09, back-04; core-12 = hop-14; core-14 = hop-08; core-17 = back-14; proto-03 = chinh-02, back-01; proto-10 = script-02; proto-12 = back-13; proto-17 = script-07; script-05 = luu-07; luu-02 = hop-06; luu-03 = hop-05; luu-15 = back-18; chinh-01 = hop-02; chinh-03 = back-02; chinh-04 = back-06; chinh-05 = hop-01; chinh-10 = back-12; chinh-11 = back-05, hop-07; chinh-12 = back-11; chinh-16 = back-08; chinh-18 = hop-15; back-15 = hop-11

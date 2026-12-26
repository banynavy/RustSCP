# Bài học

## 1. Giao diện egui (rustscp)

- **Ghi nhớ (2026-12-26) — bố cục trong hàng ngang:** `ui.allocate_ui` kế thừa layout của cha. Trong `ui.horizontal*` nội dung sẽ xếp ngang. **Làm đúng:** dùng hàm `vertical_cell` trong `app.rs`, hoặc `scope_builder` với `Layout::top_down`.
- **Ghi nhớ (2026-12-26) — khung tự phình:** `Panel` có thể đổi cỡ lưu lại chiều cao nội dung sau mỗi khung hình. Nội dung cao hơn chỗ chứa dù 1 điểm ảnh thì khung lớn dần. **Làm đúng:** trừ đủ chiều cao tiêu đề, khoảng cách và viền; so vị trí khung giữa ảnh đầu và ảnh cuối của `--audit-screenshots`.
- **Ghi nhớ (2026-12-26) — phím chép/dán:** egui-winit nuốt `Ctrl+C`, `Ctrl+V` (kể cả kèm Shift/Alt). `key_pressed(Key::C)` không bao giờ đúng. Clipboard chỉ có tệp thì không có sự kiện nào ngoài lúc nhả phím V. **Làm đúng:** xử lý trong `RustScpApp::filter_raw_input` và `handle_raw_keys`.
- **Ghi nhớ (2026-12-26) — nút căn phải:** `ui.with_layout(right_to_left)` đặt trực tiếp trong cửa sổ sẽ chiếm hết chiều cao còn lại. **Làm đúng:** bọc trong `ui.horizontal` hoặc cấp chiều cao cố định.
- **Ghi nhớ (2026-12-26) — chữ trong bảng:** `Label` của egui mặc định bôi chọn được, nên chữ giành mất cú bấm và cú kéo của hàng. **Làm đúng:** đặt `ui.style_mut().interaction.selectable_labels = false` trước khi dựng bảng có hàng bấm/kéo được.
- **Ghi nhớ (2026-12-26) — kéo ra ngoài cửa sổ:** `DoDragDrop` giữ luôn sự kiện nhả chuột, và egui-winit bỏ sự kiện nhả khi con trỏ ở ngoài cửa sổ. **Làm đúng:** sau khi kéo xong, tự đưa `PointerButton { pressed: false }` vào `raw_input_hook` (cờ `RawKeys::release_button`).
- **Ghi nhớ (2026-12-26) — đối tượng COM cho kéo thả:** đối tượng "agile" bị gắn vào luồng cửa sổ khi đưa sang tiến trình khác, đọc máy chủ sẽ làm đơ cửa sổ. **Làm đúng:** `#[implement(..., Agile = false)]` và tạo trong MTA như `drag_out.rs`.

## 2. Chạy và kiểm thử

- **Ghi nhớ (2026-12-26) — exe báo "Permission denied":** lỗi 740 từ shell thường là manifest đòi quyền quản trị, không phải diệt virus chặn. Kiểm `rscp-gui.exe.manifest` trước.
- **Ghi nhớ (2026-12-26) — kiểm giao diện:** build và test qua không có nghĩa màn hình đúng. **Làm đúng:** chạy `rscp-gui.exe --audit-screenshots <thư mục>` rồi mở ảnh ra xem sau mỗi lần sửa giao diện.
- **Ghi nhớ (2026-12-26) — thử giao diện không cần chiếm chuột:** dựng cả ứng dụng bằng `eframe::CreationContext::_new_kittest` rồi đưa sự kiện chuột vào `Context::run_ui` (xem `Headless` trong `app/commands.rs`). Test hiện cửa sổ thật thì đánh dấu `#[ignore]`, chạy bằng `cargo test -p rscp-win-shell drag_out -- --include-ignored --test-threads=1`.
- **Ghi nhớ (2026-12-26) — thử giao thức:** unit test với máy chủ giả không thấy lỗi thiếu `Content-Length` trên S3. **Làm đúng:** sau khi sửa giao thức thì thử với `rclone serve sftp|ftp|webdav|s3` (có sẵn trên máy, không cần tải), và đặt `RUSTSCP_CONFIG_DIR` để không đụng cấu hình thật.

## 3. Đồng bộ và xóa

- **Ghi nhớ (2026-12-26) — danh sách rỗng khác với không đọc được:** mọi giao thức phải trả lỗi khi thư mục không tồn tại hoặc không mở được. Trả về danh sách rỗng thì đồng bộ kèm `-delete` xóa sạch phía bên kia. Khi thêm giao thức hay sửa `list_dir`, phải có test cho trường hợp này.

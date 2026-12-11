# Tool-Zalo

Bot Zalo chạy trong một tiến trình Node.js với `zca-js` và `ws`, không cần cơ sở dữ liệu ngoài.

- **Đăng ký / Đăng nhập bằng SĐT + Mật khẩu** (không OTP), tách biệt hoàn toàn danh sách bot, bộ lọc và tin nhắn theo từng tài khoản.
- **Quản lý nhiều bot Zalo song song:** quét QR trực tiếp trên trình duyệt, mã hóa lưu phiên AES-256-GCM và tự động khôi phục khi khởi động lại.
- **Nhận tin nhóm realtime & Lọc từ khóa trên RAM:** tìm kiếm/chọn nhóm theo dõi, từ khóa bao gồm (`Bất kỳ` / `Tất cả`), từ khóa loại trừ.
- **Nhận đơn siêu tốc** bằng nút **⚡ Nhận** hoặc **Auto**. Bot gửi mặc định `ok` kèm trích dẫn tin gốc, ưu tiên kết nối HTTP/2 được giữ sẵn.

## Cài đặt & Khởi chạy

Yêu cầu **Node.js >= 22**.

```powershell
npm install
npm run build
npm start
```

Mở trình duyệt tại `http://127.0.0.1:3000` (hoặc đổi cổng bằng biến `PORT`, ví dụ `$env:PORT='3001'; npm start`).

## Triển khai trên VPS AlmaLinux 9 (Node.js 22 + systemd)

```bash
dnf install -y git && git clone https://github.com/DuccDung/Tool-Zalo.git /opt/tool-zalo && bash /opt/tool-zalo/deploy/install-almalinux.sh
```

- File cấu hình môi trường: `/opt/tool-zalo/.env` (tham khảo `.env.example`).
- Cập nhật code mới: `bash /opt/tool-zalo/deploy/update.sh`.
- Xem log: `journalctl -u tool-zalo -f`.

## Kiểm thử

```powershell
npm run check
```

## Đo tốc độ phản hồi

- Sau khi đăng nhập dashboard, mở `/api/reply-stats` để xem p50, p95, p99 và số mẫu của Auto, Nhận thủ công và từng tuyến gửi. Số liệu giữ trong RAM cho tối đa 4.096 lượt gửi gần nhất của tiến trình. `eventLoopDelayMs` là số đo chung của tiến trình, với độ phân giải 10 ms.
- `dispatchMs` của Auto tính từ callback WebSocket đến lúc gọi gửi. `prepareMs` là thời gian tạo payload gửi nhanh. `responseHeadersMs` tính từ lúc transport bắt đầu lượt gửi đến khi nhận header phản hồi. Thời gian tổng bắt đầu tại backend, còn nhóm `unclassified` gồm các lượt qua SDK hoặc dừng trước khi có số liệu transport.
- Với nút **Nhận**, xem `tool-zalo:order-visible` và `tool-zalo:accept-response` trong bộ đo Performance của trình duyệt. `Server-Timing` trên API nhận đơn ghi thời gian xử lý phía máy chủ.
- Khi so VPS, dùng cùng nhóm thử nghiệm và lưu báo cáo trước/sau trong các khung giờ tương đương. So riêng lượt HTTP/2 nóng và lượt dự phòng, cùng tỷ lệ xác nhận và chưa rõ kết quả.
- **Chưa rõ kết quả** nghĩa là Zalo có thể đã nhận phản hồi. Dashboard khóa gửi lại cho đơn đó trong bộ nhớ. **Dùng bot dự phòng** mặc định tắt. Khi bật, chỉ một bot khác của cùng người dùng đã nhận chính tin gốc có thể gửi nếu bot chính chưa gửi được.

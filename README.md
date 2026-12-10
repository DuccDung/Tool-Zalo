# Tool-Zalo

Bot Zalo chạy local siêu nhẹ (1 tiến trình Node.js duy nhất, chỉ 1 thư viện runtime `zca-js`, không cần DB ngoài):

- **Đăng ký / Đăng nhập bằng SĐT + Mật khẩu** (không OTP), tách biệt hoàn toàn danh sách bot, bộ lọc và tin nhắn theo từng tài khoản.
- **Quản lý nhiều bot Zalo song song:** quét QR trực tiếp trên trình duyệt, mã hóa lưu phiên AES-256-GCM và tự động khôi phục khi khởi động lại.
- **Nhận tin nhóm realtime & Lọc từ khóa trên RAM:** tìm kiếm/chọn nhóm theo dõi, từ khóa bao gồm (`Bất kỳ` / `Tất cả`), từ khóa loại trừ.
- **Nhận đơn siêu tốc:** gửi tin thuần mặc định `ok` qua kết nối HTTPS Keep-Alive giữ nóng + mã hóa OpenSSL native (`⚡ Nhận` 1 chạm hoặc bật `Auto`).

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

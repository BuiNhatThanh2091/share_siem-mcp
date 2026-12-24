# Nghiệm thu offline SIEM MCP 0.5.0

**Chưa phê duyệt phát hành.** Bản thử build 44eb3a8c33a7267d, contract 2, Edge Extension 0.7.0. A là working tree sạch sau cập nhật Git fe2f842. B là thay đổi cục bộ chưa commit. Không có phép đo trên case thật trong báo cáo này.

## Kết quả A/B

| Phép đo | A | B | Nhận xét |
|---|---:|---:|---|
| Ngoại lệ đúng, replay 30 biến thể | 12/36 | 36/36 | Recall 33,3% lên 100% |
| Báo giả trong replay | 0 | 0 | Precision 100% ở cả hai |
| Thời gian replay so sánh, ms | 153,68 | 200,10 | Một lượt mỗi bản |
| QRadar mô phỏng, ngoại lệ đúng | 2/2 | 2/2 | Cùng ID 50 và 99, không có báo giả |
| Báo cáo sau hai tiến trình | 100/100 | 100/100 | 67 đã lưu, xử lý tiếp 33 |
| Số lần đọc adapter trước và sau restart | 100 + 0 | 100 + 0 | Không truy vấn lại ID đã có bằng chứng |
| Gọi hàm workflow chính | 10 | 10 | Thêm bốn lần đọc để đo cold và warm |
| Byte JSON của 10 lần gọi chính | 139 679 | 145 804 | Tăng 4,4% |
| Byte hai lần đọc report đầu để đo lặp | 76 581 | 78 625 | B mang thêm thông tin kiểm tra |
| Byte đọc lặp cùng trang report | 76 581 | 1 137 | Giảm 98,5% khi giữ snapshotId |
| Thời gian hai pha kể cả đọc thêm, ms | 2 380 | 2 569 | Tăng 7,9%, một cặp |
| 8 phản hồi guide qua stdio, byte | 112 324 | 7 856 | Giảm 93,0%, full so với start và resume |
| Tổng thời gian 8 guide, ms | 17,17 | 17,62 | Chưa gồm khởi động |
| Catalog JSON, byte | 39 367 | 41 068 | Tăng 4,3% |
| Instructions, byte | 914 | 546 | Giảm 40,3% |

Chỉ đo byte JSON, không quy đổi sang token. So sánh guide đo lượng nội dung theo bước, không chứng minh model hiểu đủ SOP. Warm cần giữ đúng trang cũ. Hai lần giảm warm là 98,43% và 98,59%, trung vị 98,51%. Không cộng tiết kiệm guide và warm. Chưa đủ mẫu để kết luận nhanh hơn. Chưa đo quota, token input/cache/output, tự dừng, chi phí cứu, độ chính xác của model hoặc đạt mục tiêu 95% tự hoàn thành.

## Phạm vi kiểm chứng

- node --test đạt 82/82, không bỏ qua test, 8,05 giây. git diff --check đạt. Dữ liệu fixture tạo cục bộ. Không ghi hệ thống thật.
- F01–05 có case rỗng và số Reference thay đổi, biến thể đầu/giữa/cuối, 98+2, 50/50, missing, query, IP, host mới, Logon Type, trường tùy chọn, 1.000 event và thiếu trang. A bỏ sót IP nguồn, Logon Type, query string và host ở replay so sánh. F04 thử ở lớp phân tích, chưa xác nhận truy vấn trả đủ trên SIEM thật.
- F06–08 có thêm, sửa, xóa và dependency, sai tenant/CID, nhiều ancestor, XQL chỉ khớp host, causality trùng, raw nguy hiểm và UNCERTAIN. Chưa kiểm chứng dữ liệu đến muộn ngoài cửa sổ nguồn trả về. Khi không có watermark tin cậy, đọc mới và báo gap nếu bị cắt. Chưa kiểm chứng split và quota Agentic trên dịch vụ thật.
- F09–12 có restart SQLite, revision cũ, hai stdio client giả lập, HSP 6 alert/10 task/2 DONE, 501 alert bị thiếu trang, formData và sourceRef đổi, tags, assignee, nhiều event, skipTrace một bước. Hai process mock dùng một bridge loopback riêng với ID đầu vào trùng và trả kết quả đảo thứ tự. Test quá 8 triệu ký tự và timeout sau dispatch không phát lại. Chưa xác minh tab active với Edge thật, CID thật, session hết hạn hay tranh chấp trên hai ứng dụng thật.
- F13 đã kiểm tra inventory không trace và hướng dẫn Practice. Chưa chấm hành vi model thật. Các fixture kiểm tra từng lớp và một số luồng tích hợp. Không suy ra coverage 100% cho toàn bộ tổ hợp F01–F13, C0–C5, client và model.
- Oracle trong replay là danh sách ID cài sẵn. Trong workload replay, findings là dữ liệu kiểm thử xác định để thử lưu và phục hồi, không phải nhận định do model tạo. Không dùng fixture để xác nhận #141836.

## Tái lập và quyết định

Xem OPERATIONS_V2.md. Kết quả ở replay-results.ndjson (A rồi B), benchmark-results.ndjson và workload-results.ndjson. Manifest nằm tại ../siem-baseline-00/manifest.sha256, hash 66FD2A782D1CC7525BAEA9BCD203E9680D725BA8590C8283B374646DB4860DCC. dependency.sha256 của soc-mcp-lite-next có hash 54546FBB8EA758A46C2E131182672DF2D3F6D36BDCFDD7E60224F853844FF3D8. Bản sao dùng junction node_modules và dependency cùng workspace. Các dependency cần giữ nguyên để so sánh.

Giữ legacy mặc định. Guided, durable cases, telemetry và mapping proof phải được chọn hoặc cấu hình riêng. Không tự động mở ghi khi thiếu mapping. Chưa có cờ riêng cho từng thay đổi an toàn. Khi quay lui phải đối chiếu mutation dở dang, giữ nguyên journal và khôi phục đồng bộ bộ source tương thích. Không dùng lại dữ liệu legacy thiếu scope.

## Cổng còn lại

Sau reload tập trung, kiểm tra soc_guide stage capabilities trên hai client, session_status Edge, phiên bản extension và tab active. Chỉ preview TENANTCODE #141836 theo NEXT_HSP_PREVIEW.md. Báo lỗi assignee thực tế nếu bị chặn. Không gửi previewSnapshot, không dùng CDP hay script cho case thật.

AGY CLI 1.5.27 liệt kê gemini-4-hydrogen-low và gemini-helium-low. Codex CLI 0.167.0, cache bộ chọn có gpt-6-luna và gpt-6.2-sol. Chưa xác nhận qua lượt chạy. Đề xuất pilot 12 lượt tối đa, F02 và F09 × A/B × ba cấu hình Hydrogen low, Helium low và Luna. Không tự chạy Sol, không tự thay model hoặc thêm lượt cứu. Chỉ chạy sau khi người dùng duyệt ngân sách, kiểm tra khả năng cô lập và model ID thực tế.

## Cập nhật sau reload
Codex MCP xác nhận 44eb3a8c33a7267d, contract 2. Edge Extension 0.7.0. #141836 bị chặn HSP_NOT_ASSIGNED_TO_ME. Người dùng đổi sang TENANTCODE #141831. Hai lượt soc_hsp_case preview trực tiếp qua Edge có source live, snapshot không đổi, Open M, 16/16 alert, 10 task, 2 DONE. Trả 2 form và draft, 16 cảnh báo UNVERIFIED_RAW. elastic_spaces trả rỗng. Không ghi. Chờ đúng Space TENANTCODE, xác minh Antigravity và duyệt pilot 12 lượt. Không yêu cầu reload lại Codex.
cache-replay.mjs và cache-results.ndjson kiểm tra C0–C3 với 100 ID. Cả A và B dùng lại 98 kết luận ở C1/C2 và 97 ở C3, đọc 100 ID mỗi lượt. C3 sửa outcome của một event, phát hiện thay đổi. Đã sửa fixture-source.mjs để đọc adapter ở từng lần gọi thay vì giữ hàm ban đầu. Chưa đo model.

## Kiểm tra cấu hình AGY
agy mcp list có 4 server, chưa có siem_mcp. soc_mcp_lite trỏ sang dự án khác. Đã chuẩn bị ../agy-siem-config.example.json chỉ gồm command, args, cwd. Không ghi đè cấu hình cá nhân, không đưa quyền SOC vào pilot fixture. Chờ người dùng quyết định bật server vận hành trên AGY và duyệt ngân sách riêng. Elastic qua Extension vẫn trả danh sách trống.

# ⚠️ ĐỌC TRƯỚC: bản chia sẻ đã che thông tin cá nhân

Bản này đã thay thông tin thật bằng tên giả. **Bạn cần đổi lại các giá trị sau (Find & Replace toàn thư mục) rồi mới dùng được:**

| Chuỗi giả | Đổi thành |
|---|---|
| `your-domain.example.com` | Domain gateway SIEM của bạn (ví dụ `abc.company.com`). Các subdomain như `sirpmain.`, `hsp.`, `ssd.`, `qradar-vdsc.`, `qradar-internal.` ghép phía trước, hãy giữ đúng tên subdomain thực tế của bạn. |
| `your-xsiam.xdr.sg.paloaltonetworks.com` | URL tenant Cortex XSIAM của bạn (nếu dùng XSIAM Web). |
| `your.email@example.com` | Email tài khoản TheHive/HSP của bạn (có trong `edge-extension/hspCase.mjs`). |
| `YOUR_THEHIVE_NAME` | Tên hiển thị assignee trong TheHive. Có thể đặt biến môi trường `THEHIVE_ASSIGNEE`. |
| `YOUR_NAME`, `your_name` | Tên của bạn. |
| `tenantcode` / `TENANTCODE` | Mã tenant/khách hàng của bạn (nếu dùng). |
| `yourplatform` / `YourPlatform` | Tên nền tảng/gateway của bạn. |


**Cấu hình bí mật:** copy `.env.example` thành `.env` rồi điền khóa của bạn (XSIAM, VirusTotal, AbuseIPDB...). Không commit `.env` và thư mục `data/`.

**Đã lược bỏ:** file `.env`, thư mục `data/` (phiên đăng nhập, profile trình duyệt, cơ sở dữ liệu điều tra), `HANDOFF*`, `IMPLEMENTATION_PROGRESS`, và các file kết quả `*.ndjson`. Bạn cần đăng nhập lại các nền tảng khi chạy lần đầu.

---

## Tổng quan cấu trúc thư mục

| Thư mục/file | Vai trò |
|---|---|
| `src/` | Mã nguồn MCP server (`server.mjs` là điểm vào, chạy qua stdio). |
| `edge-extension/` | Edge Extension đọc Kibana, QRadar, TheHive, HSP, XSIAM bằng phiên đăng nhập của trình duyệt. |
| `scripts/` | Script thiết lập Threat Intel (`ti-setup.ps1`, `ti-cli.mjs`). |
| `*.test.mjs` | Bộ test (`npm test`). |
| `PROMPT_MODE_*.md`, `GENERAL.md`, `INVESTIGATION.md`, `GUIDED.md` | Prompt và quy trình điều tra cho AI agent. |
| `start-profile.ps1`, `window.ps1` | Script khởi động Edge profile phụ trợ trên Windows. |
| `.env.example` | Mẫu biến môi trường. |

## Biến môi trường chính (`.env`)

| Biến | Ý nghĩa | Bắt buộc |
|---|---|---|
| `SIEM_EXTENSION_TOKEN` | Token hex 64 ký tự ghép MCP với Edge Extension | Có, nếu dùng Extension |
| `THEHIVE_ASSIGNEE` | Tên hiển thị assignee trong TheHive | Nên đặt |
| `XSIAM_BASE_URL`, `XSIAM_API_KEY_ID`, `XSIAM_API_KEY`, `XSIAM_AUTH_TYPE` | Truy cập REST của Cortex XSIAM | Nếu dùng XSIAM REST |
| `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY` | Tra cứu Threat Intel | Không (nhưng cần cho test TI) |
| `SIEM_USE_PROFILE` | `1` để dùng Edge profile đã đăng nhập | Tùy chọn |
| `CS_MCP_HOME` | Thư mục MCP CrowdStrike riêng | Nếu dùng CrowdStrike |

## Các bước thiết lập tóm tắt

1. Clone repo, chạy `npm ci`.
2. Find & Replace `your-domain.example.com` thành domain gateway thật (mục 3 bên dưới).
3. Sửa subdomain mặc định cho khớp hệ thống (mục 4).
4. Tạo `.env` từ `.env.example`, điền khóa và `SIEM_EXTENSION_TOKEN`.
5. Nạp `edge-extension` vào Edge (Developer mode), nhập token trong Options.
6. Đăng ký MCP server trong client AI của bạn: lệnh `node src/server.mjs` (cwd là thư mục dự án).
7. Chạy `npm test` để kiểm tra. Lỗi đã biết xem cuối mục này.
## Cách chạy nhanh và lưu ý (đọc kỹ)

1. `npm ci` (cần Node 22+; bản gốc thử trên Node 26). Trên Windows PowerShell nếu `npm` bị chặn script, dùng `npm.cmd`.
2. Copy `.env.example` thành `.env` và điền khóa. **Test `threat-intel.test.mjs` đọc file `.env` thật ở thư mục gốc**, thiếu `.env` sẽ có 2 test lỗi (`getTiStatus...`, `MCP stdio exposes ti_status...`). Điền khóa giả cũng qua.
3. **Domain gateway là phần quan trọng nhất phải đổi.** Code chỉ chấp nhận host kết thúc bằng `.your-domain.example.com` (xem `src/login-state.mjs`, `src/remote.mjs`, `src/login.mjs`). Chưa đổi thì đăng nhập, Extension và link SIEM sẽ bị từ chối. Find & Replace toàn thư mục: `your-domain.example.com` thành domain thật.
4. Subdomain mặc định (`bms`, `qradar-aeon`, `qradar-vdsc`, `sirpmain`, `hsp`, `db-hsoc`) là của dự án gốc. Sửa `src/browser-source.mjs`, `src/session.mjs`, `src/cases.mjs`, `src/qr-tenant.mjs` cho khớp hệ thống của bạn.
5. Ghép Edge Extension: tạo `SIEM_EXTENSION_TOKEN` là chuỗi hex 64 ký tự (`node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`), đặt vào `.env` và trang Options của extension. Nạp thư mục `edge-extension` ở chế độ Developer.
6. CrowdStrike dùng MCP riêng: đặt `CS_MCP_HOME` trỏ tới thư mục đó (mặc định là đường dẫn tương đối `../../../MCP/CS_MCP/` của máy gốc).
7. **Đổi email HSP (bắt buộc nếu dùng HSP).** Trong `edge-extension/hspCase.mjs` (khoảng dòng 118) code so sánh assignee của case với `your.email@example.com`. Nếu khác, mọi thao tác HSP bị chặn với lỗi `HSP_NOT_ASSIGNED_TO_ME`. Thay bằng email tài khoản HSP của bạn, rồi **Reload extension** trong Edge. Đây là chốt an toàn để không đụng vào case của người khác, đừng xóa dòng này.
8. Đặt biến `THEHIVE_ASSIGNEE` thành tên hiển thị thật của bạn trong TheHive (thay cho `YOUR_THEHIVE_NAME`). Giá trị này dùng để lọc case "của tôi" và kiểm tra điều kiện đóng case, nên không cần sửa code.

### Tóm tắt 3 thứ bắt buộc phải đổi
| Việc | Ở đâu |
|---|---|
| Domain gateway `your-domain.example.com` | Find & Replace toàn thư mục (mục 3) |
| Email HSP `your.email@example.com` | `edge-extension/hspCase.mjs` (mục 7) |
| Tên assignee TheHive | `THEHIVE_ASSIGNEE` trong `.env` (mục 8) |

Các chuỗi `tenantcode`, `YOUR_NAME`, `your_name`, `yourplatform` chỉ nằm trong tài liệu, test và câu thông báo, không ảnh hưởng chạy thật.

### Lỗi đã biết (có cả ở bản gốc)
- Test `tool-errors explains api_version_required, kql_unsupported and fallbackReason` lỗi (`HUNT_ITEM_REQUIRED_FIELDS`). Lỗi sẵn có của dự án gốc, không ảnh hưởng chạy thật.
- `ACCEPTANCE_SOC.md`, `OPERATIONS_V2.md` nhắc tới file đã lược bỏ (`NEXT_HSP_PREVIEW.md`, `*.ndjson`). Chỉ là tham chiếu tài liệu.
- Tên giả như `tenantcode`, `YOUR_THEHIVE_NAME` còn trong tài liệu và ví dụ, hãy thay bằng giá trị của bạn.

---
# SIEM MCP

Máy chủ MCP chạy qua stdio cho các tác vụ SOC. Dự án kết nối Elastic/Kibana, QRadar, Cortex XSIAM và CrowdStrike để đọc cảnh báo, tìm sự kiện và lưu kết quả điều tra. Các công cụ TheHive hỗ trợ tìm, đọc, điền và đóng case theo quy trình tương ứng. Với HSP, công cụ hiện đọc các hàng đang hiển thị trong Alert Operations.

## Công cụ chính

| Nền tảng | Công cụ và phạm vi |
| --- | --- |
| Elastic/Kibana | `elastic_spaces`, `elastic_alerts_tabs` để xác định Space và tab. `siem_mode_a` để kiểm kê theo view, điều tra theo cụm và lưu kết luận theo ID. |
| QRadar | `siem_qradar` để đọc Offense, `qradar_aql` để truy vấn sự kiện. `siem_mode_a` hỗ trợ tổng hợp AQL cho các nhóm Offense phù hợp và giữ mẫu sự kiện theo từng Offense. |
| Cortex XSIAM | `xsiam_issues`, `siem_xsiam` để đọc Issue hoặc dữ liệu REST. `xsiam_mode_a` điều phối workload và dùng XQL qua phiên Web. Có thể dùng `fullView=true` khi yêu cầu đọc toàn bộ view hiện tại. |
| CrowdStrike | `soc_cs_status`, `siem_cs` và `siem_trace` dùng MCP CrowdStrike riêng. Chọn đúng khách hàng hoặc CID khi truy vấn. |
| TheHive | `thehive_search` để tìm case, `thehive_investigate` cho case thường. Case có tag `noibo` dùng quy trình nội bộ tương ứng. |

## Cài đặt và khởi động

- Dùng Windows và Node.js có hỗ trợ `node:sqlite`.
- Đã đóng gói sẵn 7 module phụ thuộc từ `soc-mcp-lite-next/src/` vào `vendor/soc-mcp-lite-next/src/` (không cần đặt thư mục `soc-mcp-lite-next/` hoặc đặt tên repo là `siem-mcp` nữa). Profile Edge mặc định dùng `./data/profile` (hoặc đặt `SIEM_EDGE_PROFILE_DIR`). Các tích hợp ngoài tùy chọn: `CS_MCP_HOME` (CrowdStrike) và `Case_mau/` (Mode C).
- Các công cụ Web dùng profile Edge dành cho SIEM qua CDP tại `127.0.0.1:43139`. Khi cần khôi phục profile, dùng [start-profile.ps1](start-profile.ps1). Mở đúng tab và đăng nhập hệ thống cần dùng.
- Cấu hình truy cập riêng cho máy qua biến môi trường hoặc `.env` ở thư mục dự án. Với CrowdStrike, có thể đặt `CS_MCP_HOME` trỏ tới thư mục MCP CrowdStrike.

Chạy từ thư mục `siem-mcp`.

```powershell
npm ci
npm start
```

Khi cấu hình MCP client, đặt thư mục làm việc là `siem-mcp` và chạy `node src/server.mjs` qua stdio. Sau khi thay đổi schema công cụ, nạp lại kết nối MCP để client nhận schema mới.

## Sử dụng

Liệt kê công cụ hoặc đọc hướng dẫn Mode A qua client dòng lệnh.

```powershell
node call.mjs
'{"step":"guide"}' | node call.mjs siem_mode_a
'{"step":"guide"}' | node call.mjs xsiam_mode_a
```

- **Elastic và QRadar.** Bắt đầu bằng `siem_mode_a` với `step=begin`, giữ `workloadId` để xem tiến độ, cụm, bằng chứng và báo cáo. Dùng `autoTrace=false` cho kiểm kê. Với Elastic, khi bỏ khoảng thời gian và bộ lọc trạng thái, Mode A lấy phạm vi từ tab Alerts đã chọn.
- **XSIAM.** Dùng `xsiam_mode_a` để lấy inventory, gửi XQL theo nhóm Issue, theo dõi job và đối chiếu bằng chứng trước khi ghi nhận định. Mặc định lấy 60 phút nếu không chọn `fullView` hoặc truyền `windowMinutes`.
- **Workload lớn.** Dùng `compact=true` cho các lần thăm dò tiến độ và đọc kết quả theo trang. Kiểm tra bằng chứng đầy đủ cho ngoại lệ, các ID thiếu log và kết quả bị cắt. Dùng `resume` với `workloadId` sau gián đoạn.

Lịch sử và bằng chứng điều tra được lưu trong SQLite cục bộ dưới `data/`. Git bỏ qua `.env`, `data/` và `node_modules/`.

## Kiểm thử và tài liệu

Chạy bộ kiểm thử trong repo bằng `npm test`.

- [Mode A cho Elastic và QRadar](PROMPT_MODE_A_SOC.md)
- [Mode A cho XSIAM](PROMPT_MODE_A.md)
- [Quy trình điều tra và xử lý TheHive](INVESTIGATION.md)
- [Ghi chú ánh xạ hệ thống và khách hàng](MAPPING_NOTES.md)

## MCP 0.5.0 thử nghiệm
Đọc [hướng dẫn vận hành](OPERATIONS_V2.md), [guide theo bước](GUIDED.md), [báo cáo A/B](ACCEPTANCE_SOC.md). Phản hồi mặc định vẫn theo contract legacy. Bản thử đi cùng Extension 0.7.0.

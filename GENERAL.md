# General — Tìm kiếm, đọc và thống kê

- Với Offense AEON đang Open theo Start Date, truyền status=open, timeField=start_time và from/to ISO theo [from,to). Nếu REST trả 403, MCP tự dùng Web OffenseList qua Edge. Xem nguồn ở scope.inventorySource. Trạng thái hoặc trường thời gian khác vẫn cần REST. Khi chỉ thống kê, dùng siem_mode_a begin với autoTrace=false.


1. Xác định đối tượng, khách hàng, khoảng giờ, người phụ trách, trạng thái và cách nhóm từ yêu cầu. “Của tôi” dùng tên hiển thị YOUR_THEHIVE_NAME theo handoff nếu người dùng chưa chỉ định tên khác. Để trống assignee khi cần tìm mọi người.
2. TheHive dùng thehive_search. Mặc định Open, sắp xếp ngày tạo mới nhất. status=All cho lịch sử mọi trạng thái. customer là mã khách hàng. tag là nhãn, title tìm chuỗi con. from bao gồm, to loại trừ, ISO có múi giờ. “Tạo hôm nay” dùng createdAt từ 00:00 +07:00 tới ngày kế. “Cập nhật trong ca” dùng updatedAt. Giờ cập nhật có thể khác giờ đóng.
3. Ví dụ tìm Case Open của tôi tại BMS dùng {"assignee":"YOUR_THEHIVE_NAME","customer":"bms","status":"Open","limit":30,"offset":0}. Giữ bộ lọc, đặt offset bằng nextOffset khi more=true. Khi cần toàn bộ, đọc tới more=false, loại trùng theo customer và caseId. Nêu missingTime, excluded và discoveryStatus nếu ảnh hưởng số liệu. Nếu danh sách thay đổi giữa các trang, đối chiếu lại ID.
4. Với ELK theo ca, dùng siem_mode_a begin, platform=elastic, spaceUrl, from/to ISO, autoTrace=false. Bỏ status để giữ bộ lọc Alerts. Xem status tới running=false rồi so scope.uiTotal, total và unique. Chỉ dùng siem_elastic inventory khi cần index thô gồm cả Building Block. Có sẵn ID và customer thì đọc thẳng soc_thehive_inspect với operation=snapshot để lấy Case và Task, inventory để xem Alert. Đối với nhiều Case cần xử lý, chốt danh sách ID trước khi đổi trạng thái để tránh nhảy trang.
5. Nguồn khác dùng elastic_spaces rồi siem_elastic với operation=views hoặc alerts, siem_qradar với operation=offenses, xsiam_issues theo view hiện tại. Khi cần truy vấn, chọn ngôn ngữ theo soc_guide mode A. Kiểm tra phiên bằng session_status khi cần. Dùng browser_show khi cần đăng nhập và browser_hide sau khi xong.
6. Trả lời theo yêu cầu. Nếu đếm, nêu phạm vi và tổng ID duy nhất theo nhóm. Nếu tìm Case, trả ID, khách hàng, tên, người phụ trách, trạng thái, Severity, giờ UTC+7. Nêu rõ khi kết quả chỉ là một trang hoặc mẫu. Với yêu cầu tiếp theo, tái sử dụng danh sách ID và bộ lọc đã có.

## QRadar theo ca

- Một ID dùng siem_qradar operation=offense hoặc siem_trace. Khi review theo giờ, dùng siem_qradar operation=inventory với from và to ISO theo [from,to). Dùng timeField=start_time cho Offense phát sinh, last_updated_time cho cập nhật cuối, close_time cho đóng. status mặc định all, hoặc open, closed, hidden.
- Ví dụ mẫu ca 9–17 giờ Việt Nam, thay ngày theo yêu cầu trước khi gọi.
  {"operation":"inventory","from":"2026-12-19T09:00:00+07:00","to":"2026-12-19T17:00:00+07:00","timeField":"start_time","status":"all","limit":50}
- Giữ bộ lọc, dùng nextCursor làm cursor cho đến khi more=false. Kiểm tra rangeVerified, excluded, tổng ID duy nhất và total. Nếu trang lặp ID, mất cursor, tổng thay đổi hoặc thiếu Content-Range, ghi mức phủ thực tế. QR_HTTP_403 nghĩa là endpoint inventory từ chối quyền. Khi đó operation=offenses là danh sách gần đây. Chỉ báo kết quả trên phạm vi đọc được.

## CrowdStrike qua CS_MCP

1. Gọi soc_cs_status. Nếu sessionAlive=false, gọi siem_cs operation=login một lần. Chờ đăng nhập SSO/MFA trong Chrome riêng. Khi còn LOGIN_IN_PROGRESS kiểm tra lại soc_cs_status. Sau khi xác minh phiên, CS_MCP tự đóng cửa sổ đăng nhập.
2. Dùng siem_cs operation=cids đối chiếu alias và currentCid. Khi cần chuyển sang đúng khách hàng được giao, dùng operation=switch với customer là alias hoặc CID, xác nhận currentCid. Nếu thiếu mapping, ghi rõ khách hàng cần xác nhận.
3. Dùng operation=detections với customer, filter FQL, sort, offset, limit. Dùng details với customer và ids là mảng composite ID. Khi cần truy vấn LogScale dùng events với customer, query, from/to (ISO hoặc 24h và now), repo, maxPolls và limit. Kiểm tra done, cancelled và truncated.
4. Trace một Detection qua siem_trace platform=crowdstrike, customer, id, workloadId, minutes và limit. Mặc định ±15 phút và 100 dòng. Đọc CID, aid, mốc thời gian, hành vi, trạng thái bảo vệ. Dùng cùng alias trong lịch sử. Khi làm Case, gọi thehive_investigate step=trace theo Reference sau khi xác nhận CID.

## Hướng dẫn MCP 0.5.0

Contract v2 hỗ trợ soc_guide mode general stage start. Thống kê với autoTrace=false. Không suy ra đã xác minh bằng chứng từ inventoryMatched. Báo total không xác định, ID bị trùng hoặc thay đổi giữa các trang.

# Mode B — Soạn, điền và đóng Case

## Quy tắc Fill chung cho HSP và TheHive

Sử dụng đúng `case-template.txt` và bộ kiểm tra Mode B cho Description của cả hai hệ thống. Giữ nguyên nhãn, thứ tự, thụt dòng và How giống What. When dùng thời gian đầu tiên có bằng chứng, quy đổi sang giờ Việt Nam. Nêu rõ khi chỉ có thời gian phát cảnh báo. Không gán thời gian phát cảnh báo cho sự kiện gốc.

- Đối chiếu từng alert bằng ID, reference, thời gian, rule, host, user, IP, process và command thực có. Ghi riêng nguồn Alert và Raw log trong phần Futher investigate. Liên kết log với đúng tenant, reference, eventIndex. Chỉ trích trường thật của sự kiện, loại bỏ bí mật.
- Query và mô tả rule chỉ giải thích điều kiện phát hiện. Không dùng chúng làm bằng chứng cho số lần thực tế, Event ID, Logon Type, đặc quyền, action, kết nối thành công hoặc nguyên nhân. Không gộp nhiều alert thành nhiều lần thực thi nếu thiếu PID, session hoặc event gốc.
- Với mỗi khoảng trống ghi “Cần thêm thông tin xác minh” và tên trường hoặc nguồn còn thiếu. Phân biệt xác thực thành công với xâm nhập thành công. Tách các máy, tài khoản và phiên chưa có bằng chứng liên hệ. Thiếu dữ liệu bắt buộc thì chỉ preview.

## HSP qua extension

- Dùng `soc_hsp_case` với `browserSource=edge_extension`, tenantId, caseNumber dạng chuỗi giữ số 0 đầu và recordId nội bộ HSP. `preview` đọc case, task và alert. Khi có analysis, đối chiếu từng alertId với findings và xem descriptionDraft trước khi ghi. Chỉ ghi khi người dùng yêu cầu.
- Task 1 và 2 phục vụ SLA. Kiểm tra trạng thái DONE riêng. Fill chính thức ghi Markdown vào Detail → Edit Description → Save theo case-template.txt. Priority và Severity đều Medium. Áp dụng mục Viết và đối chiếu bên dưới. Khi thiếu xác minh ghi “Cần thêm thông tin xác minh”. Ghi When theo giờ Việt Nam, không thêm hậu tố múi giờ. How trong Description lặp nguyên văn What theo bộ kiểm tra mẫu. Đưa phân tích kỹ thuật bổ sung vào further_investigate và bằng chứng vào findings.
- `fill` giữ Open. `severity` chỉ đưa Severity về Medium. Chỉ sử dụng `fill_close` khi được giao đóng case và đủ bằng chứng. Cần final_finding và kết quả phân loại nhất quán. Đọc lại từng bước. Khi verified=false, kiểm tra completed, stage, trạng thái task và bản lưu thực tế trước khi tiếp tục.

## TheHive

## Chọn đúng việc

- Có danh sách cần tìm thì dùng thehive_search theo hướng dẫn general. Mặc định khi xử lý hàng loạt của tôi, lấy Open của YOUR_THEHIVE_NAME, mọi khách hàng, tách Anomaly theo tiêu đề hoặc tag trừ khi yêu cầu có phạm vi khác.
- Với từng ID, dùng soc_thehive_inspect operation=snapshot. Đọc customer, owner login, tag, trạng thái, Severity, Description và Task. Dùng tên hiển thị để tìm danh sách và owner login từ snapshot cho thao tác đóng.
- “Soạn” trả nội dung trong chat. “Xem trước” dùng preview khi được yêu cầu. “Fill” ghi Description. “Close Only” cho noibo giữ Description. Khi được yêu cầu đóng Case thường, thực hiện đầy đủ điều tra, Fill và Close. “Điều tra rồi xử lý” áp dụng Mode A trước khi đề xuất cách xử lý. Các yêu cầu cụ thể quyết định bước nào cần làm.

Trước mọi thao tác đóng, Case phải được assign cho YOUR_THEHIVE_NAME theo cấu hình. Người dùng tự assign. Priority Description theo Severity gốc: Low → Low, Medium/High/Critical → Medium. Khi đóng, Severity High/Critical hạ về Medium.

## Chọn nhánh theo tag

1. Case thường dùng thehive_investigate theo hướng dẫn bên dưới. Giữ cùng investigationId. Nếu begin trả PREVIOUSLY_INVESTIGATED, dùng kết quả trước để trả lời. Khi người dùng yêu cầu ghi mới, begin lại với refresh=true. Khi cần đóng Case thường, trace SIEM rồi gọi fill_close với analysis, classification, closeSummary. Nếu chỉ cần Fill và người dùng yêu cầu bỏ trace Case này, đặt skipTrace=true tại begin và fill hoặc preview.
2. Case noibo dùng thehive_noibo để tìm theo assignee hoặc đọc thẳng ID. Close Only dùng thehive_close_only với caseId, customer, owner. Fill và đóng dùng thehive_fill_close với thêm descriptionDraft, classification và closeSummary. Chọn False Positive khi xác minh phát hiện nhầm, Indeterminate khi chưa xác định. Nếu chỉ cần bản nháp, soạn theo template. Công cụ ghi riêng Description hiện dành cho Case thường.
3. Phân biệt kết luận điều tra và lựa chọn thao tác. Khi được hỏi nên làm gì, nêu evidence, tác động, điểm cần xác minh và đề xuất. Với TP hoặc nguy cơ đang tiếp diễn, nêu phần cần xử lý tiếp và bằng chứng ưu tiên cho người trực. Với Close Only theo chỉ định, báo thao tác thực tế và trạng thái sau đóng.

## Viết và đối chiếu

- Tóm tắt ai làm gì, ở đâu, lúc nào, kết quả và ảnh hưởng. What mô tả hành vi thực tế. Where ghi nguồn log. Who tách tài khoản và máy. Protection lấy action quan sát được. Recommendation hướng tới khách hàng, Nextstep hướng tới người trực.
- Đưa log tiêu biểu cho từng hành vi vào findings, liên kết reference với eventIndex nếu có. Khi nhiều Alert cùng rule, kiểm tra điểm khác biệt về user, host và kết quả. Nêu chỗ chưa rõ bằng “Cần thêm thông tin xác minh”.
- Đọc lại sau thao tác. Báo từng ID, trạng thái trước/sau, phần đã ghi, kết quả Task và Severity nếu có đóng. Nếu gián đoạn, đối chiếu trạng thái hiện tại trước khi tiếp tục các ID còn thiếu.

## Hướng dẫn MCP 0.5.0

Contract v2 giữ previewSnapshot riêng cho mô phỏng. Với HSP live luôn dùng browserSource=edge_extension, preview trực tiếp. Dùng snapshotId lượt trước và responseProfile=guided khi xem lại. Nếu changedIds khác rỗng, đọc lại snapshot đầy đủ và phân tích phần thay đổi. Không dùng raw do caller cung cấp để ghi. Với mapping đã xác minh, siem_trace nhận hspTenant, trả evidenceId và eventIds. findings[].proof dùng evidenceId, eventId cùng minutes và limit đã trace. MCP đọc lại log trước khi dùng. Thiếu raw phải nêu rõ và không ghi. Xem GUIDED.md. Không phát lại thao tác ghi sau timeout.

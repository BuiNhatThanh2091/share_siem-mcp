# Ghi chú mapping khách hàng và nguồn SIEM

Dùng khi nhận Alert, Reference hoặc yêu cầu review ca. Đối chiếu khách hàng, nguồn, ID gốc và thời gian trước khi chọn phiên. Ghi chú này để người trực mở đúng hệ thống và bổ sung alias khi cần.

| Khách hàng | Nguồn theo code hiện tại | Thông tin cần đối chiếu |
|---|---|---|
| OCB | XSIAM | Issue ID số và nguồn Cortex/XSIAM. Với review view, mở Issues và chọn filter. |
| AEON | QRadar | Offense ID số và nguồn QRadar. Mở phiên console tương ứng. |
| BMS | Elastic | Space /s/bms. Dùng elastic_spaces để lấy đúng URL đã mở. |
| Finviet | Elastic theo ví dụ người dùng | Cần mở Kibana của Finviet, xác nhận URL Space, tên khách hàng trên TheHive và Data View chứa log gốc. |
| Khách hàng dùng Elastic khác | Elastic | Code tìm Space có đường dẫn /s/<tên khách hàng viết thường>. Nếu tên khác hoặc có nhiều kết quả, ghi lại URL và alias để người trực xác nhận. |
| HSC | Elastic (cần đối chiếu Space `/s/hsc`) | Từng gặp `logs-akamai.log-hsc`, `logs-ibs-hsc*`, `enrich-hostname`, `enrich_domain` (bảng enrich có thể thiếu `@timestamp`). Dùng `elastic_indices` hoặc `elastic_search_dsl` trước khi đoán tên view/field. |
| FamilyMart / WSE / GMD / DLVN | Elastic (cần đối chiếu URL Space) | Dùng `siem_elastic(operation="views")` (đã rút gọn & cache 5p) hoặc `elastic_indices` để xác nhận chính xác tên Data View/stream trước khi chạy ES|QL/KQL. Luôn kèm `KEEP`/`STATS` trong ES|QL. |
| Khách hàng dùng Falcon | CS_MCP | Đối chiếu alias khách hàng, CID đang hoạt động và composite ID của Detection. Phiên đăng nhập riêng của CS_MCP. |

Khi cần người trực hỗ trợ, ghi một dòng cho từng nguồn còn thiếu.

| Case / Reference | Customer | Nguồn dự đoán và căn cứ | Space / CID cần xác nhận | Người trực cần mở gì |
|---|---|---|---|---|

Tiếp tục phần có dữ liệu. Nếu chỉ cần phân tích log đã cung cấp, dùng các trường có trong log và nêu kết luận nào còn cần đối chiếu nguồn.

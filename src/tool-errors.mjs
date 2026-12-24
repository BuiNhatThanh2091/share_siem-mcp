// Định dạng lỗi rõ ràng: mỗi mã lỗi phải trả rõ nguyên nhân (reason) và hướng xử lý (action).
// Các cặp [reason, action] ưu tiên tiếng Việt ngắn gọn, giữ nguyên tên kỹ thuật/header/query khi cần.
const detailsMap = {
  // === Edge Extension / Bridge / Worker ===
  EDGE_EXTENSION_ELASTIC_API_RELOAD_REQUIRED: [
    'Extension đang chạy bản cũ chưa hỗ trợ gọi trực tiếp API Elastic từ Worker.',
    'Vào edge://extensions bấm Reload cho SIEM MCP Web Connection rồi thử lại.'
  ],
  EDGE_EXTENSION_VERSION_REQUIRED: [
    'Phiên bản Edge Extension không khớp yêu cầu tương thích của thao tác ghi này.',
    'Reload extension bản mới nhất trong edge://extensions và khởi động lại MCP server.'
  ],
  EDGE_EXTENSION_PAIRING_REQUIRED: [
    'Tiến trình MCP chưa có SIEM_EXTENSION_TOKEN hợp lệ (64 ký tự hex) để ghép nối với Extension.',
    'Kiểm tra SIEM_EXTENSION_TOKEN trong .env của siem-mcp và nhập cùng mã ở Extension Options.'
  ],
  EDGE_EXTENSION_NOT_CONNECTED: [
    'Extension Worker chưa nhận lệnh trong thời hạn chờ của bridge (chưa bật, chưa ghép nối, hoặc đang ngủ).',
    'Kiểm tra Extension đang bật trong Edge, đúng mã ghép nối, và chỉ chạy một bridge trên cổng 43149.'
  ],
  EDGE_EXTENSION_BRIDGE_RESULT_TIMEOUT: [
    'Extension Worker đã nhận lệnh nhưng bridge không nhận lại kết quả trước khi hết hạn.',
    'Kiểm tra thao tác trên SIEM có đang quá tải không; thu hẹp khoảng giờ hoặc limit rồi thử lại.'
  ],
  EDGE_EXTENSION_BRIDGE_PORT_UNAVAILABLE: [
    'Không thể mở hoặc kết nối tới cổng bridge cục bộ (127.0.0.1:43149).',
    'Kiểm tra có tiến trình khác chiếm cổng 43149 không hoặc khởi động lại MCP server.'
  ],
  EDGE_EXTENSION_OWNER_UNVERIFIED: [
    'Phản hồi từ tiến trình đang giữ cổng bridge không vượt qua xác thực HMAC.',
    'Đóng tiến trình MCP cũ/lệch token rồi khởi động lại siem_mcp.'
  ],
  EDGE_EXTENSION_DISPATCH_UNCERTAIN: [
    'Shared bridge không trả về phản hồi đã xác thực nên chưa rõ lệnh đã thực thi hay chưa.',
    'Nếu là thao tác ghi, đọc lại trạng thái live trước khi thử lại để tránh ghi trùng.'
  ],
  EDGE_EXTENSION_API_WORKER_TIMEOUT: [
    'Worker hết thời gian chờ khi gọi trực tiếp API Elastic.',
    'Thu hẹp phạm vi/thời gian hoặc kiểm tra kết nối YourPlatform/Kibana rồi thử lại.'
  ],
  EDGE_EXTENSION_TAB_WORKER_TIMEOUT: [
    'Worker hết thời gian chờ khi chạy thao tác bên trong tab. Xem lastStage để biết bước bị kẹt.',
    'Kiểm tra tab đích có bị sleep/discard hoặc treo không; F5 tab đó nếu cần.'
  ],
  EDGE_EXTENSION_SEARCH_WORKER_TIMEOUT: [
    'Worker hết thời gian chờ khi thực hiện truy vấn tìm kiếm Elastic. Xem lastStage để biết bước bị kẹt.',
    'Thu hẹp khoảng thời gian, đổi sang dataset cụ thể hơn hoặc giảm limit trước khi thử lại.'
  ],
  EDGE_EXTENSION_REQUEST_TIMEOUT: [
    'Thành phần cũ báo timeout nhưng không định vị được tầng bị kẹt (Worker hay Bridge).',
    'Reload Extension và khởi động lại MCP server để dùng mã lỗi tách tầng mới.'
  ],
  EDGE_EXTENSION_FETCH_TIMEOUT: [
    'Yêu cầu HTTP hoặc bước đọc body phản hồi quá thời hạn chờ trong trình duyệt.',
    'Kiểm tra tốc độ mạng/VPN YourPlatform hoặc thử lại với phạm vi nhỏ hơn.'
  ],
  EDGE_EXTENSION_SEARCH_FETCH_TIMEOUT: [
    'Truy vấn tìm kiếm Elastic hoặc bước đọc kết quả vượt quá thời hạn chờ (45s).',
    'Thu hẹp khung thời gian, thêm điều kiện lọc chính xác hoặc giảm limit.'
  ],
  EDGE_EXTENSION_FETCH_FAILED: [
    'Trình duyệt không hoàn tất được request HTTP (lỗi mạng, mất VPN YourPlatform, bị hủy hoặc chặn CORS).',
    'Kiểm tra mạng/VPN YourPlatform và xác nhận tab SIEM vẫn truy cập được.'
  ],
  EDGE_EXTENSION_INVALID_JSON: [
    'Server gắn header JSON nhưng nội dung trả về không parse được (thường do bị cắt hoặc proxy chen trang lỗi).',
    'Kiểm tra phiên đăng nhập YourPlatform/SIEM trên Edge rồi thử lại.'
  ],
  EDGE_EXTENSION_EXPECTED_JSON: [
    'Endpoint không trả về JSON hợp lệ (thường là trang HTML đăng nhập hoặc phản hồi rỗng).',
    'Kiểm tra đăng nhập YourPlatform/Kibana trên Edge profile đang ghép nối.'
  ],
  EDGE_EXTENSION_LOGIN_REQUIRED: [
    'Request bị 401, redirect hoặc trả opaque redirect — phiên đăng nhập trình duyệt đã hết hạn hoặc thiếu cookie.',
    'Mở Edge chính, đăng nhập lại YourPlatform/SIEM (F5 tab) rồi gọi lại lệnh.'
  ],
  EDGE_EXTENSION_RESULT_TOO_LARGE: [
    'Dữ liệu trả về từ Worker vượt giới hạn 8MB của bridge.',
    'Giảm limit, thu hẹp khoảng thời gian hoặc phân trang nhỏ hơn.'
  ],
  EDGE_EXTENSION_MALFORMED_RESULT: [
    'Bridge không giải mã được JSON kết quả mà Worker gửi về.',
    'Reload Extension và thử lại; nếu lặp lại kiểm tra kích thước/nội dung phản hồi.'
  ],
  EDGE_EXTENSION_WORKER_REFERENCE_ERROR: [
    'Lỗi code nội bộ trong Extension Worker (ReferenceError: biến chưa khai báo) tại lastStage.',
    'Báo lại mã lỗi kèm lastStage để sửa file worker.js.'
  ],
  EDGE_EXTENSION_WORKER_TYPE_ERROR: [
    'Lỗi code nội bộ trong Extension Worker (TypeError: sai kiểu dữ liệu/null) tại lastStage.',
    'Báo lại mã lỗi kèm lastStage để sửa file worker.js.'
  ],
  EDGE_EXTENSION_REQUEST_FAILED: [
    'Extension Worker gặp lỗi không thuộc mã lỗi đã phân loại.',
    'Kiểm tra lastStage, reload Extension và xem Console của service worker trong edge://extensions.'
  ],
  EDGE_EXTENSION_SITE_PERMISSION_REQUIRED: [
    'Extension chưa được Edge cấp quyền truy cập origin SIEM này.',
    'Mở Extension Options, thêm/lưu lại URL máy chủ và bấm Allow khi Edge hỏi quyền.'
  ],
  EDGE_EXTENSION_SOURCE_UNSUPPORTED: [
    'Origin hoặc đường dẫn Space nằm ngoài danh sách được Extension hỗ trợ hoặc chưa mở tab của host đó.',
    'Mở 1 tab SIEM của host này trong Edge hoặc thêm URL vào Extension Options.'
  ],
  EDGE_EXTENSION_REQUEST_UNSUPPORTED: [
    'HTTP method, query param hoặc endpoint không nằm trong allowlist chỉ-đọc của Extension.',
    'Kiểm tra lại URL/tham số gọi tool (chỉ hỗ trợ endpoint đọc đã được phép).'
  ],
  EDGE_EXTENSION_INVALID_TARGET: [
    'URL đích không phải HTTPS origin/Space hợp lệ (chứa query, hash, user:pass hoặc sai dạng /s/<tên>).',
    'Truyền đúng dạng https://<host> hoặc https://<host>/s/<space>.'
  ],
  EDGE_EXTENSION_TARGET_REQUIRED: [
    'Lệnh qua Edge Extension bắt buộc truyền tường minh spaceUrl (Elastic) hoặc qradarOrigin (QRadar).',
    'Bổ sung đúng spaceUrl hoặc qradarOrigin của khách hàng rồi gọi lại.'
  ],
  EDGE_EXTENSION_REQUIRED: [
    'Thao tác này chỉ được hỗ trợ khi dùng browserSource="edge_extension".',
    'Truyền browserSource="edge_extension" trong tham số gọi tool.'
  ],
  EDGE_EXTENSION_TAB_CHANGED: [
    'Tab hoặc trang được chọn đã đổi URL, điều hướng sang nơi khác hoặc bị đóng giữa lúc chạy.',
    'Giữ tab SIEM ổn định trên đúng trang rồi thử lại.'
  ],
  EDGE_EXTENSION_TAB_FROZEN: [
    'Edge báo tab đang ở trạng thái frozen (ngủ/đóng băng) nên không chạy được script.',
    'Bấm vào tab đó trên Edge để đánh thức hoặc F5 rồi thử lại.'
  ],
  EDGE_EXTENSION_TAB_DISCARDED: [
    'Edge đã giải phóng bộ nhớ (discard) tab đích nên không chạy được script.',
    'Mở lại tab đó trên Edge để trình duyệt tải lại trang rồi thử lại.'
  ],
  EDGE_EXTENSION_TAB_UNAVAILABLE: [
    'Không có tab khả dụng (chưa discarded/frozen) cho nguồn SIEM này.',
    'Mở hoặc kích hoạt lại 1 tab SIEM đúng host/Space trên Edge.'
  ],
  EDGE_EXTENSION_TAB_REQUIRED: [
    'Không tìm thấy tab khớp với nguồn SIEM được yêu cầu trong Edge.',
    'Mở tab SIEM của đúng khách hàng/hệ thống trên Edge và đảm bảo đã đăng nhập.'
  ],
  EDGE_EXTENSION_SCRIPT_ACCESS_DENIED: [
    'Edge từ chối quyền chèn script vào tab (thường do trang bị hạn chế như edge://, chrome:// hoặc thiếu quyền site).',
    'Kiểm tra tab có đang ở trang đăng nhập/trang hệ thống bị hạn chế không và kiểm tra quyền Extension.'
  ],
  EDGE_EXTENSION_SCRIPT_EXECUTION_FAILED: [
    'Edge từ chối hoặc ngắt script chạy trong tab. Xem lastStage để biết script đã kịp bắt đầu chưa.',
    'Với Elastic scopeMode="index" ưu tiên đường API trực tiếp; nếu chạy tab, F5 tab đích rồi thử lại.'
  ],
  EDGE_EXTENSION_TAB_REQUEST_FAILED: [
    'Script chèn trong tab kết thúc nhưng không trả về kết quả hợp lệ.',
    'Kiểm tra tab đích có còn mở và đã tải xong hay chưa rồi thử lại.'
  ],
  EDGE_EXTENSION_XSIAM_GRID_INCOMPLETE: [
    'Extension không đọc được đầy đủ bảng Issues (grid) trên tab XSIAM hiện tại.',
    'Mở/F5 đúng tab /issues trên XSIAM và đợi bảng tải xong trước khi gọi lại.'
  ],

  // === CDP / Edge profile / Login ===
  EDGE_CONNECTION_LOST: [
    'Mất kết nối CDP tới Edge profile riêng (cổng 43139) hoặc trình duyệt đã đóng.',
    'Kiểm tra profile Edge 43139 còn mở (hoặc chuyển sang browserSource="edge_extension").'
  ],
  EDGE_TAB_CHANGED: [
    'Tab CDP vừa điều hướng, tải lại hoặc bị đóng khi đang đọc dữ liệu.',
    'Đợi tab ổn định rồi thử lại lệnh.'
  ],
  EDGE_PROFILE_RESTORE_FAILED: [
    'Không khởi chạy/khôi phục được Edge profile riêng qua script start-profile.ps1.',
    'Mở tay profile Edge 43139 hoặc kiểm tra log start-profile.ps1.'
  ],
  LOGIN_REQUIRED: [
    'Phiên đăng nhập SIEM/YourPlatform đã hết hạn hoặc bị redirect về trang login.',
    'Đăng nhập lại đúng hệ thống/Space rồi thử lại.'
  ],
  LOGIN_TAB_CLOSED: [
    'Tab đăng nhập bị đóng trước khi hoàn tất SSO.',
    'Chạy lại thao tác để mở tab đăng nhập và hoàn tất SSO trước khi đóng.'
  ],
  EXPECTED_JSON_CHECK_LOGIN: [
    'Endpoint trả về HTML hoặc kiểu không phải JSON — thường do phiên đăng nhập hết hạn.',
    'Kiểm tra đăng nhập YourPlatform/SIEM trên đúng trình duyệt rồi thử lại.'
  ],
  ORIGIN_CHANGED: [
    'Origin của tab khác với origin dự kiến (thường do redirect SSO hoặc chuyển sang trang khác).',
    'Đăng nhập xong và đảm bảo tab quay về đúng URL SIEM.'
  ],
  SIEM_TAB_REQUIRED: [
    'Không có tab SIEM phù hợp đang mở trong trình duyệt CDP.',
    'Mở tab đúng khách hàng/Space trên Edge profile 43139 rồi thử lại.'
  ],
  SIEM_TIMEOUT: [
    'Thao tác đọc SIEM vượt thời hạn chờ.',
    'Thu hẹp phạm vi thời gian/limit hoặc thử lại sau vài giây.'
  ],
  SIEM_NETWORK_ERROR: [
    'Lỗi mạng khi gọi SIEM (VPN YourPlatform gián đoạn hoặc mất kết nối).',
    'Kiểm tra mạng/VPN YourPlatform rồi thử lại.'
  ],
  SIEM_REQUEST_FAILED: [
    'Yêu cầu tới SIEM thất bại nhưng không trả về mã lỗi cụ thể hơn.',
    'Kiểm tra diagnostic, trạng thái tab và kết nối mạng.'
  ],

  // === Elastic / Kibana ===
  ELASTIC_KQL_UNSUPPORTED: [
    'Elasticsearch /internal/search/es không hỗ trợ cú pháp [kql] thô cho biểu thức này.',
    'Rút gọn về dạng field: value AND field2: value2, hoặc dùng elastic_discover / elastic_esql.'
  ],
  ELASTIC_INCOMPLETE: [
    'Elastic trả kết quả chưa hoàn chỉnh (đang chạy, partial, shard lỗi hoặc timed_out).',
    'Thu hẹp khoảng thời gian/index rồi chạy lại; không coi kết quả này là đầy đủ. Có thể dùng elastic_search_dsl để vẫn xem cảnh báo shards.'
  ],
  INVALID_INDEX_PATTERN: [
    'Biểu thức index không hợp lệ (chứa khoảng trắng, đường dẫn hoặc ký tự không an toàn).',
    'Chỉ truyền tên index/pattern như *hsc*, enrich-hostname, logs-akamai.log-hsc (phân cách bởi dấu phẩy).'
  ],
  DATA_VIEW_NO_TIME_FIELD: [
    'Data View này không có timeFieldName nên không thể lọc theo khoảng from/to.',
    'Bỏ from/to khi tra bảng danh mục/lookup hoặc dùng elastic_search_dsl.'
  ],
  CASE_ID_REQUIRED: [
    'Thiếu caseId (hoặc danh sách routes) để thực hiện merge alerts.',
    'Truyền caseId kèm alertIds, hoặc truyền routes=[{caseId, alertIds}].'
  ],
  ELASTIC_RULE_ID_MISSING: [
    'Alert không có rule_id hay rule.uuid để tra cứu định nghĩa rule.',
    'Kiểm tra lại dữ liệu Alert gốc trên Kibana hoặc tự lọc log theo host/user/time.'
  ],
  ELASTIC_RULE_ID_MISMATCH: [
    'Định nghĩa rule trả về từ Kibana không khớp rule_id/uuid của Alert.',
    'Không dùng query rule lệch để kết luận; kiểm tra trực tiếp rule trên Kibana.'
  ],
  ELASTIC_RULE_QUERY_MISSING: [
    'Đọc được định nghĩa rule nhưng rule không có trường query.',
    'Kiểm tra loại rule (có thể là EQL/threshold/indicator match) trực tiếp trên Kibana.'
  ],
  ELASTIC_RULE_LOOKUP_FAILED: [
    'Không đọc được định nghĩa rule từ Kibana.',
    'Xem rule.diagnostic để biết lỗi HTTP/quyền/timeout cụ thể.'
  ],
  ELASTIC_ALERTS_TAB_REQUIRED: [
    'Không tìm thấy tab Security → Alerts đang mở đúng Space để đọc bộ lọc giao diện.',
    'Dùng scopeMode="index" kèm from/to (không cần mở tab Alerts), hoặc mở trang Security → Alerts của Space.'
  ],
  ELASTIC_ALERTS_QUERY_NOT_CAPTURED: [
    'Không bắt được truy vấn bsearch thực tế từ trang Security → Alerts.',
    'Đảm bảo trang Alerts tải bình thường trên đúng Space, hoặc chuyển sang scopeMode="index".'
  ],
  ELASTIC_ALERTS_QUERY_NOT_MATCHED: [
    'Đã thấy request bsearch nhưng không có request nào khớp bộ lọc/khung giờ yêu cầu.',
    'Thử scopeMode="index" với from/to tường minh, hoặc mở tab Alerts đúng bộ lọc rồi thử lại.'
  ],
  ELASTIC_ALERTS_BSEARCH_NOT_SEEN: [
    'Đã mở tab Alerts nền nhưng chưa thấy Kibana gửi request /internal/bsearch trong thời hạn chờ.',
    'Kiểm tra phiên đăng nhập Space hoặc dùng scopeMode="index" với from/to.'
  ],
  ELASTIC_SPACE_AND_RANGE_REQUIRED: [
    'Truy vấn inventory Elastic bắt buộc có spaceUrl và khoảng thời gian from < to.',
    'Truyền đủ spaceUrl, from và to (ISO 8601 có múi giờ).'
  ],
  ELASTIC_SPACE_CHANGED: [
    'Tab Kibana đã chuyển sang Space khác so với spaceUrl ban đầu.',
    'Quay lại đúng Space hoặc dùng đường API trực tiếp của Edge Extension.'
  ],
  ELASTIC_ALERT_MISMATCH: [
    'Alert ID trả về từ Elastic không khớp ID đang điều tra.',
    'Kiểm tra lại đúng spaceUrl và Alert ID.'
  ],
  ELASTIC_ORIGINAL_UNVERIFIED: [
    'Document log gốc trả về không khớp ancestor ID trong Alert.',
    'Không coi log này là bằng chứng gốc; kiểm tra lại ancestorId trên Elastic.'
  ],
  ELASTIC_STATUS_CONTROL_MISSING: [
    'URL trang Alerts không chứa điều khiển lọc workflow_status để thay thế tự động.',
    'Dùng scopeMode="index" hoặc truyền status="view" để giữ nguyên bộ lọc trên tab.'
  ],
  ELASTIC_TIMERANGE_FORMAT: [
    'Tham số timerange trên URL Kibana không đúng định dạng global:(...) quen thuộc.',
    'Dùng scopeMode="index" kèm from/to, hoặc đặt lại time picker trên trang Alerts.'
  ],
  ALERT_NOT_FOUND: [
    'Không tìm thấy Alert với ID đã cho trong Space này.',
    'Kiểm tra lại Alert ID, spaceUrl và thời gian lưu trữ (retention) của index.'
  ],
  INVALID_DATA_VIEW: [
    'Không tìm thấy Data View phù hợp trong Space được yêu cầu.',
    'Gọi siem_elastic operation="views" để lấy đúng viewId/title.'
  ],
  INVALID_EVENT_INDEX: [
    'Tên index sự kiện không khớp định dạng an toàn được phép truy vấn.',
    'Kiểm tra lại index mẫu (logs-*, filebeat-*, winlogbeat-*, auditbeat-*).'
  ],
  AMBIGUOUS_EVENT_INDEX: [
    'Một document ID xuất hiện trùng trên nhiều index khác nhau nên chưa xác định được bản gốc duy nhất.',
    'Chỉ định cụ thể index/view cần tra cứu.'
  ],
  ANCESTOR_NOT_IN_ALERT: [
    'ancestorId được yêu cầu không nằm trong danh sách kibana.alert.ancestors của Alert.',
    'Gọi lại trace không truyền ancestorId để xem danh sách parent hợp lệ.'
  ],
  NO_EVENT_TIME: [
    'Alert thiếu cả kibana.alert.original_time lẫn @timestamp để xác định cửa sổ truy vấn.',
    'Kiểm tra lại dữ liệu gốc của Alert trước khi tìm log.'
  ],
  NO_TRACE_FIELDS: [
    'Alert không có đủ trường pivot (host, user, IP, ancestor ID) để tìm log liên quan.',
    'Xem dữ liệu Alert gốc hoặc cung cấp truy vấn lọc thủ công.'
  ],
  NEED_SOURCE_FIELDS: [
    'Thiếu trường nguồn (host/IP/user/thời gian) nên không thể tự mở rộng truy vấn Discover.',
    'Kiểm tra Alert gốc và tra cứu thủ công bằng elastic_discover hoặc elastic_kql.'
  ],
  NEED_MATCHING_VIEW: [
    'Không tìm được Data View logs-* phù hợp trong Space để mở rộng truy vấn.',
    'Gọi siem_elastic operation="views" để xem danh sách Data View hiện có.'
  ],
  FROM_MUST_MATCH_VIEW: [
    'Index sau từ khóa FROM trong ES|QL không khớp với title của Data View đã chọn.',
    'Dùng đúng tên Data View hiện có (kiểm tra bằng operation="views").'
  ],
  ESQL_INCOMPLETE: [
    'Truy vấn ES|QL chưa chạy xong hoặc trả dữ liệu partial.',
    'Thu hẹp khoảng thời gian hoặc thêm điều kiện lọc rồi chạy lại.'
  ],
  ESQL_NO_JOB: [
    'Kibana không trả job ID cho truy vấn ES|QL async.',
    'Kiểm tra cú pháp ES|QL và phiên đăng nhập Space.'
  ],
  ESQL_RESULT_UNAVAILABLE: [
    'Phản hồi ES|QL thiếu mảng columns hoặc values hợp lệ.',
    'Kiểm tra lại cú pháp ES|QL hoặc quyền truy cập dataset.'
  ],
  SPACE_URL_REQUIRED: [
    'Thao tác Elastic bắt buộc truyền tường minh spaceUrl.',
    'Bổ sung URL đầy đủ của Space khách hàng (vd https://.../s/<tên>).'
  ],
  INVALID_ELASTIC_SPACE: [
    'URL Space Elastic không hợp lệ hoặc không thuộc gateway YourPlatform được hỗ trợ.',
    'Dùng đúng dạng https://<host>.your-domain.example.com/s/<space>.'
  ],

  // === QRadar ===
  QRADAR_ORIGIN_REQUIRES_EDGE_EXTENSION: [
    'Tham số qradarOrigin chỉ dùng khi browserSource="edge_extension".',
    'Thêm browserSource="edge_extension" hoặc bỏ qradarOrigin để dùng đường CDP mặc định.'
  ],
  VDSC_EXTENSION_REQUIRED: [
    'Khách hàng VDSC cần truy vấn qua Edge Extension để đúng tenant.',
    'Chạy lại với browserSource="edge_extension" và qradarOrigin của VDSC.'
  ],
  ARIEL_FAILED: [
    'QRadar Ariel trả trạng thái thất bại/hủy cho truy vấn AQL.',
    'Kiểm tra cú pháp AQL, quyền truy cập hoặc khoảng thời gian START/STOP.'
  ],
  ARIEL_TIMEOUT: [
    'Truy vấn AQL trên QRadar Ariel chưa hoàn tất trong thời hạn chờ (60s).',
    'Thu hẹp khoảng thời gian START/STOP, giảm LIMIT hoặc lọc cụ thể hơn.'
  ],
  AQL_SELECT_REQUIRED: [
    'Chỉ cho phép câu lệnh AQL SELECT ... FROM events/flows đơn (không dấu ;, comment hay INTO).',
    'Sửa lại thành 1 câu SELECT chỉ-đọc hợp lệ.'
  ],
  OFFENSE_ID_REQUIRED: [
    'Thiếu offense ID hợp lệ (số nguyên dương).',
    'Truyền đúng id số nguyên dương của offense.'
  ],
  OFFENSE_NOT_CONFIRMED: [
    'Không xác nhận được thông tin/mốc thời gian của offense trên trang QRadar summary.',
    'Kiểm tra offense ID có tồn tại trong tenant đang mở và phiên đăng nhập còn hiệu lực.'
  ],
  OFFENSE_NOT_VERIFIED: [
    'Dữ liệu trả về không khớp offense ID hoặc trạng thái COMPLETED.',
    'Không dùng dữ liệu này để kết luận; kiểm tra lại kết nối và offense trên QRadar.'
  ],
  QR_CLUSTER_TIMEOUT: [
    'Bước gom cụm truy vấn AQL trên QRadar vượt thời hạn chờ.',
    'Thử lại với batchSize nhỏ hơn hoặc traceMode="individual".'
  ],
  QR_DEEP_TIMEOUT: [
    'Truy vấn AQL đào sâu trên QRadar quá hạn chờ (75s).',
    'Thu hẹp minutes/eventLimit rồi trace lại offense này.'
  ],
  QR_WEB_RELOAD_EXTENSION_REQUIRED: [
    'Extension đang chạy bản cũ chưa hỗ trợ đọc OffenseList Web của QRadar.',
    'Reload extension trong edge://extensions rồi thử lại.'
  ],

  // === Mode A / Workload / Verification ===
  INVALID_RANGE: [
    'Thời điểm bắt đầu (from) phải sớm hơn thời điểm kết thúc (to).',
    'Sửa lại cặp mốc thời gian ISO 8601 (chú ý múi giờ +07:00 hoặc Z).'
  ],
  INVALID_STATUS: [
    'Giá trị status không nằm trong danh sách hợp lệ của nền tảng/scopeMode này.',
    'Elastic index: all/open/closed/acknowledged (alerts thêm view). QRadar: all/open/closed/hidden.'
  ],
  PLATFORM_REQUIRED: [
    'Thiếu tham số platform (elastic hoặc qradar).',
    'Truyền platform="elastic" hoặc platform="qradar".'
  ],
  WORKLOAD_NOT_FOUND: [
    'Không tìm thấy workloadId trong bộ nhớ lưu cục bộ.',
    'Gọi step="list" để lấy đúng workloadId hoặc tạo mới bằng step="begin".'
  ],
  WORKLOAD_SOURCE_CHANGED: [
    'browserSource của lệnh hiện tại khác với browserSource đã gắn lúc tạo workload.',
    'Giữ nguyên browserSource ban đầu của workload (không trộn CDP và edge_extension).'
  ],
  STALE_REVISION_RELOAD: [
    'Workload vừa được cập nhật ở tiến trình/lệnh khác nên revision hiện tại đã cũ.',
    'Gọi step="status" để đọc revision mới nhất trước khi tiếp tục.'
  ],
  RESOURCE_BUSY_RELOAD_STATUS: [
    'Workload hoặc case đang được một tác vụ khác xử lý.',
    'Chờ vài giây rồi gọi step="status" trước khi gửi lệnh tiếp.'
  ],
  INVENTORY_STALLED: [
    'Phân trang inventory không tiến thêm được (cursor lặp lại hoặc không nhận thêm ID mới).',
    'Dừng lặp lại và kiểm tra kết nối/response từ SIEM.'
  ],
  TRACE_TIMEOUT: [
    'Bước trace 1 Alert vượt quá thời hạn chờ (120s).',
    'Kiểm tra kết nối SIEM, giảm minutes/eventLimit rồi thử trace lại đúng ID này.'
  ],
  WAIT_FOR_VERIFICATION: [
    'Không thể gọi record khi workload vẫn đang chạy trace/verification nền.',
    'Đợi running=false qua step="status" rồi gọi record lại.'
  ],
  ALREADY_RECORDED: [
    'ID này đã có kết luận hoàn chỉnh (không có gap hay warning).',
    'Bỏ qua ID đã ghi hoặc chỉ ghi lại nếu cần đào sâu/đổi trạng thái khi có cảnh báo.'
  ],
  DELTA_SCOPE_MISMATCH: [
    'previousWorkloadId khác platform, tenant hoặc browserSource với workload mới.',
    'Chỉ so sánh delta giữa hai workload cùng nguồn và cùng khách hàng.'
  ],

  // === XSIAM / XQL / Agentic ===
  ISSUES_TAB_REQUIRED: [
    'Không tìm thấy tab XSIAM /issues đang mở.',
    'Mở đúng trang https://your-xsiam.xdr.sg.paloaltonetworks.com/issues đã đăng nhập.'
  ],
  ISSUES_FILTER_CHANGED: [
    'Bộ lọc hoặc URL trên tab /issues đã thay đổi giữa lúc đọc/refresh.',
    'Giữ nguyên bộ lọc trên tab và chạy lại begin.'
  ],
  XSIAM_SESSION_IDLE: [
    'Extension chưa bắt được header CSRF/session từ XSIAM (tab chưa có request /api/webapp/*).',
    'Mở hoặc F5 tab XSIAM để trình duyệt tạo request rồi gọi lại.'
  ],
  ONE_AGENTIC_PER_WORKLOAD_POLL_EXISTING: [
    'Mỗi workload XSIAM chỉ được chạy tối đa một lượt Agentic.',
    'Poll hoặc đọc lại threadId Agentic đã tạo sẵn.'
  ],
  XQL_EXECUTION_ERROR: [
    'XQL trên OCB trả trạng thái lỗi hoặc bị hủy.',
    'Kiểm tra cú pháp XQL, tên dataset/field và khung thời gian.'
  ],
  XQL_START_FAILED: [
    'OCB không trả execution_id khi khởi chạy XQL.',
    'Kiểm tra phiên đăng nhập XSIAM và cấu trúc câu XQL.'
  ],
  XQL_INCOMPLETE: [
    'Truy vấn XQL chưa đạt STATUS_040_OK nên không đủ tin cậy.',
    'Poll tiếp hoặc thu hẹp phạm vi/thời gian rồi chạy lại.'
  ],
  EXPLICIT_XQL_RANGE_REQUIRED: [
    'Truy vấn XQL bắt buộc ghi rõ khoảng thời gian UTC ISO (from to to).',
    'Truyền timeRange đúng dạng YYYY-MM-DDTHH:mm:ssZ to YYYY-MM-DDTHH:mm:ssZ.'
  ],

  // === TheHive / HSP / CrowdStrike ===
  NOIBO_USE_EXISTING_WORKFLOW: [
    'Case có tag noibo phải đi theo quy trình nội bộ (thehive_noibo / thehive_close_only), không dùng thehive_investigate.',
    'Kiểm tra tags thật của case và chuyển sang tool nội bộ tương ứng.'
  ],
  ASSIGN_TO_ME_REQUIRED: [
    'Chính sách SOC chỉ cho phép đóng/ghi hoàn tất khi case đã được assign cho YOUR_THEHIVE_NAME.',
    'Tự assign case cho mình trên TheHive trước rồi thực hiện lại.'
  ],
  FULL_COVERAGE_REQUIRED: [
    'Chưa đọc/trace đủ toàn bộ Alert/Reference trong case nên không cho phép đóng.',
    'Hoàn tất trace mọi Reference trước khi gọi fill_close.'
  ],
  CASE_CHANGED_RESTART: [
    'Thông tin case, tags, description hoặc số lượng Alert đã thay đổi trên TheHive sau khi begin.',
    'Gọi begin mới để làm việc trên dữ liệu live mới nhất.'
  ],
  CASE_RECONCILE_REQUIRED: [
    'Lần ghi trước chưa xác nhận được trạng thái cuối cùng trên TheHive.',
    'Đọc lại case và tasks live trước khi quyết định ghi lại.'
  ],
  THEHIVE_TAB_REQUIRED: [
    'Không tìm thấy tab TheHive (/index.html) đang mở và đã đăng nhập.',
    'Mở và đăng nhập TheHive trên đúng trình duyệt rồi thử lại.'
  ],
  THEHIVE_MULTIPLE_ALERTS_TABS: [
    'Đang mở nhiều hơn 1 tab Alerts trên sirpmain nên không xác định được cần đọc view filter nào.',
    'Đóng bớt tab Alerts trùng trên sirpmain (chỉ giữ 1 tab) rồi gọi lại.'
  ],
  THEHIVE_ALERTS_TAB_REQUIRED: [
    'Không tìm thấy tab Alerts (#!\/alerts) đang mở trên sirpmain.',
    'Mở trang Alerts của sirpmain trong Edge rồi thử lại.'
  ],
  THEHIVE_ALERTS_TAB_FROZEN: [
    'Tab Alerts của sirpmain đang bị Edge đóng băng (frozen).',
    'Bấm vào tab Alerts trên Edge để đánh thức hoặc F5 rồi thử lại.'
  ],
  THEHIVE_ALERTS_TAB_UNRESPONSIVE: [
    'Script đọc bảng Alerts trên sirpmain không phản hồi kịp (6.5s).',
    'F5 tab Alerts của sirpmain rồi gọi lại.'
  ],
  THEHIVE_ALERTS_TABLE_UNAVAILABLE: [
    'Bảng Alerts trên sirpmain chưa tải xong hoặc vẫn đang ở trạng thái loading.',
    'Đợi bảng Alerts hiển thị đầy đủ trên Edge rồi gọi lại.'
  ],
  THEHIVE_WRITE_UNCERTAIN: [
    'Thao tác ghi lên TheHive chưa xác nhận được thành công hay chưa.',
    'Đọc lại case/task live trước khi thử ghi lại để tránh trùng nội dung.'
  ],
  HSP_MULTIPLE_VIEWS: [
    'Đang mở nhiều tab HSP /operations/alerts và không có tab nào đang active nên không chọn được bộ lọc cần đọc.',
    'Bấm kích hoạt (active) đúng tab HSP muốn đọc hoặc đóng bớt tab trùng rồi gọi lại.'
  ],
  HSP_ALERTS_BOARD_NOT_READY: [
    'Trang HSP Alert Operations Center chưa tải xong dữ liệu backlog.',
    'Mở/F5 tab HSP /operations/alerts và đợi bảng tải xong rồi thử lại.'
  ],
  HSP_ALERTS_BOARD_UNRESPONSIVE: [
    'Tab HSP đang mở nhưng không phản hồi script đọc bảng (có thể bị sleep/treo).',
    'Bấm vào tab HSP và F5 trên Edge rồi thử lại.'
  ],
  HSP_ALERT_ROWS_NOT_RECOGNIZED: [
    'API backlog HSP đã tải nhưng cấu trúc dòng trên giao diện không khớp selector hiện tại.',
    'Thử dùng scope="alerts_api" hoặc kiểm tra giao diện HSP có thay đổi không.'
  ],
  HSP_TAB_REQUIRED: [
    'Không tìm thấy tab HSP đang mở và đã đăng nhập.',
    'Mở https://hsp.your-domain.example.com trên Edge rồi thử lại.'
  ],
  HSP_LOGIN_REQUIRED: [
    'Phiên đăng nhập HSP đã hết hạn hoặc bị redirect.',
    'Đăng nhập lại HSP trên Edge rồi gọi lại.'
  ],
  HSP_NOT_ASSIGNED_TO_ME: [
    'Case HSP chưa được assign cho người dùng hiện tại.',
    'Assign case trước khi thực hiện thao tác ghi.'
  ],
  CS_LOGIN_REQUIRED: [
    'Chưa đăng nhập CrowdStrike Falcon qua CS_MCP.',
    'Gọi siem_cs operation="login" hoặc kiểm tra soc_cs_status.'
  ],
  CS_UNKNOWN_CUSTOMER_ALIAS: [
    'Không nhận diện được tên viết tắt khách hàng trong danh sách CID Falcon.',
    'Gọi siem_cs operation="cids" để lấy alias hoặc CID chính xác.'
  ],

  // === Misc / Validation / Workflow ===
  ALERT_IDS_REQUIRED: [
    'Thiếu danh sách alertIds cần preview hoặc merge.',
    'Truyền mảng alertIds (từ kết quả thehive_search scope="alerts_search").'
  ],
  MERGE_CONFIRM_REQUIRED: [
    'Thao tác merge thật bắt buộc truyền confirm=true sau khi đã kiểm tra preview.',
    'Chạy mode="preview" trước, đối chiếu danh sách ready/skipped rồi mới gọi mode="merge" với confirm=true.'
  ],
  ALERTS_TAB_USES_VIEW_FILTERS: [
    'scope=alerts_tab chỉ đọc đúng bộ lọc đang hiển thị trên tab Alerts của TheHive, không nhận thêm bộ lọc tìm kiếm khác.',
    'Bỏ các tham số lọc phụ (chỉ giữ scope, browserSource, limit) hoặc đổi sang scope="alerts_search".'
  ],
  API_ERROR: [
    'API đích trả về lỗi không kèm mã nghiệp vụ cụ thể.',
    'Xem serverMessage/httpStatus trong diagnostic và kiểm tra kết nối tới hệ thống đích.'
  ],
  BEGIN_CASE_INVESTIGATION_FIRST: [
    'Chưa có phiên điều tra hợp lệ cho case/customer này hoặc phiên đã hết hạn.',
    'Gọi thehive_investigate với step="begin" trước khi trace/preview/fill.'
  ],
  CHOOSE_FULL_VIEW_OR_WINDOW: [
    'Không thể truyền đồng thời fullView=true và windowMinutes.',
    'Chọn một trong hai: fullView=true (toàn bộ view hiện tại) hoặc windowMinutes.'
  ],
  CHOOSE_QUERY_OR_OFFENSE: [
    'Không thể trộn câu AQL tùy chỉnh (query) với tham số offense (id/start/stop).',
    'Chọn dùng query riêng HOẶC bộ id/start/stop.'
  ],
  DUPLICATE_FINDING: [
    'Danh sách findings gửi lên bị trùng ID.',
    'Giữ đúng một finding cho mỗi ID rồi gọi record lại.'
  ],
  INACTIVE: [
    'Phiên hoặc tài nguyên hiện không ở trạng thái hoạt động.',
    'Kiểm tra lại trạng thái hiện tại trước khi tiếp tục.'
  ],
  INVALID_CASE_TTL: [
    'Giá trị SIEM_CASE_TTL_SECONDS không phải số giây nguyên dương hợp lệ.',
    'Sửa SIEM_CASE_TTL_SECONDS trong .env thành số nguyên dương.'
  ],
  INVALID_NUMERIC_ID: [
    'ID truyền vào phải là số nguyên dương (không chứa ký tự chữ hay số âm/0).',
    'Kiểm tra và truyền đúng numeric ID.'
  ],
  INVALID_OPERATION: [
    'Tên thao tác (operation) không được hỗ trợ cho tool/nền tảng này.',
    'Kiểm tra lại enum operation trong mô tả tool.'
  ],
  INVALID_STEP: [
    'Giá trị step không hợp lệ với quy trình hiện tại.',
    'Dùng đúng một trong các step được mô tả trong schema của tool.'
  ],
  INVALID_TIME_RANGE: [
    'Khoảng thời gian truyền vào không hợp lệ (sai định dạng hoặc from >= to).',
    'Truyền đúng chuẩn ISO 8601 có múi giờ và đảm bảo from sớm hơn to.'
  ],
  INVALID_XQL_RANGE: [
    'timeRange của XQL không đúng định dạng hoặc vượt giới hạn.',
    'Dùng dạng "<UTC ISO> to <UTC ISO>" với thời điểm bắt đầu trước kết thúc.'
  ],
  ISSUE_UNKNOWN_OR_ALREADY_RECORDED: [
    'issueId không thuộc workload này hoặc đã có kết luận hoàn chỉnh trước đó.',
    'Kiểm tra danh sách ID qua status/evidence trước khi gọi record.'
  ],
  JOB_DEADLINE: [
    'Job nền vượt quá thời hạn chờ tối đa.',
    'Thu hẹp truy vấn/khung thời gian rồi tạo lượt kiểm tra mới.'
  ],
  NOT_READY: [
    'Tài nguyên hoặc dữ liệu chưa tải xong để thực hiện thao tác.',
    'Đợi vài giây hoặc gọi bước kiểm tra trạng thái rồi thử lại.'
  ],
  NO_LINK_COUNTS: [
    'Kết quả aggregation đếm log con (process child) trên Elastic bị thiếu bucket.',
    'Kiểm tra lại dữ liệu bằng bước trace đơn lẻ hoặc mở rộng kiểm tra thủ công.'
  ],
  NO_SEARCH_ID: [
    'QRadar Ariel không trả về search_id khi gửi truy vấn AQL.',
    'Kiểm tra cú pháp AQL và quyền truy cập Ariel trên QRadar.'
  ],
  OFFENSE_TIME_UNAVAILABLE: [
    'Trang summary QRadar không có mốc thời gian hợp lệ của offense.',
    'Kiểm tra lại trang offense trên QRadar Web hoặc truyền rõ khoảng thời gian AQL.'
  ],
  REFERENCE_NOT_IN_CASE: [
    'Reference được yêu cầu trace không nằm trong phạm vi Alert đã chọn của case.',
    'Kiểm tra lại danh sách Reference trả về từ step="begin".'
  ],
  SELECT_TRACE_ROW: [
    'eventIndex không trỏ tới một dòng sự kiện hợp lệ trong kết quả trace.',
    'Chọn đúng chỉ số eventIndex (bắt đầu từ 0) thuộc danh sách events đã trả về.'
  ],
  SPECIFY_WORKLOAD_ID_FROM_LIST: [
    'Cần chỉ định tường minh workloadId khi đang có nhiều workload.',
    'Gọi step="list" rồi truyền đúng workloadId cần tiếp tục.'
  ],
  TRACE_PENDING: [
    'Chưa thể ghi kết luận vì ID này vẫn đang chờ hoặc đang chạy trace.',
    'Đợi trace hoàn tất qua step="status" rồi gọi record.'
  ],
  TRACE_ROW_INSUFFICIENT: [
    'Dòng log được chọn có quá ít trường thông tin để trích xuất bằng chứng hợp lệ.',
    'Chọn dòng eventIndex khác có đầy đủ thông tin hành vi hơn.'
  ],
  UNKNOWN_ID: [
    'ID gửi lên không tồn tại trong workload hiện tại.',
    'Kiểm tra lại ID từ kết quả clusters/evidence của đúng workloadId.'
  ],
  UNSUPPORTED_JOURNAL_SCHEMA: [
    'File dữ liệu journal cục bộ có phiên bản schema không tương thích.',
    'Không sửa tay file journal; báo lại phiên bản schema nếu cần nâng cấp/di chuyển.'
  ],
  UNVERIFIED_SOURCE_REFERENCE: [
    'Không xác định được nguồn SIEM tương ứng cho Reference này.',
    'Kiểm tra MAPPING_NOTES.md và bổ sung/xác nhận nguồn SIEM đúng khách hàng.'
  ],
  VERIFY_SUBMISSION_FIRST: [
    'Có job trước đó ở trạng thái chưa rõ đã gửi lên server thành công hay chưa (UNCERTAIN).',
    'Kiểm tra/poll trạng thái job cũ trên server trước khi gửi job mới để tránh chạy trùng.'
  ]
};

const stages = {
  worker_start: 'Extension Worker đã nhận lệnh.',
  tab_discovery: 'Worker bắt đầu tìm các tab nguồn.',
  site_permission: 'Worker bắt đầu kiểm tra quyền truy cập site.',
  tab_selection: 'Worker bắt đầu chọn tab phù hợp.',
  script_injection: 'Worker đã yêu cầu Edge chạy script trong tab nhưng chưa thấy script phản hồi đã bắt đầu.',
  script_started: 'Script trong tab đã bắt đầu chạy.',
  worker_http_fetch: 'Worker gửi trực tiếp request API (không chèn script vào tab).',
  worker_http_headers: 'Worker đã nhận HTTP headers từ API.',
  worker_response_body: 'Worker bắt đầu đọc/giải mã nội dung phản hồi JSON.',
  http_fetch: 'Script trong tab đã bắt đầu gửi HTTP request.',
  http_headers: 'Tab đã nhận HTTP headers.',
  response_body: 'Tab bắt đầu đọc/giải mã nội dung phản hồi JSON.',
  script_result: 'Worker đã nhận kết quả từ script trong tab.',
  http_response: 'Worker đã trả phản hồi HTTP về cho MCP.'
};

const httpReasons = {
  api_version_required: [
    'Kibana yêu cầu header elastic-api-version (Available versions: [1]).',
    'Reload Extension để cả đường Worker lẫn fallback tab đều gửi header elastic-api-version: 1.'
  ],
  kql_unsupported: [
    'Elasticsearch /internal/search/es không hỗ trợ cú pháp [kql] thô.',
    'Rút gọn KQL về field: value AND ... hoặc dùng elastic_discover / elastic_esql.'
  ],
  uuid_sort_unmapped: [
    'Index đích chưa có mapping cho trường sort kibana.alert.uuid.',
    'Kiểm tra index alert của Space hoặc đảm bảo truy vấn dùng unmapped_type: keyword.'
  ],
  invalid_date: [
    'Server không parse được định dạng mốc thời gian trong truy vấn.',
    'Dùng chuẩn UTC ISO 8601 (ví dụ 2026-12-22T02:00:00Z).'
  ],
  xsrf: [
    'Server báo thiếu hoặc sai header chống CSRF (kbn-xsrf).',
    'Reload Extension và kiểm tra lại phiên đăng nhập Kibana/YourPlatform.'
  ],
  origin_rejected: [
    'Server từ chối Origin của request.',
    'Đảm bảo đang mở 1 tab Kibana cùng origin để fallback tab chạy được nếu gateway chặn Worker.'
  ],
  validation: [
    'Server từ chối payload do sai tham số hoặc trường không hợp lệ.',
    'Xem serverMessage để biết đúng tên trường bị từ chối.'
  ],
  non_json_error: [
    'Phản hồi lỗi HTTP không phải JSON (thường là trang HTML của proxy/gateway/SSO).',
    'Kiểm tra phiên đăng nhập YourPlatform hoặc xem gateway có đang chặn đường Worker không.'
  ],
  json_error: [
    'Endpoint trả về lỗi dạng JSON. Xem serverErrorType và serverMessage để biết nguyên nhân chính xác từ server.',
    'Đối chiếu tên field/query/quyền được nêu trong serverMessage.'
  ]
};

const prefixFallback = [
  ['HSP_', 'Lỗi thao tác hoặc kiểm tra điều kiện an toàn trên HSP', 'Đọc lại snapshot case/alert trên HSP và kiểm tra tenantId, assignee, quyền sửa trước khi thử lại.'],
  ['THEHIVE_', 'Lỗi thao tác hoặc xác minh trạng thái trên TheHive', 'Đảm bảo tab TheHive đang mở, đúng assignee/tags và đọc lại case live trước khi thao tác tiếp.'],
  ['QRADAR_', 'Lỗi cấu hình/phạm vi QRadar', 'Kiểm tra qradarOrigin, browserSource, khoảng thời gian và quyền truy cập QRadar.'],
  ['QR_', 'Lỗi khi đọc dữ liệu hoặc gom cụm QRadar Web/AQL', 'Kiểm tra tab QRadar đã đăng nhập, reload Extension nếu cần hoặc thu hẹp phạm vi truy vấn.'],
  ['CS_', 'Lỗi xác thực, CID hoặc truy vấn CrowdStrike Falcon (CS_MCP)', 'Kiểm tra soc_cs_status, xác minh đúng customer alias/CID và tham số truy vấn.'],
  ['XSIAM_', 'Lỗi phiên làm việc hoặc tham số XSIAM', 'Kiểm tra cấu hình REST/tab XSIAM đã đăng nhập và đúng tham số đầu vào.'],
  ['XQL_', 'Lỗi khởi chạy hoặc đọc kết quả truy vấn XQL trên OCB', 'Kiểm tra cú pháp XQL, timeRange và trạng thái tab OCB.'],
  ['ESQL_', 'Lỗi truy vấn ES|QL trên Kibana', 'Kiểm tra cú pháp ES|QL, Data View khớp FROM và khoảng thời gian.'],
  ['ELASTIC_', 'Lỗi phạm vi, trạng thái hoặc định dạng dữ liệu Elastic/Kibana', 'Kiểm tra spaceUrl, tab Alerts/Data View và khoảng thời gian truy vấn.'],
  ['CASE_', 'Lỗi trạng thái, phạm vi hoặc dữ liệu của Case TheHive', 'Đọc lại snapshot case live và kiểm tra tags, status, customer, caseId.'],
  ['EDGE_EXTENSION_', 'Lỗi tầng kết nối hoặc thực thi trong Edge Extension', 'Kiểm tra Extension đã reload, đã ghép nối token, và có quyền truy cập trang SIEM.'],
  ['WORKER_', 'Lỗi giao thức hoặc quá hạn ở worker nền', 'Thử lại thao tác hoặc kiểm tra trạng thái tab/tiến trình đang chạy.'],
  ['AGENTIC_', 'Lỗi luồng Agentic trên OCB', 'Đọc lại threadId hiện có trên OCB trước khi gửi lượt mới.'],
  ['ABUSEIPDB_', 'Lỗi tra cứu AbuseIPDB', 'Kiểm tra ABUSEIPDB_API_KEY trong siem-mcp/.env (chạy scripts/ti-setup.ps1) và quota ngày.'],
  ['TI_', 'Lỗi công cụ Threat Intelligence', 'Kiểm tra danh sách IP/providers truyền vào và cấu hình key qua ti_status.'],
  ['CIDR_', 'Định dạng CIDR không hợp lệ', 'Truyền đúng dạng IP/prefix (ví dụ 115.76.50.0/24 hoặc 21.0.0.0/8).']
];

function fallbackReasonAndAction(code, status) {
  if (status === 401) return ['Chưa xác thực hoặc phiên đăng nhập đã hết hạn (HTTP 401).', 'Đăng nhập lại YourPlatform/SIEM trên đúng trình duyệt rồi thử lại.'];
  if (status === 403) return ['Tài khoản hoặc phiên hiện tại không có quyền thực hiện thao tác này (HTTP 403).', 'Kiểm tra quyền truy cập Space/tenant hoặc dùng API/Web được cấp phép.'];
  if (status === 404) return ['Endpoint hoặc bản ghi yêu cầu không tồn tại (HTTP 404).', 'Kiểm tra lại URL Space, endpoint hoặc ID bản ghi.'];
  if (status === 429) return ['Gửi quá nhiều request trong thời gian ngắn (HTTP 429).', 'Giảm concurrency hoặc đợi một chút rồi thử lại.'];
  if (status >= 500) return [`Server SIEM/gateway gặp lỗi phía máy chủ (HTTP ${status}).`, 'Đợi vài giây rồi thử lại; nếu lặp lại kiểm tra tình trạng dịch vụ/VPN YourPlatform.'];
  if (status) return [`Endpoint trả về lỗi HTTP ${status}.`, 'Kiểm tra serverMessage, serverErrorType và tham số yêu cầu.'];

  for (const [prefix, label, action] of prefixFallback) {
    if (code.startsWith(prefix)) return [`${label} (${code}).`, action];
  }
  if (code.endsWith('_TIMEOUT')) return [`Thao tác vượt quá thời hạn chờ (${code}).`, 'Thu hẹp phạm vi thời gian, giảm limit hoặc kiểm tra mạng/VPN rồi thử lại.'];
  if (code.endsWith('_REQUIRED')) return [`Thiếu dữ liệu, tham số hoặc điều kiện tiên quyết (${code}).`, 'Bổ sung đúng tham số hoặc hoàn tất bước bắt buộc trước khi gọi lại.'];
  if (code.endsWith('_MISMATCH')) return [`Dữ liệu hoặc phạm vi không khớp nhau (${code}).`, 'Đối chiếu lại tenant, ID, phiên bản/snapshot và nguồn dữ liệu.'];
  if (code.endsWith('_CHANGED')) return [`Trạng thái dữ liệu nguồn đã thay đổi trong lúc xử lý (${code}).`, 'Tải lại trạng thái mới nhất (status/begin/resume) rồi tiếp tục.'];
  if (code.endsWith('_UNVERIFIED') || code.endsWith('_INCOMPLETE')) return [`Kết quả chưa đầy đủ hoặc chưa xác minh được tính toàn vẹn (${code}).`, 'Không dùng để kết luận chắc chắn; kiểm tra cảnh báo và đọc lại dữ liệu đầy đủ hơn.'];
  if (code.endsWith('_NOT_FOUND') || code.endsWith('_MISSING')) return [`Không tìm thấy bản ghi hoặc trường dữ liệu cần thiết (${code}).`, 'Kiểm tra lại ID, phạm vi tìm kiếm và sự tồn tại của dữ liệu nguồn.'];
  if (code.endsWith('_INVALID') || code.endsWith('_FORMAT') || code.endsWith('_UNSUPPORTED')) return [`Đầu vào hoặc định dạng không hợp lệ/chưa được hỗ trợ (${code}).`, 'Kiểm tra lại tham số truyền vào theo mô tả của tool.'];
  return [`Lỗi không nằm trong danh sách mô tả riêng (${code}).`, 'Gửi nguyên mã lỗi kèm lastStage/serverMessage (nếu có) để kiểm tra đúng vị trí trong source.'];
}

export function explainToolError(code, details = {}, elapsedMs) {
  const safeCode = String(code ?? 'UNKNOWN_ERROR');
  const httpStatus = /^(?:elk|qr)_HTTP_(\d{3})$/i.exec(safeCode)?.[1];
  const stage = Object.hasOwn(stages, details.stage ?? '') ? details.stage : undefined;
  const status = Number.isInteger(details.status) ? details.status : httpStatus ? Number(httpStatus) : undefined;

  let reason, action;
  const wrappedHive = safeCode.startsWith('THEHIVE_READ_') ? safeCode.slice('THEHIVE_READ_'.length) : null;
  if (status === 400 && Object.hasOwn(httpReasons, details.reason)) {
    [reason, action] = httpReasons[details.reason];
  } else if (Object.hasOwn(detailsMap, safeCode)) {
    [reason, action] = detailsMap[safeCode];
  } else if (wrappedHive && Object.hasOwn(detailsMap, wrappedHive)) {
    const [innerReason, innerAction] = detailsMap[wrappedHive];
    reason = `Lỗi khi đọc dữ liệu TheHive: ${innerReason}`;
    action = innerAction;
  } else {
    [reason, action] = fallbackReasonAndAction(safeCode, status);
  }

  return {
    code: safeCode,
    reason,
    action,
    serverMessage: typeof details.serverMessage === 'string' ? details.serverMessage.slice(0, 320) : undefined,
    serverErrorType: /^[a-z_]{1,64}$/.test(details.type ?? '') ? details.type : undefined,
    fallback: /^[A-Z0-9_]{1,100}$/.test(details.fallback ?? '') ? details.fallback : undefined,
    fallbackReason: /^[a-z_]{1,64}$/.test(details.fallbackReason ?? '') ? details.fallbackReason : undefined,
    lastStage: stage,
    observation: stage ? stages[stage] : undefined,
    workerElapsedMs: Number.isFinite(details.elapsedMs) ? details.elapsedMs : undefined,
    elapsedMs: Number.isFinite(elapsedMs) ? Math.round(elapsedMs) : undefined,
    endpoint: ['data_views', 'data_view', 'detection_rule', 'elastic_search', 'siem_read'].includes(details.endpoint) ? details.endpoint : undefined,
    httpStatus: status,
    previousAttempt: /^[A-Za-z0-9_]+$/.test(details.previousCode ?? '') ? {
      code: details.previousCode,
      lastStage: Object.hasOwn(stages, details.previousStage ?? '') ? details.previousStage : undefined
    } : undefined
  };
}

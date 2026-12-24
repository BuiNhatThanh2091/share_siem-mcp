# Vận hành thử MCP 0.5.0 và Edge 0.7.0

## Chọn contract
Dùng soc_guide với mode general, stage capabilities để kiểm tra client, buildId, contractVersion và durableCases. Chỉ bật responseProfile=guided trên từng lời gọi thử. Bỏ tham số để dùng legacy. SIEM_GUIDED=0 tắt bộ bọc guided. Chưa bật mặc định theo model. Không tự chọn model thay thế. Đọc GUIDED.md và guide đầy đủ cho nghiệp vụ nhạy cảm.

Giữ workloadId, revision và trang cuối đã xử lý. Theo next.arguments, bổ sung requiredInput từ sự kiện đã xác minh, chờ retryAfterMs nếu có. Dùng status với afterRevision và waitMs tối đa 10000 cho worker nội bộ. Hết chờ không chứng minh job lỗi. Nếu cùng revision và lỗi lặp ba lần, xem nguồn và dừng nhánh đó. Khi record guided trả rejected, chỉ sửa các ID bị từ chối. Legacy giữ giao dịch cả lô. Kiểm tra terminal cùng stopReason, partial và cảnh báo. Đọc hết các trang report, không phát lại begin hay finalize để chuyển trang.

ifSnapshotId chỉ áp dụng cho status, clusters, evidence, report của Mode A khi còn giữ đúng trang cũ. unchanged chỉ xác nhận payload hiện tại giống bản đã trả. Đọc lại nguồn để xác minh log đến muộn. Bỏ ifSnapshotId sau compact nếu mất dữ liệu. Với SIEM dùng previousWorkloadId cùng phạm vi để so delta và phân biệt ID đã xóa với tập hiện tại. Chỉ so khi hai inventory tương đương. Không coi nhóm context là event của từng ID.

## Lưu trữ và phân quyền
Journal v2 dùng khóa theo tài khoản Windows hoặc SIEM_ACCOUNT_SCOPE và cấu hình pairing. Hai client muốn resume phải dùng đúng cùng tài khoản, quyền, thư mục dữ liệu và profile. Tách SIEM_ACCOUNT_SCOPE cho mỗi tài khoản và vai trò khi cùng Windows user. Dữ liệu trước v2 được giữ cách ly trong SQLite. Sau thay đổi phạm vi hoặc token, xác minh lại nguồn. Không xóa journal để rollback. TTL tái sử dụng assessment tối đa 5 phút, phải khớp bằng chứng và không có gap. Khóa pipe Windows được hệ điều hành thu hồi khi process thoát. RESOURCE_BUSY_RELOAD_STATUS hoặc STALE_REVISION_RELOAD yêu cầu đọc lại status. Không kill owner.

TheHive giữ session trong bộ nhớ mặc định. Chỉ cấu hình SIEM_CASE_TTL_SECONDS cùng SIEM_ACCOUNT_SCOPE khi được phép lưu bằng chứng. TTL giới hạn truy cập, không phải cam kết xóa vật lý. Bật SIEM_METRICS=1 để ghi data/metrics.ndjson gồm runId, buildId, tên tool, ms, byte và kết quả. Không ghi input, case, raw hay token.

## Edge và bằng chứng
Cùng Windows profile và pairing dùng bridge loopback 43149. Client thứ hai xác minh owner và định tuyến bằng clientId/jobId. SIEM_SHARED_BRIDGE=0 chặn relay ở client phụ. Không thay token hoặc profile trong workload. Thao tác ghi qua Extension cần bản 0.7.0. Khi gặp DISPATCH_UNCERTAIN, RECONCILE_REQUIRED hoặc WRITE_UNCERTAIN, đọc lại case, form, task, severity và trạng thái, đối chiếu từng bước. Không tự xóa khóa, không tự gửi lại.

HSP chỉ dùng Extension. Giữ kiểm tra assignee kể cả preview. Chỉ cấu hình SIEM_HSP_SOURCES khi đã xác minh tenant. Giá trị JSON ánh xạ tenantId đến platform và spaceUrl cho Elastic, qradarOrigin cho QRadar hoặc customer và cid cho CrowdStrike. Thiếu mapping không có proof ghi. Dùng đúng hspTenant tại siem_trace, eventId trong eventIds của đúng evidenceId và cùng cửa sổ, limit. Phiên bản hoặc event không khớp phải phân tích lại. Không chuyển raw caller thành proof. Xem NEXT_HSP_PREVIEW.md cho bài live chỉ đọc.

## Offline
Chạy node --test, node replay.mjs ../siem-baseline-00, node replay.mjs, node benchmark.mjs và node workload-replay.mjs từ siem-mcp. Baseline đặt cạnh repo, dùng cùng node_modules và soc-mcp-lite-next. Kiểm tra manifest.sha256 và dependency.sha256 trước so sánh. Thư mục tạm của replay chỉ chứa dữ liệu giả. Không cấu hình SIEM_TEST_JOURNAL hoặc SIEM_FIXTURE_* cho vận hành.

Sau duyệt ngân sách, môi trường benchmark chỉ cấp server fixture-server.mjs với đối số A hoặc B, F02 hoặc F09, và mã pilot- theo sau bằng 8–48 ký tự chữ thường, số hoặc dấu gạch ngang. Sinh mã mới mỗi cặp và giữ cùng mã khi resume. F09 có 67 kết quả tại lần mở đầu. Chỉ cho phép tool fixture, không cấp workspace, đáp án, mạng SOC hoặc plugin live cho model. Dùng prompt và cách chấm trong BENCHMARK_SOC.md. Kiểm tra model ID thực tế qua Usage từng lượt. Dừng cấu hình khi có lỗi nghiêm trọng.

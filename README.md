# PDFChecker 2.0

Hệ thống phân tích tĩnh và phát hiện mã độc trong tập tin PDF, gồm **CLI** và **Web Dashboard cục bộ** dùng chung một lõi phân tích.

Phân tích tĩnh: file không bao giờ được mở bằng trình đọc PDF hay thực thi. JavaScript chỉ được *giải mã chuỗi*, không chạy.

## 1. Cấu trúc dự án

```
PDFChecker/
├── pyproject.toml            # metadata, phụ thuộc, lệnh `pdfchecker`
├── requirements.txt
├── requirements-dev.txt
├── README.md
├── rules/                    # luật YARA mẫu
│   ├── pdf_exploits.yar      #   OpenAction+JS, Launch, heap spray, CVE API, RichMedia, PE nhúng, lệnh thực thi, EICAR
│   └── pdf_phishing.yar      #   URL rút gọn, SubmitForm+mật khẩu, văn bản dụ dỗ, GoToR/UNC
├── source/
│   ├── main.py               # CLI (subcommand + tương thích cờ 1.x) và lệnh `web`
│   ├── cli_render.py         # in kết quả ra terminal (nơi duy nhất được print/input)
│   ├── core/                 # LÕI: không print()/input(), trả về dict/dataclass
│   │   ├── analyzer.py           # điều phối 1 file / hàng loạt, callback tiến độ
│   │   ├── forensics.py          # TimestampGuard: os.stat + os.utime + đối chiếu SHA-256
│   │   ├── models.py             # Indicator, AnalysisOptions, hằng số mức độ
│   │   ├── utils.py              # (viết lại) magic bytes, entropy, chuỗi, get_confirmation
│   │   ├── config_manager.py     # API key (keyring) + settings.json
│   │   ├── vt_client.py          # client VirusTotal v3: cache, giới hạn, chuẩn hoá
│   │   ├── cache.py              # cache SQLite + đếm quota theo ngày
│   │   ├── history_db.py         # lịch sử quét (SQLite)
│   │   ├── hash_checker.py       # MD5/SHA-1/SHA-256
│   │   ├── metadata_analyzer.py  # metadata, XMP, quyền, lịch sử chỉnh sửa, bất thường
│   │   ├── structure_scanner.py  # keyword kiểu pdfid (raw vs parsed) + entropy stream   [MỚI]
│   │   ├── javascript_detector.py# tìm JS + xác định cơ chế kích hoạt + giải mã          [NÂNG CẤP]
│   │   ├── deobfuscator.py       # hex/octal/unicode/unescape/fromCharCode/atob/eval      [MỚI]
│   │   ├── yara_scanner.py       # quét YARA trên file, object đã giải nén, JS, file nhúng [MỚI]
│   │   ├── embedded_analyzer.py  # file nhúng: hash, loại thật, VirusTotal, cách ly        [MỚI]
│   │   ├── link_extractor.py     # URL từ 3 nguồn, cờ rủi ro, defang, VirusTotal
│   │   ├── risk_scorer.py        # điểm 0-100, SAFE/SUSPICIOUS/MALICIOUS, IoC             [MỚI]
│   │   ├── report_generator.py   # PDF (ReportLab) / HTML (Jinja2) / JSON (SIEM)           [VIẾT LẠI]
│   │   └── templates/report.html.j2
│   └── web/
│       ├── app.py                # FastAPI: API, job nền, bảo vệ Host/Origin
│       ├── templates/index.html
│       ├── static/{styles.css, core.js, views.js}
│       ├── static/vendor/        # Tailwind đã biên dịch, Chart.js, font (chạy offline)
│       └── tailwind/             # cấu hình để build lại CSS
└── tests/                    # 45 test (pytest) + bộ sinh PDF mẫu vô hại
```

## 2. Cài đặt

Yêu cầu Python 3.9 trở lên.

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate        Linux/macOS:  source .venv/bin/activate
pip install -r requirements.txt
```

`yara-python` là tuỳ chọn. Nếu cài lỗi trên máy, xoá dòng đó khỏi `requirements.txt`: ứng dụng vẫn chạy, giao diện sẽ báo "YARA không khả dụng".

Cài như một lệnh hệ thống (tuỳ chọn): `pip install -e .` rồi dùng `pdfchecker ...` thay cho `python source/main.py ...`.

## 3. Chạy chế độ Web (GUI)

```bash
python source/main.py web
```

Mở `http://127.0.0.1:8000` (tự mở trình duyệt; thêm `--no-browser` để tắt, `--port 9000` để đổi cổng).

* **Tổng quan**: kéo thả file hoặc cả thư mục, nhập đường dẫn để quét tại chỗ, đồng hồ điểm rủi ro, thẻ thống kê.
* **Phân tích chi tiết** (5 tab): Tổng quan và IoCs, Cấu trúc và keywords (biểu đồ + entropy + YARA), JavaScript và giải mã (mã gốc cạnh mã sau giải mã), Links và file nhúng (nút gạt defang), Metadata và pháp y.
* **Sidebar trái**: lịch sử quét từ SQLite, tìm kiếm, xoá từng bản ghi.
* **Cài đặt**: nhập/kiểm tra/xoá VirusTotal API key (lưu vào Windows Credential Manager/Keychain), giới hạn tra cứu, bật tắt cache, trạng thái YARA.
* Xuất báo cáo PDF/HTML/JSON ngay trên trang kết quả.

Tài nguyên giao diện (Tailwind đã biên dịch, Chart.js, font Inter/Newsreader/JetBrains Mono có tiếng Việt) nằm sẵn trong `static/vendor/` nên **chạy được khi không có Internet**. Nếu xoá thư mục đó, trang tự chuyển sang CDN.

Build lại CSS Tailwind sau khi sửa giao diện: `cd source/web/tailwind && npx tailwindcss@3.4.17 -c tailwind.config.js -i input.css -o ../static/vendor/tailwind.css --minify`.

## 4. Chạy chế độ dòng lệnh (CLI)

```bash
python source/main.py scan file.pdf                       # phân tích đầy đủ
python source/main.py scan thu_muc/ -R                    # quét hàng loạt cả thư mục con
python source/main.py scan a.pdf b.pdf --vt               # kèm VirusTotal (hash, URL, file nhúng)
python source/main.py scan file.pdf --report pdf html json --out-dir reports --operator "Nam"
python source/main.py scan file.pdf --extract-dir quarantine   # trích file nhúng ra thư mục cách ly
python source/main.py scan thu_muc/ -R --json > ketqua.json    # JSON ra stdout
python source/main.py scan thu_muc/ -R --fail-on suspicious    # mã thoát 2/3 cho CI

python source/main.py hash|links|metadata|js|structure|embedded file.pdf   # từng module riêng

python source/main.py config set-key | show-key | remove-key | test-key | status
python source/main.py config set-limit 50
python source/main.py history list | show 12 | delete 12 | clear
python source/main.py cache stats | clear
```

Cờ của bản 1.x vẫn dùng được: `-hc`, `-l`, `-m`, `-js`, `-r file.pdf`, `--set-api-key`, `--remove-api-key`, `--show-api-key`, `--edit-api-limit`.

Mã thoát với `--fail-on`: `0` đạt, `2` có kết luận SUSPICIOUS, `3` có kết luận MALICIOUS.

Môi trường không có keyring (Docker, CI): đặt biến môi trường `VT_API_KEY` (chỉ đọc, không bao giờ được ghi ra đĩa).

### Tạo PDF mẫu để thử và demo

```bash
python tests/make_samples.py samples/
python source/main.py scan samples/ -R --no-vt
```

Các mẫu đều vô hại (chỉ chứa chuỗi giả lập, không có mã chạy được): `benign`, `js_openaction`, `embedded_exe`, `links`, `disguised_invoice` (file thực thi đổi đuôi .pdf), `obfuscated_names`.

## 5. Mô hình chấm điểm rủi ro

Mỗi chỉ báo có điểm; điểm từng nhóm bị chặn trên để một nhóm không áp đảo; tổng tối đa 100.

| Nhóm | Trần | Ví dụ chỉ báo |
|---|---|---|
| VirusTotal | 45 | ≥15 engine: +45; 5 đến 14: +36; 1 đến 4: +20 |
| JavaScript | 40 | có JS +10, tự chạy +10, làm rối +10, API khai thác +22, heap spray +15 |
| Cấu trúc | 30 | /Launch +15, /OpenAction +5, tổ hợp OpenAction+JS +10, tên mã hoá #xx +12 |
| File nhúng | 40 | thực thi/script +30, đuôi lệch nội dung +, VirusTotal độc hại +35 |
| YARA | 30 | luật mức cao +15, trung bình +8, thấp +3 |
| Entropy | 12 | stream entropy cao +4 đến +8, filter lồng nhiều lớp +4 |
| Liên kết | 25 | URL trỏ file thực thi +20, rút gọn/IP/punycode +6 |
| Metadata | 10 | ngày đảo ngược, PDF bị sửa chữa, nhiều incremental update |

Ngưỡng: dưới 25 là **SAFE**, từ 25 là **SUSPICIOUS**, từ 60 là **MALICIOUS**. Có thêm luật nâng mức khi tổ hợp tín hiệu mạnh (VirusTotal đồng thuận từ 5 engine; file thực thi nhúng kèm cơ chế tự chạy; API khai thác kèm JS tự chạy; file thực thi đội lốt PDF). Mọi con số nằm ở đầu `core/risk_scorer.py` để hiệu chỉnh.

## 6. Bảo toàn chứng cứ số

`TimestampGuard` ghi `os.stat` trước khi phân tích, băm lại SHA-256 sau khi phân tích, rồi khôi phục `os.utime` (nano-giây). Kết quả nằm trong `forensics` của mọi báo cáo.

Giới hạn cần nói thẳng khi bảo vệ: `ctime` do hệ điều hành quản lý nên **không thể khôi phục**; công cụ ghi rõ điều này thay vì tuyên bố bảo toàn mọi dấu vết. Báo cáo mặc định ghi vào `./reports/`, không ghi cạnh file nghi ngờ.

File tải lên qua web được lưu bản sao tạm; mtime của bản sao được đặt lại theo `File.lastModified` của trình duyệt, nên metadata hệ thống phản ánh file gốc.

## 7. Bảo mật của chính ứng dụng

* Web chỉ nghe `127.0.0.1`; từ chối request có `Host` không phải localhost (chống DNS rebinding) và request ghi/xoá có `Origin` lạ (chống trang web độc hại gọi vào API để xoá API key).
* API key chỉ nằm trong keyring; giao diện chỉ nhận lại bản đã che.
* File nhúng trích ra có đuôi `.quarantine`, không bao giờ được thực thi.
* HTML báo cáo và giao diện đều escape nội dung không tin cậy; URL được defang; không có liên kết bấm được tới URL độc hại.
* Ứng dụng không có đăng nhập: không mở ra ngoài localhost (`--host` khác sẽ in cảnh báo).

## 8. Kiểm thử

```bash
pip install -r requirements-dev.txt
python -m pytest tests -q        # 45 test, không cần mạng, không cần API key thật
```

## 9. Giới hạn của phân tích tĩnh

* Giải mã JS dựa trên biến đổi chuỗi: không theo dõi biến (`var c = "..."; eval(c)` không được bóc), không chạy mã. Muốn đầy đủ cần sandbox/phân tích động.
* Điểm rủi ro là heuristic có trọng số do người viết chọn, không phải mô hình học máy đã hiệu chuẩn trên tập dữ liệu thật; nên báo cáo kèm danh sách chỉ báo để người phân tích tự kiểm chứng.
* Danh sách API khai thác gắn CVE là tập nhỏ các lỗ hổng cổ điển của Adobe Reader.
* VirusTotal gói miễn phí giới hạn 4 request/phút và 500 request/ngày; cache SQLite giúp giảm tiêu hao.
* PDF mã hoá cần mật khẩu chỉ phân tích được trên byte thô.

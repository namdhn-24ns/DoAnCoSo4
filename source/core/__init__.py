"""PDFChecker core: toàn bộ logic phân tích tĩnh PDF, không có I/O tương tác.

Quy ước kiến trúc
-----------------
* Không module nào trong ``core`` được gọi ``print()`` hoặc ``input()``.
* Mọi hàm phân tích trả về ``dict`` thuần JSON (hoặc dataclass có ``to_dict``).
* Tiến độ được báo qua callback ``progress(event: dict)`` do lớp gọi (CLI/Web) cung cấp.
* Ghi log qua ``logging`` (lớp gọi quyết định hiển thị hay không).
"""

__version__ = "2.0.0"
SCHEMA_VERSION = "2.0"
TOOL_NAME = "PDFChecker"

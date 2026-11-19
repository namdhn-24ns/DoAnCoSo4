/*
  PDFChecker - luật YARA mẫu cho PDF phishing / lừa đảo.
*/

rule PDF_Phishing_URL_Shortener
{
    meta:
        description = "Liên kết rút gọn trong action URI (thường dùng che đích phishing)"
        severity = "medium"
    strings:
        $u = /\/URI\s*\(https?:\/\/(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|cutt\.ly|rebrand\.ly|shorturl\.at|rb\.gy)\//  nocase
    condition:
        $u
}

rule PDF_Phishing_Form_Submit
{
    meta:
        description = "Biểu mẫu gửi dữ liệu ra ngoài kèm trường mật khẩu/đăng nhập"
        severity = "high"
    strings:
        $submit = "/SubmitForm" ascii
        $form = "/AcroForm" ascii
        $kw1 = /\(.{0,30}(password|passwd|mật khẩu|login|username|otp|ssn).{0,30}\)/ nocase
    condition:
        $submit and $form and $kw1
}

rule PDF_Phishing_Lure_Text
{
    meta:
        description = "Văn bản dụ dỗ điển hình (tài liệu bị khoá, xác minh tài khoản, hoá đơn)"
        severity = "low"
    strings:
        $l1 = "verify your account" nocase
        $l2 = "document is protected" nocase
        $l3 = "click here to view" nocase
        $l4 = "enable content" nocase
        $l5 = "xác minh tài khoản" nocase
        $l6 = "nhấp vào đây để xem" nocase
        $uri = "/URI" ascii
    condition:
        $uri and any of ($l*)
}

rule PDF_GoToR_Remote
{
    meta:
        description = "GoToR tới UNC/URL từ xa: có thể rò rỉ NTLM hash"
        severity = "medium"
    strings:
        $g = "/GoToR" ascii
        $unc = /\/F\s*\(\\\\\\\\[^)]+\)/
        $http = /\/F\s*\(https?:\/\/[^)]+\)/ nocase
    condition:
        $g and ($unc or $http)
}

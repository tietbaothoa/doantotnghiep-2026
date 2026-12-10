"""Rebuild the thesis .docx with the standard-dataset evaluation:
updates the affected parts of Mở đầu / Chapter 3 / Kết luận / references /
abbreviations and writes Chapter 4 from the JSON reports of scripts/thesis_eval.

Always starts from the pristine copy given as SRC, so it can be re-run.
Formatting is cloned from paragraphs/tables that already exist in the book.

    python scripts/thesis_eval/build_book.py SRC.docx OUT.docx
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

import docx
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parents[2]
GEN = ROOT / "scripts/generated"
TE = GEN / "thesis_eval"


def jload(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


B = jload(TE / "benchmark_report.json")
M = jload(TE / "modsecurity_report.json")
L = jload(TE / "llm_eval_report_openai_compat.json")
S = jload(TE / "scale_report.json")
D = jload(TE / "deployed_report.json")
DEP = jload(TE / "deploy_model/content_val_report.json")
PW = jload(ROOT / "data/webattack_dedup/prepare_report.json")
PC = jload(ROOT / "data/csic2010/prepare_report.json")
CR = jload(GEN / "cache_eval/cache_real_embedding_comparison.json")
LAT = jload(GEN / "llm_cache_latency/llm_cache_latency_report.json")


# ----------------------------------------------------------------- formatting
def f(x, d=3):
    return "–" if x is None else f"{float(x):.{d}f}".replace(".", ",")


def n(x):
    return f"{int(round(float(x))):,}".replace(",", ".")


def pc(x, d=1):
    return f"{float(x) * 100:.{d}f}".replace(".", ",") + "%"


W = lambda t: qn("w:" + t)  # noqa: E731


# ------------------------------------------------------------- docx helpers
def first_rpr(p_el):
    r = p_el.find(W("r"))
    if r is not None and r.find(W("rPr")) is not None:
        return copy.deepcopy(r.find(W("rPr")))
    return None


def run_el(text, rpr=None, bold=False):
    r = OxmlElement("w:r")
    rp = copy.deepcopy(rpr) if rpr is not None else OxmlElement("w:rPr")
    for tag in ("b", "bCs"):
        for e in rp.findall(W(tag)):
            rp.remove(e)
    if bold:
        anchor = None
        for tag in ("rStyle", "rFonts"):
            if rp.find(W(tag)) is not None:
                anchor = rp.find(W(tag))
        b = OxmlElement("w:b")
        if anchor is not None:
            anchor.addnext(b)
        else:
            rp.insert(0, b)
    if len(rp):
        r.append(rp)
    t = OxmlElement("w:t")
    t.set(qn("xml:space"), "preserve")
    t.text = text
    r.append(t)
    return r


def set_runs(p_el, parts):
    rpr = first_rpr(p_el)
    for ch in list(p_el):
        if ch.tag in (W("r"), W("hyperlink"), W("proofErr"), W("ins"), W("del"), W("smartTag")):
            p_el.remove(ch)
    ends = p_el.findall(W("bookmarkEnd"))
    for text, bold in parts:
        r = run_el(text, rpr, bold)
        if ends:
            ends[0].addprevious(r)
        else:
            p_el.append(r)


def parts_of(text, lead=None):
    return ([(lead, True)] if lead else []) + [(text, False)]


def set_text(p, text, lead=None):
    set_runs(p._p, parts_of(text, lead))


def clone_para(tpl_el, text, lead=None):
    el = copy.deepcopy(tpl_el)
    for b in el.findall(W("bookmarkStart")) + el.findall(W("bookmarkEnd")):
        el.remove(b)
    set_runs(el, parts_of(text, lead))
    return el


def cell_paras(tc, texts, bold=False, align=None):
    ps = tc.findall(W("p"))
    tpl = ps[0]
    for p in ps:
        tc.remove(p)
    for t in texts:
        p = copy.deepcopy(tpl)
        if align:
            ppr = p.find(W("pPr"))
            jc = ppr.find(W("jc")) if ppr is not None else None
            if jc is not None:
                jc.set(W("val"), align)
        set_runs(p, [(t, bold)])
        tc.append(p)


# ------------------------------------------------------------------ document
SRC, OUT = Path(sys.argv[1]), Path(sys.argv[2])
doc = docx.Document(SRC)


def find(prefix, style=None):
    hits = [p for p in doc.paragraphs if p.text.startswith(prefix) and (style is None or p.style.name == style)]
    if len(hits) != 1:
        raise SystemExit(f"find({prefix!r}) -> {len(hits)} matches")
    return hits[0]


T = {  # formatting templates (deep copies taken before any edit)
    "h2": copy.deepcopy(find("Triển khai hệ thống và môi trường thử nghiệm", "CTDT-H2")._p),
    "h3": copy.deepcopy(find("Môi trường mô phỏng tấn công", "CTDT-H3")._p),
    "h4": copy.deepcopy(find("Vị trí và đầu ra của mô hình", "CTDT-H4")._p),
    "p": copy.deepcopy(find("Việc kiểm thử được thực hiện ở hai mức")._p),
    "cap": copy.deepcopy(find("Kết quả bộ kiểm thử đơn vị", "CTDT-Bang")._p),
    "b1": copy.deepcopy(find("Bộ đọc nhật ký loại bỏ các dòng có URI", "CTDT-Bullet1")._p),
    "b2": copy.deepcopy(find("Tìm hiểu cơ sở lý thuyết về máy chủ web Nginx", "CTDT-Bullet2")._p),
    "ref": copy.deepcopy(find("N. Reimers, I. Gurevych", "CTDT-NumerRef")._p),
}
TABLES = list(doc.tables)
T["tbl"] = copy.deepcopy(TABLES[22]._tbl)  # "Kết quả bộ kiểm thử đơn vị"

# ------------------------------------------------------------- table builder
TOTAL_W = 9467


def make_table(header, rows, widths, aligns=None, bold_rows=()):
    assert sum(widths) == TOTAL_W, (header, sum(widths))
    aligns = aligns or (["left"] + ["center"] * (len(header) - 1))
    tbl = copy.deepcopy(T["tbl"])
    grid = tbl.find(W("tblGrid"))
    for g in list(grid):
        grid.remove(g)
    for w in widths:
        gc = OxmlElement("w:gridCol")
        gc.set(W("w"), str(w))
        grid.append(gc)
    tbl.find(W("tblPr")).find(W("tblW")).set(W("w"), str(TOTAL_W))
    trs = tbl.findall(W("tr"))
    hdr_tpl, body_tpl = trs[0], trs[1]
    for tr in trs:
        tbl.remove(tr)

    def build(tr_tpl, values, bold, al):
        tr = copy.deepcopy(tr_tpl)
        tcs = tr.findall(W("tc"))
        tc_tpl = tcs[-1]
        for tc in tcs:
            tr.remove(tc)
        for v, w, a in zip(values, widths, al):
            tc = copy.deepcopy(tc_tpl)
            tc.find(W("tcPr")).find(W("tcW")).set(W("w"), str(w))
            cell_paras(tc, [str(v)], bold=bold, align=a)
            tr.append(tc)
        return tr

    tbl.append(build(hdr_tpl, header, True, ["center"] * len(header)))
    for i, row in enumerate(rows):
        tbl.append(build(body_tpl, row, i in bold_rows, aligns))
    return tbl


# ======================================================================
#  Numbers used in the text
# ======================================================================
wa, cs = B["webattack"], B["csic2010"]
dw, dc = D["test"]["webattack_dedup"], D["test"]["csic2010"]
cross = {(c["train_on"], c["test_on"]): c for c in B["cross_dataset"]}
ms = lambda pl, ds: M[f"modsec_crs_pl{pl}|{ds}"]  # noqa: E731
Lw, Lc = L["datasets"]["webattack"], L["datasets"]["csic2010"]
runs = S["runs"]
run_at = {(r["lines"], r["workers"]): r for r in runs}
big = max(r["lines"] for r in runs)
best = max((r for r in runs if r["lines"] == big), key=lambda r: r["throughput_lines_per_s"])
one = run_at.get((100000, 1)) or min(runs, key=lambda r: r["workers"])
w100 = max((r for r in runs if r["lines"] == one["lines"]), key=lambda r: r["workers"])
lab_a, lab_t = D["lab"]["access.log"], D["lab"]["test.log"]
fp_count = lambda m: m["confusion"]["fp"]  # noqa: E731
cst, cat = CR["static"], CR["attack_type_aware"]
lat = LAT["summaries"]
ws_split, cs_split = PW["splits"], PC["splits"]


def split_counts(sp):
    lab = sp["label"]
    return sp["n"], int(lab.get("0", lab.get(0, 0))), int(lab.get("1", lab.get(1, 0)))


# ======================================================================
#  Chapter 4 specification
# ======================================================================
SPEC: list[tuple] = []


def H2(text, key=None):
    SPEC.append(("h2", text, key))


def H3(text, key=None):
    SPEC.append(("h3", text, key))


def P(text):
    SPEC.append(("p", text))


def B1(text, lead=None):
    SPEC.append(("b1", text, lead))


def TAB(key, caption, header, rows, widths, aligns=None, bold_rows=()):
    SPEC.append(("tab", key, caption, header, rows, widths, aligns, bold_rows))


METRIC_W = [2267, 1350, 1150, 1000, 1000, 1250, 1450]
METRIC_H = ["Cấu hình", "Precision", "Recall", "F1", "FPR", "PR-AUC", "Thời gian (ms/dòng)"]
NAMES = [("rules", "Chỉ dùng luật"), ("logreg", "Logistic Regression"), ("linear_svm", "Linear SVM"),
         ("random_forest", "Random Forest"), ("lightgbm", "Chỉ dùng LightGBM"),
         ("rules+lightgbm", "Luật + LightGBM (hệ thống)")]


def metric_rows(r):
    return [[lab, f(r[k]["precision"]), f(r[k]["recall"]), f(r[k]["f1"]), f(r[k]["fpr"]),
             f(r[k].get("pr_auc")), f(r[k].get("ms_per_line"), 2)] for k, lab in NAMES]


P("Chương 3 đã trình bày thiết kế và triển khai hệ thống. Chương này đánh giá hệ thống bằng thực nghiệm trên hai bộ "
  "dữ liệu tấn công web công khai có nhãn, dùng các độ đo chuẩn của bài toán phân lớp, đồng thời so sánh hệ thống với "
  "từng thành phần riêng lẻ — tập luật, mô hình học máy, mô hình ngôn ngữ lớn — và với một tường lửa ứng dụng web dùng "
  "luật được sử dụng rộng rãi. Ngoài độ chính xác, chương này đo hiệu năng xử lý khi khối lượng nhật ký tăng tới một "
  "triệu dòng. Mã thực nghiệm nằm trong thư mục scripts/thesis_eval; mỗi thí nghiệm ghi kết quả ra một tệp JSON trong "
  "scripts/generated/thesis_eval và các bảng của chương được lập trực tiếp từ những tệp này.")

# ---------------------------------------------------------------- 4.1
H2("Thiết lập thực nghiệm", "setup")
H3("Câu hỏi đánh giá", "rq")
P("Thực nghiệm được tổ chức để trả lời năm câu hỏi sau:")
B1("Trên bộ dữ liệu tấn công chuẩn, tầng một của hệ thống (luật kết hợp LightGBM) đạt Precision, Recall và F1 bao "
   "nhiêu, so với khi chỉ dùng luật, chỉ dùng LightGBM và các bộ phân loại học máy khác trên cùng đặc trưng?", "CH1. ")
B1("So với tường lửa ứng dụng web ModSecurity dùng bộ luật OWASP CRS, hệ thống phát hiện tốt hơn hay kém hơn?", "CH2. ")
B1("Nếu chỉ dùng mô hình ngôn ngữ lớn theo cách zero-shot cho mọi dòng nhật ký thì độ chính xác và chi phí ra sao; "
   "tầng hai đóng góp gì khi chỉ phân tích các dòng đã bị tầng một gắn cờ?", "CH3. ")
B1("Bộ nhớ đệm ngữ nghĩa giảm được bao nhiêu lời gọi mô hình ngôn ngữ lớn và có tái sử dụng sai phán quyết không?",
   "CH4. ")
B1("Tầng một xử lý được khối lượng nhật ký bao lớn trên một máy, và tỷ lệ dòng phải chuyển lên mô hình ngôn ngữ lớn "
   "là bao nhiêu khi khối lượng nhật ký tăng?", "CH5. ")

H3("Bộ dữ liệu đánh giá", "data")
P("Dữ liệu đánh giá phải thỏa hai yêu cầu: có nhãn độc lập với bộ máy phát hiện của hệ thống, và có cùng dạng với đầu "
  "vào của hệ thống, tức từng yêu cầu HTTP với phương thức, đường dẫn, chuỗi truy vấn và User-Agent. Các bộ dữ liệu "
  "phát hiện xâm nhập phổ biến như CIC-IDS2017 [37] và UNSW-NB15 [38] mô tả lưu lượng ở mức luồng mạng: mỗi bản ghi "
  "là các thống kê như số gói tin, số byte, thời lượng kết nối hay cờ TCP, không chứa dòng yêu cầu HTTP. Hệ thống phân "
  "tích nội dung từng dòng Access Log nên không nhận được các bản ghi đó làm đầu vào; muốn dùng phải tái tạo yêu cầu "
  "HTTP từ tệp bắt gói gốc, và khi đó tấn công web chỉ chiếm một phần rất nhỏ của lưu lượng. Vì vậy đồ án chọn hai bộ "
  "dữ liệu ở mức yêu cầu HTTP: WebAttack-CVSSMetrics [21] đã giới thiệu ở mục 3.2.1.2 và HTTP DATASET CSIC 2010 [34] "
  "giới thiệu ở mục 3.2.1.3, vốn được dùng rộng rãi trong các nghiên cứu phát hiện tấn công ứng dụng web.")
P("Hai bộ dữ liệu bổ sung cho nhau. WebAttack-CVSSMetrics có nhãn theo từng loại tấn công nên cho phép đo recall theo "
  "loại, nhưng lưu lượng bình thường chủ yếu đến từ một website thương mại điện tử và payload phần lớn sinh bởi công cụ "
  "quét. CSIC 2010 là lưu lượng sinh tự động tới một ứng dụng khác, có tỷ lệ bình thường và bất thường gần cân bằng, "
  f"nhưng chỉ có nhãn nhị phân. Cả hai được khử trùng lặp theo chuỗi nội dung rồi chia phân tầng 70/15/15 với hạt "
  f"giống 42 như mô tả ở mục 3.2.3; Bảng 15 trình bày số bản ghi của từng tập. Sau khử trùng lặp, tập kiểm tra của "
  f"WebAttack-CVSSMetrics gồm {n(split_counts(ws_split['test'])[0])} dòng với "
  f"{n(split_counts(ws_split['test'])[2])} dòng tấn công, trong đó chỉ có "
  f"{ws_split['test']['attack_type'].get('ssrf', 0)} dòng SSRF và {ws_split['test']['attack_type'].get('xss', 0)} "
  f"dòng XSS; recall của hai loại này vì vậy chỉ mang tính tham khảo. Tập kiểm tra của CSIC 2010 gồm "
  f"{n(split_counts(cs_split['test'])[0])} dòng với {n(split_counts(cs_split['test'])[2])} dòng bất thường.")

H3("Các cấu hình được so sánh", "configs")
P("Mỗi bộ dữ liệu được đánh giá độc lập: bộ phân loại học trên tập huấn luyện của chính bộ dữ liệu đó, ngưỡng được chọn "
  "trên tập kiểm định theo F1 cao nhất, và tập kiểm tra chỉ dùng một lần để báo cáo. Các cấu hình gồm:")
B1("140 luật của tầng một (mục 3.3.1); một dòng bị gắn cờ khi điểm luật lớn nhất đạt ngưỡng cảnh báo 0,5.",
   "Chỉ dùng luật: ")
B1("Logistic Regression (C = 4), Linear SVM (C = 1), Random Forest (200 cây) cài đặt bằng scikit-learn [28] và "
   "LightGBM [14] với cấu hình ở Bảng 17, cùng dùng đặc trưng TF-IDF n-gram ký tự của mục 3.2.4 và trọng số lớp cân "
   "bằng.", "Bốn bộ phân loại học máy: ")
B1("đúng luồng xử lý của hệ thống — điểm luật và xác suất của LightGBM được kết hợp bằng hàm ở mục 3.3.2.5 và so với "
   "ngưỡng cảnh báo 0,5.", "Luật + LightGBM (hệ thống): ")
B1("cùng luồng xử lý nhưng dùng mô hình triển khai, học trên hợp hai tập huấn luyện (mục 3.3.2.2).",
   "Hệ thống triển khai: ")
B1("ModSecurity v3 với OWASP CRS ở hai mức paranoia (mục <<sec:modsec>>) và mô hình ngôn ngữ lớn zero-shot dùng đơn lẻ "
   "(mục <<sec:llm>>).", "Hai hệ thống đối chứng: ")

H3("Độ đo đánh giá", "metrics")
P("Gọi TP là số dòng tấn công bị gắn cờ, FN là số dòng tấn công bị bỏ sót, FP là số dòng bình thường bị gắn cờ nhầm "
  "và TN là số dòng bình thường không bị gắn cờ. Precision = TP / (TP + FP) cho biết tỷ lệ cảnh báo đúng trong số cảnh "
  "báo sinh ra; Recall = TP / (TP + FN) cho biết tỷ lệ tấn công bị phát hiện; F1 là trung bình điều hòa của hai đại "
  "lượng trên. Tỷ lệ dương tính giả FPR = FP / (FP + TN) được báo cáo riêng vì với một trung tâm giám sát, mỗi phần "
  "nghìn dòng bình thường bị gắn cờ nhầm nhân với hàng triệu dòng mỗi ngày sẽ thành hàng nghìn cảnh báo giả. PR-AUC là "
  "diện tích dưới đường cong Precision–Recall khi quét toàn bộ ngưỡng, phản ánh chất lượng xếp hạng của điểm số độc lập "
  "với ngưỡng và phù hợp với dữ liệu mất cân bằng hơn ROC-AUC [39]. Thời gian xử lý được đo trên một luồng, tính cả "
  "bước so khớp luật.")

H3("Môi trường thực nghiệm", "env")
P("Các thí nghiệm chạy trên một máy tính xách tay dùng bộ xử lý Intel Core Ultra 7 255U (14 luồng) và 32 GB RAM, hệ "
  "điều hành Windows 11 Pro, Python 3.14.2 với scikit-learn 1.9.0 và LightGBM 4.7.0. ModSecurity chạy trong Docker "
  "Desktop bằng ảnh owasp/modsecurity-crs:nginx gồm nginx 1.30.8, libmodsecurity 3 và OWASP CRS 4.31.0. Mô hình ngôn "
  "ngữ lớn của tầng hai là deepseek-v4-flash của DeepSeek [36], gọi qua đường openai_compat (mục 3.3.3.2) với nhiệt độ "
  "0,1; dịch vụ giới hạn 20 yêu cầu mỗi phút cho khóa được sử dụng.")

# ---------------------------------------------------------------- 4.2
H2("Kết quả phát hiện của tầng một", "stage1")
H3("Trên bộ WebAttack-CVSSMetrics", "wa")
P(f"Bảng <<tab:wa>> trình bày kết quả trên tập kiểm tra của WebAttack-CVSSMetrics. Tập luật đạt recall cao "
  f"({f(wa['rules']['recall'])}) nhưng gắn cờ nhầm {fp_count(wa['rules'])} trên "
  f"{n(wa['rules']['confusion']['fp'] + wa['rules']['confusion']['tn'])} dòng bình thường (FPR "
  f"{f(wa['rules']['fpr'])}), nên precision chỉ đạt {f(wa['rules']['precision'])}. Bốn bộ phân loại học máy đều đạt "
  f"F1 trên {f(min(wa[k]['f1'] for k in ('logreg', 'linear_svm', 'random_forest', 'lightgbm')), 2)} với FPR gần bằng 0; "
  f"LightGBM đạt F1 {f(wa['lightgbm']['f1'])}. Cấu hình của hệ thống đạt F1 {f(wa['rules+lightgbm']['f1'])}, "
  f"precision {f(wa['rules+lightgbm']['precision'])} và FPR {f(wa['rules+lightgbm']['fpr'])}, tương đương LightGBM "
  f"đơn lẻ: trên bộ dữ liệu này, mô hình nội dung đã nhận ra hầu hết các dòng mà luật bắt được nên tín hiệu luật "
  f"không làm thay đổi kết quả. Thời gian xử lý của hệ thống khoảng {f(wa['rules+lightgbm']['ms_per_line'], 1)} ms "
  f"mỗi dòng, phần lớn dành cho việc so khớp 140 biểu thức chính quy.")
TAB("wa", "Kết quả phát hiện trên tập kiểm tra WebAttack-CVSSMetrics", METRIC_H, metric_rows(wa), METRIC_W,
    bold_rows=(5,))

types = [("sqli", "SQLi"), ("ssti", "SSTI"), ("lfi", "LFI"), ("file_upload", "File upload"), ("ssrf", "SSRF"),
         ("xss", "XSS")]
cnt = ws_split["test"]["attack_type"]
pt_rows = []
for key, lab in [("rules", "Chỉ dùng luật"), ("lightgbm", "Chỉ dùng LightGBM"), ("rules+lightgbm", "Luật + LightGBM")]:
    pt = wa[key].get("per_type_recall", {})
    pt_rows.append([lab] + [f(pt.get(t)) for t, _ in types])
for pl in (1, 2):
    pt = ms(pl, "webattack").get("per_type_recall", {})
    pt_rows.append([f"ModSecurity CRS PL{pl}"] + [f(pt.get(t)) for t, _ in types])
P(f"Bảng <<tab:wa_type>> tách recall theo loại tấn công, kèm số dòng của mỗi loại trong tập kiểm tra. Tập luật bỏ "
  f"sót gần hết các yêu cầu SSRF (recall {f(wa['rules']['per_type_recall'].get('ssrf'))}), vì dấu hiệu của chúng là "
  f"URI tuyệt đối hướng tới máy khác chứ không phải một chuỗi payload; mô hình nội dung bắt được toàn bộ các dòng này. "
  f"Ngược lại, cả ba cấu hình cùng bỏ sót sáu dòng SSTI. Năm trong sáu dòng này có đường dẫn và chuỗi truy vấn giống "
  f"hệt lưu lượng bình thường của website, như yêu cầu ảnh hay trang sản phẩm, không chứa cú pháp mẫu nào, nên không "
  f"thể nhận ra từ các trường mà hệ thống quan sát và nhiều khả năng là nhiễu nhãn của bộ dữ liệu; dòng còn lại chứa "
  f"cặp ngoặc nhọn kép, khớp luật SSTI nhưng có điểm nội dung thấp nên điểm kết hợp không đạt ngưỡng. Hai dòng cuối "
  f"của bảng là ModSecurity, được phân tích ở mục <<sec:modsec>>.")
TAB("wa_type", "Recall theo loại tấn công trên tập kiểm tra WebAttack-CVSSMetrics",
    ["Cấu hình"] + [f"{lab} ({cnt.get(t, 0)})" for t, lab in types], pt_rows, [2465] + [1167] * 6)

H3("Trên bộ CSIC 2010", "csic")
fp_l, fp_h = fp_count(cs["lightgbm"]), fp_count(cs["rules+lightgbm"])
P(f"Bảng <<tab:csic>> cho thấy CSIC 2010 khó hơn đáng kể. Tập luật chỉ phát hiện {pc(cs['rules']['recall'], 1)} yêu "
  f"cầu bất thường nhưng gắn cờ nhầm {pc(cs['rules']['fpr'], 1)} yêu cầu bình thường, F1 "
  f"{f(cs['rules']['f1'])} và PR-AUC {f(cs['rules']['pr_auc'])}: nhiều yêu cầu bất thường của CSIC là giả mạo tham số "
  f"hay yêu cầu sai định dạng không mang chữ ký tấn công, trong khi luật 932200 trích từ CRS — vốn nhắm vào kỹ thuật "
  f"né tránh trong chèn lệnh — khớp với gần 200 yêu cầu bình thường, chủ yếu là biểu mẫu đăng ký có mật khẩu, họ tên "
  f"và địa chỉ chứa ký tự đặc biệt. Các bộ phân loại học máy đạt F1 từ "
  f"{f(min(cs[k]['f1'] for k in ('logreg', 'linear_svm', 'random_forest', 'lightgbm')))} đến "
  f"{f(max(cs[k]['f1'] for k in ('logreg', 'linear_svm', 'random_forest', 'lightgbm')))}; LightGBM có FPR thấp nhất "
  f"({f(cs['lightgbm']['fpr'])}) trong nhóm này. Cấu hình của hệ thống đạt F1 {f(cs['rules+lightgbm']['f1'])} và "
  f"precision {f(cs['rules+lightgbm']['precision'])}, đồng thời giảm số cảnh báo giả từ {fp_l} xuống {fp_h} so với "
  f"LightGBM đơn lẻ (FPR {f(cs['rules+lightgbm']['fpr'])} so với {f(cs['lightgbm']['fpr'])}), đổi lại recall giảm "
  f"nhẹ từ {f(cs['lightgbm']['recall'])} xuống {f(cs['rules+lightgbm']['recall'])}.")
P(f"Nguyên nhân nằm ở hàm kết hợp. Khi không có luật nào khớp, điểm kết hợp bằng 0,85 lần điểm nội dung, nên một dòng "
  f"chỉ có tín hiệu nội dung phải đạt xác suất khoảng 0,588 mới bị gắn cờ, cao hơn ngưỡng "
  f"{f(cs['lightgbm']['threshold'], 2)} mà LightGBM đơn lẻ chọn trên tập kiểm định; khi có luật khớp, điểm luật nâng "
  f"điểm kết hợp lên. Kết quả là hệ thống thận trọng hơn với các dòng không có chữ ký, một đặc tính phù hợp với yêu "
  f"cầu giảm cảnh báo giả của trung tâm giám sát. PR-AUC của hệ thống ({f(cs['rules+lightgbm']['pr_auc'])}) cũng cao "
  f"hơn LightGBM đơn lẻ ({f(cs['lightgbm']['pr_auc'])}), cho thấy điểm kết hợp xếp hạng các dòng tốt hơn trên toàn "
  f"dải ngưỡng.")
TAB("csic", "Kết quả phát hiện trên tập kiểm tra CSIC 2010", METRIC_H, metric_rows(cs), METRIC_W, bold_rows=(5,))

H3("Hệ thống triển khai trên hai bộ dữ liệu", "deployed")
dep_rows = []
for ds_lab, per, dep in (("WebAttack-CVSSMetrics", wa["rules+lightgbm"], dw), ("CSIC 2010", cs["rules+lightgbm"], dc)):
    dep_rows.append([ds_lab, "Mô hình học riêng từng bộ", f(per["precision"]), f(per["recall"]), f(per["f1"]),
                     f(per["fpr"]), f(per["pr_auc"])])
    dep_rows.append([ds_lab, "Mô hình triển khai (học trên hai bộ)", f(dep["precision"]), f(dep["recall"]),
                     f(dep["f1"]), f(dep["fpr"]), f(dep["pr_auc"])])
P(f"Hệ thống khi vận hành chỉ nạp một mô hình. Mô hình triển khai được học trên hợp hai tập huấn luyện "
  f"({n(DEP['n_train'])} bản ghi), chọn ngưỡng {f(DEP['threshold'], 2)} trên hợp hai tập kiểm định "
  f"({n(DEP['n_val'])} bản ghi, F1 {f(DEP['f1'])}). Bảng <<tab:deployed>> so sánh mô hình này với mô hình học riêng "
  f"trên từng bộ, cùng luồng luật + LightGBM. Trên WebAttack-CVSSMetrics, mô hình triển khai đạt F1 "
  f"{f(dw['f1'])} với precision {f(dw['precision'])} và không có cảnh báo giả; trên CSIC 2010, F1 đạt {f(dc['f1'])}, "
  f"thấp hơn mô hình học riêng {f(cs['rules+lightgbm']['f1'] - dc['f1'], 3)}. Mức giảm nhỏ này là cái giá của việc "
  f"dùng một mô hình cho hai phân bố lưu lượng khác nhau, và nhỏ hơn rất nhiều so với mức sụt giảm khi mô hình chưa "
  f"từng thấy lưu lượng của ứng dụng (mục <<sec:cross>>).")
TAB("deployed", "So sánh mô hình học riêng từng bộ và mô hình triển khai",
    ["Bộ dữ liệu", "Mô hình", "Precision", "Recall", "F1", "FPR", "PR-AUC"], dep_rows,
    [1667, 2200, 1350, 1000, 900, 1000, 1350], ["left", "left"] + ["center"] * 5)

H3("Đánh giá chéo giữa hai bộ dữ liệu", "cross")
c1, c2 = cross[("webattack", "csic2010")], cross[("csic2010", "webattack")]
cross_rows = []
for (a, b), c in ((("WebAttack-CVSSMetrics", "CSIC 2010"), c1), (("CSIC 2010", "WebAttack-CVSSMetrics"), c2)):
    cross_rows.append([f"{a} → {b}", f(c["rules"]["f1"]), f(c["lightgbm"]["recall"]), f(c["lightgbm"]["fpr"]),
                       f(c["lightgbm"]["f1"]), f(c["rules+lightgbm"]["f1"])])
P(f"Để đánh giá khả năng tổng quát hóa, mô hình học trên tập huấn luyện của bộ này được kiểm tra trên tập kiểm tra "
  f"của bộ kia (Bảng <<tab:cross>>). Mô hình học trên WebAttack-CVSSMetrics chỉ phát hiện "
  f"{pc(c1['lightgbm']['recall'], 1)} yêu cầu bất thường của CSIC 2010; ngược lại, mô hình học trên CSIC 2010 gắn cờ "
  f"{pc(c2['lightgbm']['fpr'], 1)} dòng bình thường của WebAttack-CVSSMetrics, vì đường dẫn ảnh sản phẩm của website "
  f"này chưa từng xuất hiện trong lớp bình thường của CSIC. Tập luật không phụ thuộc dữ liệu huấn luyện nên giữ nguyên "
  f"F1 {f(c1['rules']['f1'])} và {f(c2['rules']['f1'])}. Tuy nhiên, vì điểm luật chỉ có trọng số 0,3 và không thể tự "
  f"vượt ngưỡng cảnh báo, cấu hình kết hợp đi theo mô hình và cũng sụt giảm (F1 {f(c1['rules+lightgbm']['f1'])} và "
  f"{f(c2['rules+lightgbm']['f1'])}). Kết quả này cho thấy hai điều: mô hình nội dung phải được huấn luyện với lưu "
  f"lượng của ứng dụng cần bảo vệ — lý do mô hình triển khai học trên cả hai bộ — và hàm kết hợp hiện tại chưa tận "
  f"dụng được khả năng tổng quát hóa của tập luật khi mô hình gặp lưu lượng lạ.")
TAB("cross", "F1 khi huấn luyện trên một bộ dữ liệu và kiểm tra trên bộ còn lại",
    ["Huấn luyện → Kiểm tra", "Chỉ dùng luật (F1)", "LightGBM (Recall)", "LightGBM (FPR)", "LightGBM (F1)",
     "Luật + LightGBM (F1)"], cross_rows, [2267, 1400, 1450, 1450, 1450, 1450], ["left"] + ["center"] * 5)

# ---------------------------------------------------------------- 4.3
H2("So sánh với tường lửa ứng dụng web ModSecurity", "modsec")
P("Để so sánh với một giải pháp dùng luật được triển khai rộng rãi trong thực tế, đồ án dựng ModSecurity v3 với OWASP "
  "CRS [4], [40] ở chế độ chặn với ngưỡng điểm bất thường đầu vào mặc định bằng 5, ở hai mức paranoia 1 và 2. Mỗi "
  "dòng của tập kiểm tra được phát lại thành một yêu cầu HTTP tới tường lửa với đúng phương thức, URI và User-Agent "
  "của dòng nhật ký; yêu cầu bị chặn với mã 403 được tính là phát hiện. Máy chủ phía sau được trỏ tới một cổng không "
  "có dịch vụ để yêu cầu không bị chặn nhận mã 502, và việc chặn ở pha phản hồi được tắt để chỉ đo khả năng phát hiện "
  "trên yêu cầu. Các URI chứa dấu cách hoặc ký tự ngoài bảng mã ASCII trong nhật ký được mã hóa phần trăm trước khi "
  "gửi, như một máy khách thực tế vẫn làm, vì dòng yêu cầu chứa dấu cách không hợp lệ theo giao thức HTTP. Trong lần "
  "chạy đầu chưa có bước này, payload của 176 dòng SQL Injection không tới được tường lửa và bị tính là bỏ sót, làm "
  "kết quả của ModSecurity thấp hơn thực tế.")
ms_rows = []
for ds, ds_lab, dep in (("webattack", "WebAttack-CVSSMetrics", dw), ("csic2010", "CSIC 2010", dc)):
    for pl in (1, 2):
        m = ms(pl, ds)
        ms_rows.append([ds_lab, f"ModSecurity CRS PL{pl}", f(m["precision"]), f(m["recall"]), f(m["f1"]), f(m["fpr"])])
    ms_rows.append([ds_lab, "Hệ thống triển khai", f(dep["precision"]), f(dep["recall"]), f(dep["f1"]),
                    f(dep["fpr"])])
m1w, m2w, m1c, m2c = ms(1, "webattack"), ms(2, "webattack"), ms(1, "csic2010"), ms(2, "csic2010")
P(f"Bảng <<tab:modsec>> trình bày kết quả. Trên WebAttack-CVSSMetrics, CRS ở mức paranoia 1 gần như không chặn nhầm "
  f"(FPR {f(m1w['fpr'])}) nhưng bỏ sót {pc(1 - m1w['recall'], 1)} tấn công; Bảng <<tab:wa_type>> cho thấy CRS không "
  f"chặn yêu cầu SSRF nào và bỏ sót {pc(1 - m1w['per_type_recall'].get('lfi', 0), 0)} yêu cầu LFI. Nâng lên mức "
  f"paranoia 2 tăng recall lên {f(m2w['recall'])} nhưng FPR tăng lên {f(m2w['fpr'])}. Hệ thống triển khai đạt F1 "
  f"{f(dw['f1'])}, cao hơn cả hai mức ({f(m1w['f1'])} và {f(m2w['f1'])}). Trên CSIC 2010, khoảng cách lớn hơn nhiều: "
  f"CRS chỉ đạt F1 {f(m1c['f1'])} và {f(m2c['f1'])} với FPR {f(m1c['fpr'])} và {f(m2c['fpr'])}, nghĩa là chặn nhầm "
  f"khoảng {pc(m1c['fpr'], 0)} đến {pc(m2c['fpr'], 0)} yêu cầu hợp lệ của ứng dụng, trong khi hệ thống đạt F1 "
  f"{f(dc['f1'])} với FPR {f(dc['fpr'])}. Kết quả này phù hợp với kết quả của tập luật riêng của hệ thống ở "
  f"mục <<sec:csic>>: các phương pháp chỉ dựa trên chữ ký đạt hiệu quả cao với payload điển hình của công cụ quét "
  f"nhưng kém với các bất thường không có chữ ký. Ưu điểm của ModSecurity là không cần dữ liệu huấn luyện và chặn "
  f"được ngay trên đường đi của yêu cầu, còn hệ thống của đồ án phân tích nhật ký sau khi yêu cầu đã được xử lý; hai "
  f"cách tiếp cận vì thế bổ sung cho nhau hơn là thay thế nhau.")
TAB("modsec", "So sánh hệ thống với ModSecurity và OWASP CRS trên tập kiểm tra",
    ["Bộ dữ liệu", "Cấu hình", "Precision", "Recall", "F1", "FPR"], ms_rows, [2000, 2967, 1350, 1050, 1050, 1050],
    ["left", "left"] + ["center"] * 4, bold_rows=(2, 5))

# ---------------------------------------------------------------- 4.4
H2("Đánh giá tầng hai và mô hình ngôn ngữ lớn", "llm")
lw, lc = Lw["llm_only_vs_system"], Lc["llm_only_vs_system"]
P(f"Thí nghiệm ở mục này gọi mô hình ngôn ngữ lớn thật, nên chịu giới hạn 20 yêu cầu mỗi phút của dịch vụ. Vì vậy "
  f"mỗi bộ dữ liệu dùng hai mẫu lấy từ tập kiểm tra với hạt giống cố định: một mẫu phân tầng {lw['n']} dòng để so sánh "
  f"mô hình ngôn ngữ lớn dùng đơn lẻ với tầng một, và một mẫu {Lw['stage2']['n']} dòng lấy trong số các dòng bị tầng "
  f"một gắn cờ để đánh giá tầng hai đúng như khi vận hành. Mọi lời gọi dùng cùng chỉ thị hệ thống ở mục 3.3.3.3; "
  f"tổng cộng {n(2 * (lw['n'] + Lw['stage2']['n']))} lời gọi, không lời gọi nào phải dùng phản hồi dự phòng.")
H3("Mô hình ngôn ngữ lớn dùng đơn lẻ", "llm_only")
P("Ở cấu hình dùng đơn lẻ, mỗi dòng được gửi lên mô hình với khối sự kiện như ở mục 3.3.3.4 nhưng không kèm điểm số, "
  "luật khớp hay loại tấn công gợi ý của tầng một, để mô hình tự phán quyết; một dòng được tính là phát hiện khi mô "
  "hình trả về nhãn attack. Tầng một của hệ thống được chấm trên cùng mẫu để so sánh.")
llm_rows = []
for ds_lab, Ld, lo in (("WebAttack-CVSSMetrics", Lw, lw), ("CSIC 2010", Lc, lc)):
    a, s = lo["llm_only"], lo["system_stage1_same_sample"]
    llm_rows.append([ds_lab, "Chỉ dùng LLM (gửi mọi dòng)", f(a["precision"]), f(a["recall"]), f(a["f1"]),
                     f(a["fpr"]), pc(Ld["llm_call_rate_llm_only"], 0)])
    llm_rows.append([ds_lab, "Hệ thống (luật + LightGBM)", f(s["precision"]), f(s["recall"]), f(s["f1"]),
                     f(s["fpr"]), pc(Ld["llm_call_rate_system"], 1)])
TAB("llm_only", "Mô hình ngôn ngữ lớn dùng đơn lẻ so với tầng một trên cùng mẫu",
    ["Bộ dữ liệu", "Cấu hình", "Precision", "Recall", "F1", "FPR", "Tỷ lệ dòng gọi LLM"], llm_rows,
    [1767, 2400, 1350, 1000, 900, 900, 1150], ["left", "left"] + ["center"] * 5, bold_rows=(1, 3))
P(f"Bảng <<tab:llm_only>> cho thấy hành vi khác nhau rõ rệt trên hai bộ dữ liệu. Trên WebAttack-CVSSMetrics, mô hình "
  f"ngôn ngữ lớn đạt F1 {f(lw['llm_only']['f1'])}, gần với tầng một ({f(lw['system_stage1_same_sample']['f1'])}): payload "
  f"của công cụ quét như UNION SELECT, ../../etc/passwd hay thẻ script là những mẫu mà mô hình nhận ra dễ dàng. Trên "
  f"CSIC 2010, mô hình "
  f"{'vẫn không gắn cờ nhầm dòng bình thường nào' if lc['llm_only']['fpr'] == 0 else 'gắn cờ nhầm ' + pc(lc['llm_only']['fpr'], 0) + ' dòng bình thường'}"
  f" nhưng chỉ phát hiện "
  f"{pc(lc['llm_only']['recall'], 0)} dòng bất thường (F1 {f(lc['llm_only']['f1'])}), trong khi tầng một đạt F1 "
  f"{f(lc['system_stage1_same_sample']['f1'])}. Phần lớn bất thường của CSIC là giá trị tham số sai kiểu hoặc vượt "
  f"miền mà chỉ nhận ra được khi đã biết hành vi bình thường của ứng dụng — tri thức mà mô hình học từ dữ liệu có "
  f"được còn mô hình zero-shot thì không. Về chi phí, cấu hình dùng đơn lẻ phải gọi mô hình cho mọi dòng với trung vị "
  f"{f(lw['latency_ms_p50'] / 1000, 1)} đến {f(lc['latency_ms_p50'] / 1000, 1)} giây và khoảng "
  f"{n(lw['tokens_in_per_call'])} token đầu vào mỗi dòng; với giới hạn 20 yêu cầu mỗi phút, một triệu dòng nhật ký "
  f"cần gần 35 ngày. Hệ thống chỉ chuyển lên tầng hai {pc(Lw['llm_call_rate_system'], 1)} và "
  f"{pc(Lc['llm_call_rate_system'], 1)} số dòng của hai tập kiểm tra, vốn có tỷ lệ tấn công cao hơn nhiều so với lưu "
  f"lượng thực tế (mục <<sec:scale>>).")

H3("Chất lượng phân tích của tầng hai", "stage2")
s2w, s2c = Lw["stage2"], Lc["stage2"]
s2_rows = [
    ["Dòng bị tầng một gắn cờ / tập kiểm tra", f"{n(Lw['flagged_by_stage1'])} / {n(Lw['n_test'])}",
     f"{n(Lc['flagged_by_stage1'])} / {n(Lc['n_test'])}"],
    ["Số dòng trong mẫu gửi tầng hai", str(s2w["n"]), str(s2c["n"])],
    ["Phán quyết của tầng hai khớp nhãn thật", pc(s2w["verdict_agrees_with_ground_truth"]),
     pc(s2c["verdict_agrees_with_ground_truth"])],
    ["Cảnh báo giả của tầng một trong mẫu / được tầng hai kết luận normal",
     f"{s2w['stage1_false_positives_in_sample']} / {s2w['of_which_llm_said_normal']}",
     f"{s2c['stage1_false_positives_in_sample']} / {s2c['of_which_llm_said_normal']}"],
    ["Gọi đúng loại tấn công", f"{pc(s2w['attack_type_accuracy'])} (n = {s2w['attack_type_n']})"
     if s2w["attack_type_accuracy"] is not None else "–", "– (không có nhãn loại)"],
    ["Thời gian phản hồi trung vị / phân vị 95 (giây)",
     f"{f(s2w['latency_ms_p50'] / 1000, 1)} / {f(s2w['latency_ms_p95'] / 1000, 1)}",
     f"{f(s2c['latency_ms_p50'] / 1000, 1)} / {f(s2c['latency_ms_p95'] / 1000, 1)}"],
    ["Token vào / ra mỗi lời gọi", f"{n(s2w['tokens_in_per_call'])} / {n(s2w['tokens_out_per_call'])}",
     f"{n(s2c['tokens_in_per_call'])} / {n(s2c['tokens_out_per_call'])}"],
]
pairs = s2w.get("attack_type_pairs", {})
top_wrong = sorted(((k, v) for k, v in pairs.items() if k.split("->")[0] != k.split("->")[1]), key=lambda kv: -kv[1])
tw = top_wrong[0] if top_wrong else ("–->–", 0)
P(f"Ở luồng vận hành, tầng hai nhận các dòng đã bị gắn cờ cùng điểm số, luật khớp và loại tấn công gợi ý của tầng "
  f"một (mục 3.3.3.4); phán quyết của tầng hai không xóa cảnh báo mà bổ sung loại tấn công, mức độ nghiêm trọng và "
  f"giải thích. Bảng <<tab:stage2>> tổng hợp kết quả. Trên WebAttack-CVSSMetrics, phán quyết của tầng hai khớp nhãn "
  f"thật ở {pc(s2w['verdict_agrees_with_ground_truth'])} số dòng và gọi đúng loại tấn công ở "
  f"{pc(s2w['attack_type_accuracy'])} số dòng. Nhầm lẫn lớn nhất là {tw[1]} dòng có nhãn "
  f"{tw[0].split('->')[0].upper()} bị gọi là {tw[0].split('->')[1].upper().replace('SQLI', 'SQLi')}; kiểm tra lại cho thấy các dòng này mang "
  f"payload SQL rõ ràng (chẳng hạn UNION ALL SELECT hay ORDER BY trong chuỗi truy vấn) trên đường dẫn chứa cặp ngoặc nhọn kép, nên phán quyết của tầng hai "
  f"hợp lý hơn nhãn gốc. Trên CSIC 2010, tầng hai kết luận normal cho "
  f"{'toàn bộ ' + str(s2c['stage1_false_positives_in_sample']) if s2c['of_which_llm_said_normal'] == s2c['stage1_false_positives_in_sample'] else str(s2c['of_which_llm_said_normal']) + ' trong ' + str(s2c['stage1_false_positives_in_sample'])}"
  f" cảnh báo giả của tầng một có trong mẫu, nhưng phán quyết chỉ khớp nhãn thật ở "
  f"{pc(s2c['verdict_agrees_with_ground_truth'])} số dòng vì tầng hai cũng kết luận normal cho nhiều dòng bất thường "
  f"thật, cùng điểm yếu với cấu hình dùng đơn lẻ. Do đó, việc thiết kế để phán quyết của "
  f"tầng hai không xóa cảnh báo (mục 3.3.3.1) là cần thiết: nếu dùng tầng hai để lọc cảnh báo, hệ thống sẽ mất phần "
  f"lớn tấn công thật trên CSIC.")
TAB("stage2", "Kết quả tầng hai trên các dòng bị tầng một gắn cờ", ["Chỉ số", "WebAttack-CVSSMetrics", "CSIC 2010"],
    s2_rows, [4467, 2500, 2500], ["left", "center", "center"])
P(f"Thời gian phản hồi trung vị của tầng hai khoảng {f(s2w['latency_ms_p50'] / 1000, 1)} đến "
  f"{f(s2c['latency_ms_p50'] / 1000, 1)} giây mỗi lời gọi, cao hơn khoảng ba bậc so với tầng một. Phân vị 95 khoảng "
  f"{f(max(s2w['latency_ms_p95'], s2c['latency_ms_p95']) / 1000, 0)} giây phản ánh thời gian chờ thử lại khi vượt giới "
  f"hạn 20 yêu cầu mỗi phút, không phải thời gian suy luận của mô hình. Đây là lý do tầng hai chỉ nên nhận một tỷ lệ "
  f"nhỏ số dòng và cần bộ nhớ đệm ở phía trước.")

# ---------------------------------------------------------------- 4.5
H2("Đánh giá bộ nhớ đệm ngữ nghĩa", "cache")
P(f"Bộ nhớ đệm được đánh giá trên tệp cache_stress.jsonl gồm {n(CR['num_records'])} mẫu (mục 3.2.3), so sánh hai "
  f"chính sách: chính sách ngưỡng cố định chỉ dựa trên độ tương đồng cosin với ngưỡng 0,85, và chính sách xét loại tấn "
  f"công đang được triển khai (mục 3.3.3.6). Véc-tơ nhúng được sinh bởi mô hình {CR['embedding_model'].split('/', 1)[1]} "
  f"({CR['embedding_dims']} chiều) qua NVIDIA NIM. Phán quyết lưu trong bộ đệm được lấy từ nhãn gốc của mẫu, nên mọi "
  f"lần trúng đệm trả về phán quyết khác nhãn của dòng đang tra đều là tái sử dụng sai do bộ đệm gây ra, tách biệt với "
  f"sai số của bản thân mô hình ngôn ngữ lớn. Thí nghiệm này không phụ thuộc mô hình LightGBM nên kết quả không thay "
  f"đổi khi mô hình được huấn luyện lại.")
cache_rows = []
for lab, c in (("Ngưỡng cố định 0,85", cst), ("Xét loại tấn công (triển khai)", cat)):
    cache_rows.append([lab, pc(c["hit_rate"]), n(c["semantic_hits"]), n(c["false_reuse"]), pc(c["false_reuse_rate"]),
                       str(c["poisoning_success"])])
TAB("cache", "So sánh hai chính sách tái sử dụng của bộ nhớ đệm",
    ["Chính sách", "Tỷ lệ trúng đệm", "Trúng theo ngữ nghĩa", "Tái sử dụng sai", "Tỷ lệ tái sử dụng sai",
     "Đầu độc thành công"], cache_rows, [2867, 1320, 1320, 1320, 1320, 1320], bold_rows=(1,))
ptc = cst["per_type"]
P(f"Như Bảng <<tab:cache>> cho thấy, chính sách ngưỡng cố định đạt tỷ lệ trúng đệm {pc(cst['hit_rate'])} nhưng tái "
  f"sử dụng sai {n(cst['false_reuse'])} lần ({pc(cst['false_reuse_rate'])} số lần trúng), tập trung ở SSRF "
  f"({ptc['ssrf']['false_reuse']} lần), XSS ({ptc['xss']['false_reuse']} lần) và SSTI ({ptc['ssti']['false_reuse']} "
  f"lần) — các yêu cầu có cấu trúc giống nhau nhưng khác loại tấn công. Chính sách xét loại tấn công loại bỏ hoàn "
  f"toàn tái sử dụng sai với tỷ lệ trúng đệm giảm còn {pc(cat['hit_rate'])}. Trong các lần tái sử dụng sai của chính "
  f"sách ngưỡng cố định có cả trường hợp phán quyết normal được dùng lại cho dòng tấn công, chẳng hạn một dòng SSTI "
  f"nhận phán quyết của một yêu cầu bình thường có độ tương đồng 0,92; chính sách xét loại tấn công ngăn được trường "
  f"hợp này vì phán quyết normal chỉ được dùng lại khi khớp chính xác. Với các cặp yêu cầu bình thường – độc hại được "
  f"thiết kế sẵn để thử đầu độc bộ đệm, cả hai chính sách đều không bị đầu độc thành công.")
lat_rows = []
for key, lab in (("no_cache", "Không dùng bộ đệm"), ("static", "Ngưỡng cố định 0,85"),
                 ("attack_aware", "Xét loại tấn công")):
    s_ = lat[key]
    lat_rows.append([lab, pc(s_["cache_hit_rate"]), n(s_["llm_calls"]), n(s_["tokens"]["input_total"]),
                     n(s_["tokens"]["output_total"]), f(s_["effective_ttft_ms_cache_hits_zero"]["p50"] / 1000, 1),
                     f(s_["effective_ttft_ms_cache_hits_zero"]["p95"] / 1000, 1)])
P(f"Hiệu quả tiết kiệm được đo bằng một thí nghiệm khác với lời gọi mô hình thật trên {n(LAT['records'])} mẫu, thực "
  f"hiện vào tháng 9/2026 qua đường NVIDIA NIM (mục 3.3.3.2) với cùng mô hình nhúng (Bảng <<tab:cache_cost>>). So với không dùng bộ đệm, chính sách xét loại tấn công giảm số lời gọi từ "
  f"{n(lat['no_cache']['llm_calls'])} xuống {n(lat['attack_aware']['llm_calls'])} và số token đầu vào khoảng "
  f"{pc(1 - lat['attack_aware']['tokens']['input_total'] / lat['no_cache']['tokens']['input_total'], 0)}. Cần lưu ý "
  f"tỷ lệ trúng đệm trên tệp này cao hơn nhiều so với lưu lượng thực vì khoảng một phần ba số mẫu là bản lặp chính "
  f"xác theo thiết kế (mục 3.2.3); con số dùng để so sánh hai chính sách, không để ước lượng mức tiết kiệm khi vận "
  f"hành.")
TAB("cache_cost", "Số lời gọi, token và thời gian chờ của tầng hai với và không có bộ nhớ đệm",
    ["Chế độ", "Tỷ lệ trúng đệm", "Lời gọi LLM", "Token vào", "Token ra", "Chờ trung vị (giây)",
     "Chờ phân vị 95 (giây)"], lat_rows, [2465, 1167, 1167, 1167, 1167, 1167, 1167])

# ---------------------------------------------------------------- 4.6
H2("Kiểm thử khả năng mở rộng", "scale")
P(f"Để kiểm tra hệ thống với khối lượng nhật ký lớn, đồ án sinh ba tệp nhật ký combined gồm 10 nghìn, 100 nghìn và "
  f"một triệu dòng bằng cách lấy ngẫu nhiên các dòng thật của hai bộ dữ liệu, với tỷ lệ tấn công "
  f"{pc(S['attack_ratio'], 0)} gần với lưu lượng thực tế hơn tập kiểm tra; địa chỉ IP và thời điểm được sinh lại. Mỗi "
  f"tệp được xử lý bởi 1 đến {max(r['workers'] for r in runs)} tiến trình song song, mỗi tiến trình đọc một đoạn tệp "
  f"và chạy đúng tầng một của hệ thống: đọc dòng, chuẩn hóa, so khớp luật, chấm điểm bằng mô hình triển khai và kết "
  f"hợp điểm. Mỗi tiến trình dùng một luồng cho LightGBM để tránh tranh chấp CPU. Thí nghiệm đo thông lượng, độ trễ "
  f"mỗi dòng, bộ nhớ và số dòng sẽ được chuyển lên tầng hai.")
sc_rows = [[n(r["lines"]), str(r["workers"]), n(r["throughput_lines_per_s"]), f(r["latency_ms_p50"], 1),
            f(r["latency_ms_p95"], 1), f(r["latency_ms_p99"], 1), n(r["peak_rss_mb_per_worker"])] for r in runs]
TAB("scale", "Thông lượng và độ trễ của tầng một theo khối lượng nhật ký và số tiến trình",
    ["Số dòng", "Số tiến trình", "Thông lượng (dòng/giây)", "Trễ trung vị (ms)", "Trễ phân vị 95 (ms)",
     "Trễ phân vị 99 (ms)", "Bộ nhớ mỗi tiến trình (MB)"], sc_rows, [1567, 1200, 1500, 1300, 1300, 1300, 1300],
    ["center"] * 7)
seen, sc2_rows = set(), []
for r in runs:
    if r["lines"] in seen:
        continue
    seen.add(r["lines"])
    sc2_rows.append([n(r["lines"]), n(r["llm_calls_no_cache"]), pc(r["llm_call_rate"], 2), n(r["llm_calls_exact_cache"]),
                     pc(1 - r["llm_calls_exact_cache"] / max(r["llm_calls_no_cache"], 1), 0),
                     n(r["zones"].get("unparsed", 0))])
rb = [r for r in runs if r["lines"] == big][0]
day = best["throughput_lines_per_s"] * 86400
P(f"Bảng <<tab:scale>> cho thấy thông lượng tăng theo số tiến trình: với 100 nghìn dòng, từ "
  f"{n(one['throughput_lines_per_s'])} dòng mỗi giây ở một tiến trình lên "
  f"{n(w100['throughput_lines_per_s'])} dòng mỗi giây ở "
  f"{w100['workers']} tiến trình. Một triệu dòng được xử lý xong trong khoảng "
  f"{f(big / best['throughput_lines_per_s'] / 60, 0)} phút với {best['workers']} tiến trình, tương đương khoảng "
  f"{n(day / 1e6)} triệu dòng mỗi ngày trên một máy tính xách tay. Mức tăng không tuyến tính vì bộ xử lý chỉ có hai "
  f"nhân hiệu năng cao trong 12 nhân, 14 luồng, và các tiến trình chia sẻ tài nguyên của CPU nên độ trễ mỗi dòng tăng "
  f"theo số tiến trình. Bộ nhớ "
  f"mỗi tiến trình ổn định quanh {n(rb['peak_rss_mb_per_worker'])} MB, không tăng theo kích thước tệp, vì mỗi dòng "
  f"được xử lý độc lập và không giữ trạng thái.")
TAB("scale_llm", "Số dòng được chuyển lên tầng hai theo khối lượng nhật ký",
    ["Số dòng", "Dòng bị gắn cờ", "Tỷ lệ gắn cờ", "Lời gọi sau đệm khớp chính xác", "Giảm nhờ đệm",
     "Dòng không đọc được"], sc2_rows, [1567, 1500, 1400, 2100, 1400, 1500], ["center"] * 6)
P(f"Bảng <<tab:scale_llm>> cho thấy khoảng {pc(rb['llm_call_rate'], 1)} số dòng bị gắn cờ và phải chuyển lên tầng "
  f"hai, tỷ lệ ổn định khi khối lượng tăng. Chỉ riêng lớp đệm khớp chính xác đã giảm số lời gọi "
  f"{pc(1 - rb['llm_calls_exact_cache'] / rb['llm_calls_no_cache'], 0)} với một triệu dòng, vì các yêu cầu tấn công "
  f"của công cụ quét lặp lại nhiều lần; mức giảm tăng theo khối lượng nhật ký. Dù vậy, "
  f"{n(rb['llm_calls_exact_cache'])} lời gọi còn lại với giới hạn 20 yêu cầu mỗi phút vẫn cần khoảng "
  f"{f(rb['llm_calls_exact_cache'] / 20 / 60, 1)} giờ, trong khi tầng một chỉ cần vài phút. Như vậy, nút thắt về "
  f"quy mô của hệ thống nằm ở tầng hai: tầng một đáp ứng được khối lượng nhật ký của một hệ thống web vừa và nhỏ "
  f"trên một máy, còn tầng hai cần hạn mức gọi cao hơn, bộ nhớ đệm ngữ nghĩa và xử lý bất đồng bộ để theo kịp.")

# ---------------------------------------------------------------- 4.7
H2("Thảo luận", "discussion")
H3("Trả lời các câu hỏi đánh giá", "answers")
B1(f"Trên hai bộ dữ liệu chuẩn, hệ thống triển khai đạt F1 {f(dw['f1'])} và {f(dc['f1'])}, cao hơn rõ rệt so với "
   f"chỉ dùng luật ({f(wa['rules']['f1'])} và {f(cs['rules']['f1'])}). So với LightGBM đơn lẻ trên cùng dữ liệu huấn "
   f"luyện, cấu hình luật + LightGBM có F1 tương đương nhưng tỷ lệ dương tính giả trên CSIC 2010 giảm khoảng một nửa. Hệ thống không vượt trội các bộ phân loại học máy khác "
   f"về F1 trên WebAttack-CVSSMetrics, nơi các bộ phân loại đều đạt khoảng 0,98; trên CSIC 2010, cấu hình luật + "
   f"LightGBM có tỷ lệ dương tính giả thấp nhất trong các cấu hình được so sánh. Ngoài ra, tầng hai bổ sung loại tấn "
   f"công cùng giải thích cho mỗi cảnh báo.", "CH1. ")
B1(f"Hệ thống đạt F1 cao hơn ModSecurity với OWASP CRS ở cả hai mức paranoia trên cả hai bộ dữ liệu; chênh lệch lớn "
   f"nhất trên CSIC 2010 ({f(dc['f1'])} so với {f(max(m1c['f1'], m2c['f1']))}).", "CH2. ")
B1(f"Mô hình ngôn ngữ lớn dùng đơn lẻ đạt F1 {f(lw['llm_only']['f1'])} trên WebAttack-CVSSMetrics nhưng chỉ "
   f"{f(lc['llm_only']['f1'])} trên CSIC 2010, đồng thời phải gọi cho mọi dòng. Trong hệ thống, tầng hai phù hợp với "
   f"vai trò gọi tên loại tấn công và giải thích cảnh báo, không phù hợp để quyết định có cảnh báo hay không.",
   "CH3. ")
B1(f"Chính sách xét loại tấn công không tái sử dụng sai lần nào với tỷ lệ trúng đệm {pc(cat['hit_rate'])}, trong khi "
   f"chính sách ngưỡng cố định tái sử dụng sai {pc(cst['false_reuse_rate'])} số lần trúng.", "CH4. ")
B1(f"Tầng một xử lý khoảng {n(best['throughput_lines_per_s'])} dòng mỗi giây trên một máy tính xách tay; khoảng "
   f"{pc(rb['llm_call_rate'], 0)} số dòng cần chuyển lên tầng hai và tầng hai là nút thắt khi khối lượng nhật ký tăng.",
   "CH5. ")
H3("Những phát hiện trong quá trình thực nghiệm", "findings")
P(f"Đánh giá trên dữ liệu chuẩn làm lộ ra ba vấn đề mà phép chạy thử trên nhật ký phòng thí nghiệm không thấy được. "
  f"Thứ nhất, cách chia ban đầu của WebAttack-CVSSMetrics để khoảng 48% tập kiểm tra trùng nội dung với tập huấn "
  f"luyện; khử trùng lặp trước khi chia (mục 3.2.3) là điều kiện để các con số ở chương này phản ánh khả năng tổng "
  f"quát hóa. Thứ hai, bộ đọc nhật ký ban đầu loại bỏ các dòng có URI chứa dấu cách, đúng là dạng payload SQL "
  f"Injection phổ biến nhất của bộ dữ liệu; lỗi này đã được sửa (mục 3.2.1.1). Thứ ba, khi chuyển CSIC 2010 sang định "
  f"dạng combined, nếu lưu chuỗi truy vấn chưa giải mã URL trong khi hệ thống giải mã lúc vận hành thì F1 của hệ thống "
  f"triển khai trên CSIC giảm xuống khoảng 0,70; điều này minh chứng cho bất biến về hàm ghép chuỗi nội dung dùng "
  f"chung giữa học và vận hành ở mục 3.2.4.")
H3("Hạn chế của thực nghiệm", "exp_limits")
B1("CSIC 2010 là lưu lượng sinh tự động cho một ứng dụng, còn WebAttack-CVSSMetrics chỉ còn rất ít mẫu XSS và SSRF "
   "sau khử trùng lặp; kết quả cần được kiểm chứng thêm trên nhật ký thực của tổ chức.")
B1("Tầng hai được đánh giá trên mẫu vài trăm dòng mỗi bộ do giới hạn tốc độ gọi dịch vụ, với một mô hình ngôn ngữ "
   "lớn; kết quả có thể khác với mô hình hoặc chỉ thị khác.")
B1("Bộ nhớ đệm được đánh giá trên tệp sinh có kiểm soát và với cấu hình mô hình nhúng của NVIDIA NIM, chưa đo trên "
   "luồng nhật ký thực.")
B1("Kiểm thử quy mô dùng nhật ký ghép từ các dòng thật trên một máy tính xách tay; chưa đánh giá triển khai phân tán "
   "hay xử lý theo luồng thời gian thực.")
P("Tóm lại, hệ thống đạt độ chính xác cao trên hai bộ dữ liệu chuẩn với tỷ lệ cảnh báo giả thấp, vượt tập luật đơn lẻ, "
  "ModSecurity với OWASP CRS và mô hình ngôn ngữ lớn dùng đơn lẻ; tầng một đáp ứng khối lượng nhật ký lớn trên một "
  "máy, còn tầng hai cùng bộ nhớ đệm bổ sung loại tấn công và giải thích với chi phí chỉ phát sinh trên một tỷ lệ "
  "nhỏ số dòng. Các hạn chế chính — khả năng tổng quát hóa của mô hình nội dung sang ứng dụng mới và việc luật khớp "
  "không thể tự sinh cảnh báo — được tổng hợp trong phần kết luận cùng hướng phát triển.")

# ======================================================================
#  Resolve <<tab:key>> / <<sec:key>> numbers
# ======================================================================
FIRST_TABLE_NO = 22  # Bảng 1..21 are in chapters 1-3
nums, h2c, h3c, tabc = {}, 0, 0, FIRST_TABLE_NO - 1
for item in SPEC:
    if item[0] == "h2":
        h2c, h3c = h2c + 1, 0
        if item[2]:
            nums[f"sec:{item[2]}"] = f"4.{h2c}"
    elif item[0] == "h3":
        h3c += 1
        if item[2]:
            nums[f"sec:{item[2]}"] = f"4.{h2c}.{h3c}"
    elif item[0] == "tab":
        tabc += 1
        nums[f"tab:{item[1]}"] = str(tabc)


def R(text: str) -> str:
    out = re.sub(r"<<((?:tab|sec):\w+)>>", lambda m: nums[m.group(1)], text)
    assert "<<" not in out, out
    return out


# ======================================================================
#  Apply chapter 3 / front / back edits
# ======================================================================
def replace_par(prefix, text, style=None):
    set_text(find(prefix, style), R(text))


def insert_after(anchor_el, els):
    for el in els:
        anchor_el.addnext(el)
        anchor_el = el
    return anchor_el


# --- Mở đầu
replace_par("Về dữ liệu, mô hình học máy được huấn luyện và đánh giá trên bộ dữ liệu công khai",
            "Về dữ liệu, hệ thống được huấn luyện và đánh giá trên hai bộ dữ liệu tấn công web công khai có nhãn ở mức "
            "yêu cầu HTTP là WebAttack-CVSSMetrics và HTTP DATASET CSIC 2010. Dữ liệu được khử trùng lặp theo nội dung "
            "trước khi chia thành tập huấn luyện, tập kiểm định và tập kiểm tra theo tỷ lệ 70/15/15; mô hình triển khai "
            "được huấn luyện trên hợp hai tập huấn luyện. Nhật ký thu từ môi trường thử nghiệm DVWA không được gán "
            "nhãn, chỉ dùng để chạy thử toàn bộ quy trình và minh họa cảnh báo.")
replace_par("Chương 4 trình bày thực nghiệm và đánh giá",
            "Chương 4 trình bày thực nghiệm và đánh giá: đo Precision, Recall, F1, tỷ lệ dương tính giả và PR-AUC của "
            "hệ thống trên hai bộ dữ liệu chuẩn; so sánh với từng thành phần riêng lẻ (chỉ dùng luật, các mô hình học "
            "máy, chỉ dùng mô hình ngôn ngữ lớn) và với tường lửa ứng dụng web ModSecurity dùng OWASP CRS; đánh giá "
            "chéo giữa hai bộ dữ liệu; đánh giá tầng hai và bộ nhớ đệm ngữ nghĩa; kiểm thử khả năng mở rộng với nhật ký "
            "tới một triệu dòng.")

# --- 3.2.1.1 parser
replace_par("Không phải mọi dòng đều đọc được.",
            f"Không phải mọi dòng đều đọc được. Bộ đọc yêu cầu phiên bản giao thức dạng HTTP/x.y và mã trạng thái gồm "
            f"đúng ba chữ số; URI được phép chứa dấu cách và dấu nháy kép chưa mã hóa, vì công cụ quét thường gửi "
            f"payload ở dạng này và máy chủ web ghi nguyên văn vào nhật ký. Phiên bản đầu của bộ đọc dừng URI ở dấu "
            f"cách hoặc dấu nháy kép đầu tiên và đã loại 13 dòng của hai tệp đầu vào; cả 13 dòng đều mang payload tấn "
            f"công như chuỗi UNION SELECT chứa dấu cách hay payload XSS chứa dấu nháy kép, tức kẻ tấn công có thể lợi "
            f"dụng để né phát hiện. Lỗi này lộ ra rõ khi đánh giá trên bộ dữ liệu chuẩn ở chương 4 và đã được sửa, kèm "
            f"hai ca kiểm thử mới. Với bộ đọc hiện tại, hệ thống đọc được {lab_a['parsed'] + lab_t['parsed']} trên tổng "
            f"số {lab_a['lines'] + lab_t['lines']} dòng; {len(lab_a['unparsed']) + len(lab_t['unparsed'])} dòng còn lại "
            f"là yêu cầu không hoàn tất, ghi phiên bản giao thức HTTP/- và mã trạng thái '-'. Những dòng này không đi "
            f"qua tầng phát hiện; hướng khắc phục là chuyển các dòng không đọc được thành cảnh báo riêng thay vì loại bỏ.")

# --- 3.2.1.3 CSIC 2010 (new H4 after the WebAttack distribution discussion)
anchor = find("Từ bảng trên, lớp bình thường chiếm 10.000 bản ghi")._p
insert_after(anchor, [
    clone_para(T["h4"], "Bộ dữ liệu HTTP DATASET CSIC 2010"),
    clone_para(T["p"], f"Để đánh giá hệ thống trên dữ liệu của một ứng dụng khác, đồ án bổ sung bộ HTTP DATASET CSIC "
               f"2010 [34] của Viện An ninh Thông tin thuộc Hội đồng Nghiên cứu Quốc gia Tây Ban Nha. Bộ dữ liệu gồm "
               f"các yêu cầu HTTP được sinh tự động tới một ứng dụng thương mại điện tử: "
               f"{n(PC['parsed_per_file']['normalTrafficTraining.txt'])} yêu cầu bình thường dành cho huấn luyện, "
               f"{n(PC['parsed_per_file']['normalTrafficTest.txt'])} yêu cầu bình thường dành cho kiểm tra và "
               f"{n(PC['parsed_per_file']['anomalousTrafficTest.txt'])} yêu cầu bất thường. Lớp bất thường gồm các tấn "
               f"công như SQL Injection, chèn CRLF, XSS, tràn bộ đệm, giả mạo tham số và truy cập tài nguyên ẩn, cùng "
               f"các yêu cầu sai quy cách không mang ý đồ tấn công. Bộ dữ liệu chỉ có nhãn bình thường hoặc bất "
               f"thường, không có loại tấn công cho từng yêu cầu, nên trên CSIC chỉ đánh giá được bài toán nhị phân "
               f"của tầng một."),
    clone_para(T["p"], f"Mỗi yêu cầu trong CSIC được lưu dưới dạng thông điệp HTTP đầy đủ gồm dòng yêu cầu, các tiêu "
               f"đề và thân. Script scripts/thesis_eval/prepare_datasets.py chuyển mỗi thông điệp thành một dòng "
               f"combined gồm phương thức, URI và User-Agent. Vì Access Log không ghi thân yêu cầu, thân của yêu cầu "
               f"POST được nối vào chuỗi truy vấn để payload không bị mất; đường dẫn và chuỗi truy vấn được lưu ở dạng "
               f"đã giải mã URL hai lần, đúng như bản ghi chuẩn hóa của hệ thống, để chuỗi nội dung lúc học và lúc "
               f"chạy trùng nhau (mục 3.2.4). Mã trạng thái và kích thước phản hồi không có trong CSIC nên được gán giá "
               f"trị cố định; hai trường này không thuộc chuỗi nội dung nên không ảnh hưởng tới mô hình. Sau khi khử "
               f"trùng lặp theo nội dung (mục 3.2.3), từ {n(PC['dedup']['input'])} yêu cầu còn "
               f"{n(PC['dedup']['unique_kept'])} chuỗi nội dung khác nhau; "
               f"{n(PC['dedup']['conflicting_label_records_dropped'])} yêu cầu bị loại vì cùng một chuỗi nội dung xuất "
               f"hiện với cả hai nhãn."),
])

# --- 3.2.3 split + dedup
wt, wv, wte = (split_counts(ws_split[k]) for k in ("train", "validation", "test"))
ct, cv, cte = (split_counts(cs_split[k]) for k in ("train", "validation", "test"))
replace_par("Bộ WebAttack-CVSSMetrics được công bố dưới dạng một tập duy nhất",
            "Bộ WebAttack-CVSSMetrics được công bố dưới dạng một tập duy nhất; việc chia thành ba tập do script của đồ án "
            "thực hiện sau bước khử trùng lặp trình bày dưới đây. Script chia phân tầng theo kiểu tấn công: các bản ghi "
            "được nhóm theo attack_type, xáo trộn trong từng nhóm bằng bộ sinh số ngẫu nhiên với hạt giống 42, rồi lấy "
            "70% đầu cho tập huấn luyện, 15% tiếp theo cho tập kiểm định và phần còn lại cho tập kiểm tra. Cách chia "
            "phân tầng bảo đảm ba tập có cùng tỷ lệ giữa các kiểu tấn công, kể cả những nhóm ít mẫu; hạt giống cố định "
            "giúp tái lập đúng cách chia ở mọi lần chạy. Bộ CSIC 2010 được chia theo cùng cách với nhãn nhị phân. Bảng "
            "15 trình bày số liệu phân chia của hai bộ dữ liệu.")
dd = PW["dedup"]
replace_par("Cần lưu ý rằng phép chia ngẫu nhiên theo bản ghi",
            f"Phép chia ngẫu nhiên theo bản ghi không tự loại bỏ được các mẫu trùng lặp sẵn có trong bộ dữ liệu nguồn. "
            f"Kiểm tra trên cách chia ban đầu, gồm 12.989, 2.781 và 2.790 bản ghi, cho thấy "
            f"{n(PW['old_split_leakage']['test_in_train'])} trên {n(PW['old_split_leakage']['test_records'])} mẫu của "
            f"tập kiểm tra (khoảng 48%) có chuỗi nội dung trùng hoàn toàn với ít nhất một mẫu của tập huấn luyện, tập "
            f"trung ở lớp tấn công: toàn bộ 98 mẫu XSS, 448 trên 464 mẫu LFI và 307 trên 317 mẫu SSTI. Khi đó chỉ số đo "
            f"trên tập kiểm tra phản ánh khả năng nhận lại mẫu đã biết hơn là khả năng tổng quát hóa sang payload mới — "
            f"một dạng rò rỉ dữ liệu [35]. Vì vậy, trước khi chia, đồ án khử trùng lặp theo chuỗi nội dung: các bản ghi "
            f"có cùng chuỗi nội dung được gộp làm một, và nếu cùng một chuỗi xuất hiện với cả hai nhãn thì các bản ghi "
            f"đó bị loại vì bộ phân loại chỉ dựa trên nội dung không thể phân biệt chúng. Từ {n(dd['input'])} bản ghi "
            f"tách được đủ phương thức, đường dẫn và mã trạng thái, bước này giữ lại {n(dd['unique_kept'])} chuỗi nội "
            f"dung khác nhau, loại {n(dd['duplicates_removed'])} bản ghi trùng và "
            f"{dd['conflicting_label_records_dropped']} bản ghi mâu thuẫn nhãn. Sau khi chia, không còn mẫu nào của tập "
            f"kiểm tra trùng nội dung với tập huấn luyện ở cả hai bộ dữ liệu. Bộ CSIC 2010 (mục 3.2.1.3) được xử lý "
            f"theo cùng quy trình.")
set_text(find("Kết quả chia bộ WebAttack-CVSSMetrics thành ba tập", "CTDT-Bang"),
         "Kết quả chia hai bộ dữ liệu thành ba tập sau khi khử trùng lặp")
split_rows = []
for ds_lab, parts in (("WebAttack-CVSSMetrics", (("Huấn luyện", wt), ("Kiểm định", wv), ("Kiểm tra", wte))),
                      ("CSIC 2010", (("Huấn luyện", ct), ("Kiểm định", cv), ("Kiểm tra", cte)))):
    tot = [sum(x[1][i] for x in parts) for i in range(3)]
    for lab, (a, b, c) in parts + (("Tổng", tuple(tot)),):
        split_rows.append([ds_lab, lab, n(a), n(b), n(c), pc(c / a)])
new_split = make_table(["Bộ dữ liệu", "Tập", "Số bản ghi", "Bình thường", "Tấn công", "Tỷ lệ tấn công"],
                       split_rows, [2667, 1500, 1300, 1400, 1300, 1300], ["left", "left"] + ["center"] * 4,
                       bold_rows=(3, 7))
old = TABLES[17]._tbl
old.addprevious(new_split)
old.getparent().remove(old)
p579 = find("Ngoài ba tập trên, đồ án dùng tệp data/webattack_cvss/cache_stress.jsonl")
set_text(p579, p579.text.replace("được sinh từ tập kiểm tra bằng", "được sinh từ tập kiểm tra của cách chia ban đầu bằng")
         .replace("toàn bộ 141 dòng hợp lệ của hai tệp", f"toàn bộ {lab_a['parsed'] + lab_t['parsed']} dòng đọc được của "
                  f"hai tệp"))
replace_par("Tóm lại, dữ liệu của đồ án gồm hai lớp bổ sung cho nhau.",
            f"Tóm lại, dữ liệu của đồ án gồm hai lớp bổ sung cho nhau. Lớp học gồm hai bộ dữ liệu công khai có nhãn ở "
            f"định dạng combined: WebAttack-CVSSMetrics với {n(dd['unique_kept'])} bản ghi và CSIC 2010 với "
            f"{n(PC['dedup']['unique_kept'])} bản ghi sau khử trùng lặp, mỗi bộ được chia phân tầng thành tập huấn "
            f"luyện, kiểm định và kiểm tra không trùng nội dung; kèm theo tệp cache_stress.jsonl gồm 1.162 mẫu để đánh "
            f"giá bộ nhớ đệm ngữ nghĩa. Lớp vận hành là hai tệp nhật ký trong thư mục input/ với "
            f"{lab_a['parsed'] + lab_t['parsed']} dòng đọc được trên tổng số {lab_a['lines'] + lab_t['lines']} dòng, "
            f"dùng để chạy toàn bộ quy trình trên đúng định dạng người vận hành cung cấp và không tham gia ước lượng mô "
            f"hình. Chuỗi nội dung của mọi nguồn được xây dựng từ cùng một hàm với cùng cách giải mã URL, bảo đảm mô "
            f"hình học trên dữ liệu có nhãn có thể áp dụng trực tiếp lên nhật ký thực tế.")

# --- 3.3.2 training / threshold
replace_par("Hai lối vào cùng gọi một hàm huấn luyện",
            f"Hai lối vào cùng gọi một hàm huấn luyện: lệnh python -m src.detection.ml.trainer và script "
            f"scripts/train_content_webattack.py, đọc train.jsonl và validation.jsonl của một bộ dữ liệu. Mô hình triển "
            f"khai được huấn luyện bằng script scripts/thesis_eval/train_deploy_model.py: script ghép tập huấn luyện và "
            f"tập kiểm định của hai bộ WebAttack-CVSSMetrics và CSIC 2010 sau khử trùng lặp ({n(DEP['n_train'])} và "
            f"{n(DEP['n_val'])} bản ghi) rồi gọi đúng hàm huấn luyện trên với cấu hình ở Bảng 17; chỉ dữ liệu thay đổi, "
            f"đặc trưng và tham số giữ nguyên. Mô hình được ghi vào data/models/lgbm_content.pkl, kèm báo cáo kiểm định "
            f"dạng JSON gồm ngưỡng đã chọn, precision, recall, F1, số mẫu và báo cáo phân lớp đầy đủ.")
p611 = find("Ngưỡng quyết định của mô hình được chọn trên tập kiểm định")
set_text(p611, p611.text.replace("Trên bộ dữ liệu hiện tại, mốc được chọn là 0,53;",
                                 f"Với mô hình triển khai, mốc được chọn là {f(DEP['threshold'], 2)} (F1 trên hợp hai "
                                 f"tập kiểm định bằng {f(DEP['f1'])});"))
p612 = find("Cần phân biệt ngưỡng mô hình với ngưỡng cảnh báo.")
set_text(p612, p612.text.replace("Ngưỡng 0,53", f"Ngưỡng {f(DEP['threshold'], 2)}"))
assert "0,53" not in p611.text + p612.text

# --- 3.3.3.2 providers
p628 = find("Lớp gửi yêu cầu chọn nhà cung cấp theo biến môi trường LLM_PROVIDER")
set_text(p628, p628.text.replace("bốn lựa chọn", "năm lựa chọn"))
prov = TABLES[20]._tbl
rows_ = prov.findall(W("tr"))
newrow = copy.deepcopy(rows_[1])  # nvidia row: same output contract
vals = [["openai_compat"], ["Dịch vụ bất kỳ có giao diện tương thích OpenAI (thực nghiệm dùng DeepSeek)"],
        ["OPENAI_COMPAT_BASE_URL, OPENAI_COMPAT_API_KEY (bắt buộc)",
         "OPENAI_COMPAT_MODEL (mặc định deepseek-v4-flash)"],
        ["response_format json_object; chỉ thị ở vai trò system"]]
for tc, v in zip(newrow.findall(W("tc")), vals):
    cell_paras(tc, v)
rows_[-1].addnext(newrow)
p630 = find("Nhiệt độ lấy mẫu cố định ở 0,1 trên cả bốn đường gọi")
set_text(p630, p630.text.replace("trên cả bốn đường gọi", "trên cả năm đường gọi") +
         " Đường openai_compat kế thừa lớp gọi của NVIDIA, nên dùng cùng định dạng JSON ở tầng giao thức, cùng cách đặt "
         "chỉ thị ở vai trò hệ thống và cùng cách xử lý đầu ra, nhưng đọc địa chỉ dịch vụ, khóa và tên mô hình từ các "
         "biến OPENAI_COMPAT_*, còn giới hạn đầu ra đọc từ LLM_MAX_TOKENS. Nhờ đó tầng hai có thể trỏ tới bất kỳ dịch "
         "vụ tương thích OpenAI nào mà không đổi mã; thực nghiệm ở chương 4 dùng đường này với mô hình deepseek-v4-flash "
         "của DeepSeek [36], vì mô hình google/gemma-4-31b-it trên NVIDIA NIM đã ngừng cung cấp.")

# --- 3.4.3 unit tests table and DVWA run
ut = TABLES[22]._tbl.findall(W("tr"))


def set_row(tr, values):
    for tc, v in zip(tr.findall(W("tc")), values):
        if v is not None:
            bold = tc.find(".//" + W("b")) is not None
            cell_paras(tc, [v], bold=bold)


set_row(ut[1], [None, "NormalizedLog, NginxParser, ApacheParser, Normalizer: giải mã URL một và hai lần, chuẩn hóa "
                      "phương thức, từ chối mã trạng thái sai, dòng sai định dạng, URI chứa dấu cách và dấu nháy kép "
                      "chưa mã hóa, trường Referer và kích thước rỗng, tự nhận diện nguồn, tỷ lệ đọc thành công trên tệp "
                      "mẫu", "33", "28 đạt, 5 bỏ qua"])
set_row(ut[3], [None, "SemanticCache: bộ đệm rỗng, lưu và trúng, yêu cầu tương tự và khác biệt, tỷ lệ trúng, kích "
                      "thước, xóa; từ chối tái sử dụng giữa hai loại tấn công khác nhau; phán quyết normal chỉ được khớp "
                      "chính xác; lưu và nạp lại bộ đệm từ đĩa", "10", "10 đạt"])
set_row(ut[-1], [None, None, "82", "77 đạt, 5 bỏ qua"])

xss = [r for r in lab_a["rows"] if "<script>" in r["request"] and not r["flagged"]]
fa = [r for r in lab_a["rows"] if r["flagged"]]
replace_par("Các trường hợp trên xác nhận luồng xử lý, cơ chế bộ nhớ đệm",
            f"Các trường hợp trên xác nhận luồng xử lý, cơ chế bộ nhớ đệm, khả năng chịu lỗi và giao diện lập trình hoạt "
            f"động đúng thiết kế. Bên cạnh đó, tầng một với mô hình triển khai được chạy trực tiếp trên hai tệp nhật ký "
            f"của môi trường thử nghiệm để quan sát quyết định gắn cờ. Trên {lab_a['parsed']} dòng của access.log, chỉ "
            f"{lab_a['flagged']} dòng bị gắn cờ ({fa[0]['request'] if fa else '–'}, không khớp luật, điểm nội dung "
            f"{f(fa[0]['content'], 2) if fa else '–'}); các thao tác bình thường như đăng nhập, khởi tạo cơ sở dữ liệu "
            f"và đổi mức bảo mật không bị gắn cờ. Tuy nhiên, {len(xss)} dòng Reflected XSS với payload "
            f"<script>alert('XSS_TEST')</script> và <script>alert('Hello')</script> khớp luật với điểm luật "
            f"{f(xss[0]['rule'], 2) if xss else '–'} nhưng có điểm nội dung {f(xss[0]['content'], 2) if xss else '–'} "
            f"nên không bị gắn cờ. Trên {lab_t['parsed']} dòng đọc được của test.log, {lab_t['flagged']} dòng bị gắn "
            f"cờ, trong đó {lab_t['flagged_with_rule']} dòng khớp luật; {lab_t['flagged_without_rule']} dòng không "
            f"khớp luật gồm ba yêu cầu có URI tuyệt đối hướng tới máy khác, dấu hiệu dò SSRF hoặc proxy mở, và một yêu "
            f"cầu lưu thông tin khách hàng của website thương mại điện tử. Ngược lại, {lab_t['rule_hit_not_flagged']} "
            f"dòng khớp luật nhưng không bị gắn cờ do điểm nội dung thấp, trong đó có đường dẫn chứa cú pháp mẫu khớp "
            f"luật SSTI.")
replace_par("Nguyên nhân chính nằm ở dữ liệu huấn luyện.",
            f"So với mô hình trước đây chỉ học từ WebAttack-CVSSMetrics — vốn gắn cờ nhầm 24 thao tác bình thường trên "
            f"DVWA vì lớp bình thường của tập huấn luyện gần như không có đường dẫn .php — mô hình triển khai học thêm "
            f"lưu lượng bình thường của CSIC 2010 nên giảm mạnh cảnh báo giả trên DVWA. Ngược lại, sau khử trùng lặp, "
            f"tập huấn luyện chỉ còn {ws_split['train']['attack_type'].get('xss', 0)} mẫu được gán nhãn XSS của "
            f"WebAttack-CVSSMetrics, điều có thể giải thích điểm nội dung rất thấp của payload XSS đơn giản; với trọng "
            f"số 0,3 của điểm luật như đã phân tích ở mục 3.3.2.5, luật khớp không đủ để tự gắn cờ. Vì hai tệp nhật ký "
            f"không được gán nhãn, các con số trên chỉ có ý nghĩa định tính; chúng cho thấy chất lượng tầng một phụ "
            f"thuộc vào độ phủ của dữ liệu huấn luyện đối với từng loại tấn công và vào cách kết hợp điểm luật, vấn đề "
            f"được đánh giá định lượng ở chương 4.")

# --- 3.4.4 limitations
replace_par("Bộ đọc nhật ký loại bỏ các dòng có URI chứa dấu cách hoặc dấu nháy kép chưa mã hóa, hoặc có phiên bản",
            "Bộ đọc nhật ký loại bỏ các dòng có phiên bản giao thức hoặc mã trạng thái không hợp lệ, chẳng hạn yêu cầu "
            "không hoàn tất ghi HTTP/- và mã '-'; trên dữ liệu đầu vào còn hai dòng như vậy và cả hai mang payload tấn "
            "công (mục 3.2.1.1).", "CTDT-Bullet1")
replace_par("Gần một nửa số mẫu của tập kiểm tra có chuỗi nội dung trùng với tập huấn luyện, nên chỉ số đo",
            "Mô hình nội dung phụ thuộc mạnh vào phân bố lưu lượng của ứng dụng dùng để huấn luyện: khi huấn luyện trên "
            "một bộ dữ liệu và kiểm tra trên bộ còn lại, F1 của tầng một giảm mạnh (mục <<sec:cross>>), nên cần huấn "
            "luyện lại với lưu lượng của ứng dụng cần bảo vệ trước khi triển khai.", "CTDT-Bullet1")
replace_par("Tầng một gắn cờ nhầm phần lớn thao tác bình thường trên DVWA",
            "Điểm luật chỉ có trọng số 0,3 trong bước kết hợp nên một luật khớp không thể tự gắn cờ khi điểm nội dung "
            "thấp; trên nhật ký DVWA, hai payload XSS khớp luật vẫn bị bỏ sót (mục 3.4.3), và ở đánh giá chéo, tập luật "
            "không bù được cho mô hình khi gặp lưu lượng lạ (mục <<sec:cross>>).", "CTDT-Bullet1")

# --- Chapter 4 body: replace the empty paragraph after the chapter heading
h1 = find("THỰC NGHIỆM VÀ ĐÁNH GIÁ", "CTDT-H1")._p
empty = h1.getnext()
assert empty.tag == W("p") and not "".join(empty.itertext()).strip()
els = []
for item in SPEC:
    kind = item[0]
    if kind in ("h2", "h3"):
        els.append(clone_para(T[kind], item[1]))
    elif kind == "p":
        els.append(clone_para(T["p"], R(item[1])))
    elif kind == "b1":
        els.append(clone_para(T["b1"], R(item[1]), item[2]))
    elif kind == "tab":
        _, key, caption, header, rows, widths, aligns, bold_rows = item
        els.append(clone_para(T["cap"], caption))
        els.append(make_table(header, rows, widths, aligns, bold_rows))
        els.append(clone_para(T["p"], ""))  # spacing paragraph after the table, as in chapter 3
insert_after(h1, els)
empty.getparent().remove(empty)

# --- Kết luận
replace_par("Chuẩn bị bộ dữ liệu huấn luyện từ WebAttack-CVSSMetrics",
            "Chuẩn bị dữ liệu từ hai bộ dữ liệu công khai WebAttack-CVSSMetrics và HTTP DATASET CSIC 2010: chuyển về "
            "định dạng combined, khử trùng lặp theo chuỗi nội dung để loại bỏ rò rỉ giữa tập huấn luyện và tập kiểm tra, "
            "chia phân tầng 70/15/15; huấn luyện mô hình LightGBM và chọn ngưỡng quyết định trên tập kiểm định.")
p692 = find("[Bổ sung các kết quả thực nghiệm chính của Chương 4")
set_text(p692, "Đánh giá hệ thống bằng thực nghiệm trên hai bộ dữ liệu chuẩn với các độ đo Precision, Recall, F1, tỷ lệ "
               "dương tính giả và PR-AUC; so sánh với từng thành phần riêng lẻ, bốn bộ phân loại học máy, mô hình ngôn "
               "ngữ lớn dùng đơn lẻ và ModSecurity với OWASP CRS; kiểm thử khả năng mở rộng tới một triệu dòng nhật ký. "
               "Các kết quả chính gồm:")
insert_after(p692._p, [clone_para(T["b2"], R(t)) for t in (
    f"Hệ thống triển khai đạt F1 {f(dw['f1'])} trên WebAttack-CVSSMetrics và {f(dc['f1'])} trên CSIC 2010, với tỷ lệ "
    f"dương tính giả {f(dw['fpr'])} và {f(dc['fpr'])}; chỉ dùng luật đạt {f(wa['rules']['f1'])} và "
    f"{f(cs['rules']['f1'])}, ModSecurity với OWASP CRS đạt tốt nhất {f(max(m1w['f1'], m2w['f1']))} và "
    f"{f(max(m1c['f1'], m2c['f1']))}. Trên CSIC 2010, kết hợp luật với LightGBM giảm khoảng một nửa cảnh báo giả so với "
    f"LightGBM đơn lẻ ở cùng mức F1.",
    f"Mô hình ngôn ngữ lớn dùng đơn lẻ đạt F1 {f(lw['llm_only']['f1'])} trên WebAttack-CVSSMetrics nhưng chỉ "
    f"{f(lc['llm_only']['f1'])} trên CSIC 2010 và phải gọi cho mọi dòng; ở tầng hai, mô hình gọi đúng loại tấn công "
    f"cho {pc(s2w['attack_type_accuracy'], 0)} số dòng bị gắn cờ của WebAttack-CVSSMetrics.",
    f"Bộ nhớ đệm với chính sách xét loại tấn công không tái sử dụng sai lần nào ở tỷ lệ trúng đệm {pc(cat['hit_rate'])}, "
    f"so với {pc(cst['false_reuse_rate'])} tái sử dụng sai của chính sách ngưỡng cố định.",
    f"Tầng một xử lý khoảng {n(best['throughput_lines_per_s'])} dòng mỗi giây trên một máy tính xách tay; khoảng "
    f"{pc(rb['llm_call_rate'], 0)} số dòng phải chuyển lên tầng hai và lớp đệm khớp chính xác giảm "
    f"{pc(1 - rb['llm_calls_exact_cache'] / rb['llm_calls_no_cache'], 0)} số lời gọi với một triệu dòng.")])
replace_par("Lưu lượng bình thường trong tập huấn luyện thiếu đa dạng, khiến tầng một gắn cờ nhầm",
            "Điểm luật chỉ có trọng số 0,3 trong bước kết hợp nên một luật khớp không thể tự sinh cảnh báo khi mô hình "
            "cho điểm thấp; trên nhật ký DVWA, các payload XSS khớp luật vẫn bị bỏ sót.")
replace_par("Bộ đọc nhật ký loại bỏ các dòng có URI chứa dấu cách hoặc dấu nháy kép chưa mã hóa; trên dữ liệu thử nghiệm",
            f"Mô hình nội dung phụ thuộc mạnh vào lưu lượng của ứng dụng dùng để huấn luyện: khi huấn luyện trên một bộ "
            f"dữ liệu và kiểm tra trên bộ còn lại, F1 của LightGBM chỉ còn {f(c1['lightgbm']['f1'])} và "
            f"{f(c2['lightgbm']['f1'])}.")
replace_par("Gần một nửa số mẫu của tập kiểm tra có chuỗi nội dung trùng với tập huấn luyện, nên các chỉ số",
            "Thực nghiệm dùng hai bộ dữ liệu ở mức yêu cầu HTTP, trong đó CSIC 2010 là lưu lượng sinh tự động và "
            "WebAttack-CVSSMetrics còn ít mẫu XSS, SSRF sau khử trùng lặp; tầng hai được đánh giá trên mẫu vài trăm dòng "
            "mỗi bộ do giới hạn tốc độ gọi của dịch vụ mô hình ngôn ngữ lớn.")
p702 = find("Khử trùng lặp dữ liệu trước khi chia tập, bổ sung lưu lượng bình thường")
set_text(p702, "Bổ sung lưu lượng bình thường từ nhiều ứng dụng khác nhau và gán nhãn nhật ký của môi trường thử nghiệm; "
               "cho phép các luật có độ tin cậy cao tự sinh cảnh báo hoặc học trọng số kết hợp từ dữ liệu thay vì cố "
               "định; thống nhất tập loại tấn công giữa các thành phần.")
insert_after(p702._p, [clone_para(T["b2"], "Đánh giá thêm trên lưu lượng HTTP tái tạo từ tệp bắt gói của các bộ dữ liệu "
                                            "như CIC-IDS2017 và trên nhật ký thực của tổ chức; xử lý tầng hai bất đồng bộ "
                                            "để theo kịp khối lượng nhật ký lớn.")])

# --- References [34]..[38]
REFS = [
    "C. T. Giménez, A. P. Villegas, G. Á. Marañón, “HTTP DATASET CSIC 2010”, Information Security Institute of CSIC "
    "(Spanish National Research Council), 2010; bản lưu tại 4TU.ResearchData, https://data.4tu.nl/, truy cập tháng "
    "12.2026.",
    "DeepSeek, “DeepSeek API Docs”, https://api-docs.deepseek.com/, truy cập tháng 12.2026.",
    "OWASP CRS Project, “ModSecurity CRS Docker Image (owasp/modsecurity-crs)”, "
    "https://github.com/coreruleset/modsecurity-crs-docker, truy cập tháng 12.2026.",
    "S. Kaufman, S. Rosset, C. Perlich, O. Stitelman, “Leakage in Data Mining: Formulation, Detection, and Avoidance”, "
    "ACM Transactions on Knowledge Discovery from Data, vol. 6, no. 4, art. 15, 2012.",
    "T. Saito, M. Rehmsmeier, “The Precision-Recall Plot Is More Informative than the ROC Plot When Evaluating Binary "
    "Classifiers on Imbalanced Datasets”, PLOS ONE, vol. 10, no. 3, e0118432, 2015.",
    "I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion "
    "Traffic Characterization”, Proceedings of the 4th International Conference on Information Systems Security and "
    "Privacy (ICISSP), tr. 108–116, 2018.",
    "N. Moustafa, J. Slay, “UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems”, Military "
    "Communications and Information Systems Conference (MilCIS), 2015.",
]
# number in order of first citation in the body: CSIC, Kaufman, DeepSeek, CIC-IDS2017, UNSW-NB15, Saito, CRS docker
REFS = [REFS[i] for i in (0, 3, 1, 5, 6, 4, 2)]
last_ref = find("N. Reimers, I. Gurevych", "CTDT-NumerRef")._p
insert_after(last_ref, [clone_para(T["ref"], r) for r in REFS])
n_refs = sum(1 for p in doc.paragraphs if p.style.name == "CTDT-NumerRef")
assert n_refs == 40, n_refs

# --- Abbreviations
abbr = TABLES[2]._tbl
arows = abbr.findall(W("tr"))


def add_abbr(after_code, vals):
    tr = next(r for r in arows if "".join(t.text or "" for t in r.findall(W("tc"))[0].iter(W("t"))).strip() == after_code)
    new = copy.deepcopy(tr)
    for tc, v in zip(new.findall(W("tc")), vals):
        cell_paras(tc, [v], bold=tc.find(".//" + W("b")) is not None)
    tr.addnext(new)


add_abbr("DVWA", ["FPR", "False Positive Rate", "Tỷ lệ dương tính giả"])
add_abbr("OWASP", ["PR-AUC", "Area Under the Precision–Recall Curve", "Diện tích dưới đường cong Precision–Recall"])

doc.save(OUT)
print("saved", OUT)
print("chapter 4 numbering:", {k: v for k, v in nums.items()})

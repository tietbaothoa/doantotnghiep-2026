# Kết quả thực nghiệm (tự sinh bởi scripts/thesis_eval/make_results.py)

- chYassine/WebAttack-CVSSMetrics: {"input": 18508, "unique_kept": 10693, "duplicates_removed": 7776, "conflicting_label_records_dropped": 39}
- HTTP DATASET CSIC 2010: {"input": 97065, "unique_kept": 18126, "duplicates_removed": 66680, "conflicting_label_records_dropped": 12259}

### Kết quả phát hiện trên tập kiểm tra WebAttack-CVSSMetrics (huấn luyện 7486, kiểm định 1605, kiểm tra 1602)

| Phương pháp | Precision | Recall | F1 | FPR | PR-AUC | ms/dòng |
|---|---:|---:|---:|---:|---:|---:|
| Chỉ luật | 0,8720 | 0,9575 | 0,9128 | 0,0332 | 0,8969 | 1,058 |
| Logistic Regression | 1,0000 | 0,9641 | 0,9817 | 0,0000 | 0,9934 | 0,183 |
| Linear SVM | 1,0000 | 0,9706 | 0,9851 | 0,0000 | 0,9940 | 0,182 |
| Random Forest | 0,9934 | 0,9771 | 0,9852 | 0,0015 | 0,9945 | 0,214 |
| LightGBM | 0,9934 | 0,9771 | 0,9852 | 0,0015 | 0,9919 | 0,184 |
| Luật + LightGBM (điểm kết hợp) | 0,9901 | 0,9771 | 0,9836 | 0,0023 | 0,9916 | 1,242 |

Recall theo loại tấn công (WebAttack):

| Phương pháp | file_upload | lfi | sqli | ssrf | ssti | xss |
|---|---:|---:|---:|---:|---:|---:|
| Chỉ luật | 1,0000 | 1,0000 | 1,0000 | 0,1250 | 0,9221 | 1,0000 |
| Logistic Regression | 0,9333 | 0,9643 | 1,0000 | 0,8750 | 0,8961 | 1,0000 |
| Linear SVM | 0,9333 | 0,9643 | 1,0000 | 0,8750 | 0,9221 | 1,0000 |
| Random Forest | 0,9333 | 1,0000 | 1,0000 | 1,0000 | 0,9221 | 1,0000 |
| LightGBM | 0,9333 | 1,0000 | 1,0000 | 1,0000 | 0,9221 | 1,0000 |
| Luật + LightGBM (điểm kết hợp) | 0,9333 | 1,0000 | 1,0000 | 1,0000 | 0,9221 | 1,0000 |

### Kết quả phát hiện trên tập kiểm tra CSIC 2010 (huấn luyện 12688, kiểm định 2719, kiểm tra 2719)

| Phương pháp | Precision | Recall | F1 | FPR | PR-AUC | ms/dòng |
|---|---:|---:|---:|---:|---:|---:|
| Chỉ luật | 0,7023 | 0,3668 | 0,4819 | 0,1478 | 0,6019 | 1,754 |
| Logistic Regression | 0,9295 | 0,8551 | 0,8907 | 0,0617 | 0,9624 | 0,346 |
| Linear SVM | 0,9201 | 0,8868 | 0,9032 | 0,0732 | 0,9696 | 0,345 |
| Random Forest | 0,9323 | 0,8725 | 0,9014 | 0,0603 | 0,9626 | 0,408 |
| LightGBM | 0,9785 | 0,8596 | 0,9152 | 0,0179 | 0,9696 | 0,348 |
| Luật + LightGBM (điểm kết hợp) | 0,9886 | 0,8528 | 0,9157 | 0,0093 | 0,9754 | 2,101 |

### Đánh giá chéo bộ dữ liệu (F1)

| Huấn luyện → Kiểm tra | Chỉ luật | LightGBM | Luật + LightGBM |
|---|---:|---:|---:|
| WebAttack-CVSSMetrics → CSIC 2010 | 0,4819 | 0,0769 | 0,0825 |
| CSIC 2010 → WebAttack-CVSSMetrics | 0,9128 | 0,3213 | 0,3214 |

### So sánh với ModSecurity v3 + OWASP CRS (phát lại tập kiểm tra qua WAF)

| Bộ dữ liệu | Cấu hình | Precision | Recall | F1 | FPR | Yêu cầu/s |
|---|---|---:|---:|---:|---:|---:|
| WebAttack-CVSSMetrics | CRS paranoia level 1 | 0,9964 | 0,8954 | 0,9432 | 0,0008 | 307,2 |
| CSIC 2010 | CRS paranoia level 1 | 0,7236 | 0,4287 | 0,5384 | 0,1557 | 289,7 |
| WebAttack-CVSSMetrics | CRS paranoia level 2 | 0,8864 | 0,9183 | 0,9021 | 0,0278 | 284,3 |
| CSIC 2010 | CRS paranoia level 2 | 0,6939 | 0,4875 | 0,5727 | 0,2044 | 247,2 |

### LLM zero-shot đơn lẻ so với tầng một của hệ thống (mẫu phân tầng, mô hình deepseek-v4-flash)

| Bộ dữ liệu | n | Cấu hình | Precision | Recall | F1 | FPR | Tỷ lệ dòng gọi LLM |
|---|---:|---|---:|---:|---:|---:|---:|
| WebAttack-CVSSMetrics | 200 | Chỉ LLM (gửi mọi dòng) | 1,0000 | 0,9600 | 0,9796 | 0,0000 | 1,0000 |
| WebAttack-CVSSMetrics | 200 | Hệ thống: luật + LightGBM, LLM chỉ cho dòng bị gắn cờ | 1,0000 | 0,9700 | 0,9848 | 0,0000 | 0,1885 |
| CSIC 2010 | 200 | Chỉ LLM (gửi mọi dòng) | 1,0000 | 0,2100 | 0,3471 | 0,0000 | 1,0000 |
| CSIC 2010 | 200 | Hệ thống: luật + LightGBM, LLM chỉ cho dòng bị gắn cờ | 1,0000 | 0,8700 | 0,9305 | 0,0000 | 0,4204 |

### Tầng hai: LLM phân tích các dòng bị tầng một gắn cờ (luồng xử lý hiện tại)

| Bộ dữ liệu | Dòng gắn cờ / tập kiểm tra | Mẫu gửi LLM | LLM đồng ý nhãn thật | Cảnh báo giả trong mẫu | LLM nhận là bình thường | Đúng loại tấn công | Trễ P50 (ms) | P95 (ms) | Token vào/lần | Token ra/lần |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| WebAttack-CVSSMetrics | 302/1602 | 150 | 0,9867 | 0 | 0 | 0,6533 (n=150) | 3825 | 65261 | 649.2 | 157.0 |
| CSIC 2010 | 1143/2719 | 150 | 0,3733 | 2 | 2 | – (n=0) | 4134 | 66630 | 598.0 | 142.4 |

### Kiểm thử quy mô tầng một (tỷ lệ tấn công 1%, CPU 14 luồng)

| Số dòng | Tiến trình | Thông lượng (dòng/s) | Trễ P50 (ms) | P95 (ms) | P99 (ms) | RAM/tiến trình (MB) |
|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 1 | 184,7 | 4,69 | 10,80 | 17,79 | 194 |
| 10,000 | 4 | 454,7 | 3,42 | 7,70 | 17,79 | 187 |
| 10,000 | 8 | 447,8 | 3,63 | 8,31 | 16,27 | 187 |
| 10,000 | 12 | 426,3 | 3,67 | 8,70 | 16,52 | 187 |
| 100,000 | 1 | 224,0 | 3,44 | 9,38 | 16,13 | 205 |
| 100,000 | 4 | 783,1 | 4,51 | 10,32 | 15,86 | 196 |
| 100,000 | 8 | 999,5 | 5,92 | 13,23 | 19,48 | 195 |
| 100,000 | 12 | 1106,0 | 7,54 | 17,09 | 35,02 | 195 |
| 1,000,000 | 4 | 754,3 | 4,35 | 10,14 | 17,80 | 205 |
| 1,000,000 | 8 | 1008,0 | 6,66 | 14,46 | 30,03 | 205 |
| 1,000,000 | 12 | 1171,8 | 8,21 | 18,65 | 40,62 | 205 |

| Số dòng | Dòng gắn cờ (gọi LLM, không đệm) | Sau lớp đệm khớp chính xác | Tỷ lệ gọi LLM | Dòng không phân tích được |
|---:|---:|---:|---:|---:|
| 10,000 | 182 | 162 | 0,0182 | 0 |
| 100,000 | 1,747 | 1,038 | 0,0175 | 0 |
| 1,000,000 | 17,012 | 6,053 | 0,0170 | 1 |

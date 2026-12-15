# Tổng quan nghiên cứu và phương pháp luận (bản làm việc)

## 1. Bài này nghiên cứu cái gì

**Bối cảnh.** Mọi blockchain hiện nay đều dựa trên các thuật toán chữ ký và trao đổi khóa trên đường cong elliptic: ECDSA-secp256k1, Ed25519, BLS12-381, ECIES. Máy tính lượng tử đủ lớn chạy thuật toán Shor sẽ phá được toàn bộ các thuật toán này. Năm 2024, NIST đã chuẩn hóa các thuật toán hậu lượng tử ML-DSA (FIPS 204) và SLH-DSA (FIPS 205); Falcon (FN-DSA) đang chờ chuẩn hóa. Muốn an toàn trước máy tính lượng tử, mỗi blockchain sẽ phải thay thuật toán trong phần mềm client, tức chương trình mà mọi node chạy, như go-ethereum, Bitcoin Core hay Lighthouse.

**Vấn đề.** Việc đổi thuật toán trong client khó vì ba lý do:
- Thuật toán thường được gọi thẳng ở nhiều nơi trong mã. Kiểu dữ liệu của khóa và chữ ký lan khắp các module.
- Có thay đổi buộc cả mạng phải đồng thuận bằng hard fork (chữ ký giao dịch, hash của state). Có thay đổi chỉ cần các peer thương lượng (handshake P2P). Có thay đổi chỉ là việc cục bộ (keystore).
- Chữ ký hậu lượng tử lớn gấp khoảng 10 đến 120 lần ECDSA, nên kích thước block, băng thông và thông lượng đều bị ảnh hưởng.

Khả năng một hệ thống đổi thuật toán mật mã mà không phải viết lại phần lớn mã gọi là crypto-agility. NIST CSWP 39 và RFC 7696 đã định nghĩa khái niệm này. Tuy vậy, hiện chưa có nghiên cứu thực nghiệm nào đo mức crypto-agility của các blockchain client thật.

**Câu hỏi chính.** Các blockchain client đang chạy thật sẵn sàng đến mức nào cho việc chuyển sang mật mã hậu lượng tử, và việc chuyển đổi đó tốn bao nhiêu?

**Cách làm.** Gồm 5 bước, đúng như Fig. 1:
1. Chọn 14 client thuộc 8 hệ sinh thái (15 repo, 5 ngôn ngữ) và ghim mỗi client vào một bản phát hành.
2. Phân tích tĩnh để tìm mọi chỗ gọi crypto (inventory) và gán mỗi chỗ vào một trong 6 vai trò: giao dịch, đồng thuận, P2P, hash và state, VM precompile, keystore.
3. Chấm mức agility L0–L4 cho từng chỗ gọi dựa trên 5 thuộc tính của đường gọi: lộ kiểu dữ liệu, có dispatch, chọn thuật toán lúc chạy, có định danh thuật toán trên dây, có wrapper. Sau đó tổng hợp thành điểm A(c, r).
4. Đào lịch sử git và PR tìm các lần đổi thuật toán đã thật sự xảy ra (Taproot/Schnorr, precompile BLS12-381, precompile P-256, các lần đổi thư viện BLS hay secp256k1…). Với mỗi lần đổi, đo công sức bỏ ra và số lỗi phát sinh sau đó.
5. Dùng các lần đổi trong quá khứ để hiệu chỉnh một mô hình dự đoán công sức chuyển sang hậu lượng tử, rồi ước tính chi phí tài nguyên (kích thước giao dịch và block, thông lượng, thời gian verify).

**Đóng góp.** Có ba đóng góp:
- Một mô hình hình thức cho crypto-agility của blockchain client: đồ thị phụ thuộc crypto, các mức agility và điểm agility.
- Một khảo sát thực nghiệm trên 8 hệ sinh thái, kèm bộ dữ liệu các lần đổi thuật toán có thật.
- Một ước tính chi phí chuyển sang hậu lượng tử theo từng client và từng vai trò.

**Ai cần kết quả này.**
- Người bảo trì client: biết module nào cần tái cấu trúc trước.
- Người viết EIP/BIP: biết vai trò nào nên chuyển trước, vì chỉ cần thương lượng giữa các peer và không cần fork.
- Cộng đồng SE: có thêm một trường hợp thực nghiệm về migration thư viện ở quy mô lớn, trong miền phần mềm đòi hỏi độ tin cậy cao.

## 2. Reviewer (người hay AI) sẽ chấm gì

Bài EASE là bài SE thực nghiệm. Thang chấm thường gồm:
- tính mới và tầm quan trọng;
- độ chặt của phương pháp, gồm tính đúng của công cụ, tính đúng của khái niệm được đo, và thống kê;
- độ tin cậy của kết quả;
- khả năng tái lập;
- phần Threats;
- cách trình bày.

Muốn đạt trên 85 điểm, bài phải trả lời trước được mọi câu hỏi "làm sao biết con số này đúng". Bảng dưới liệt kê các điểm yếu reviewer chắc chắn sẽ hỏi và cách thực nghiệm phải chặn trước từng điểm.

| # | Reviewer sẽ hỏi | Cách chặn (đưa vào thực nghiệm) |
|---|---|---|
| W1 | Công cụ tìm chỗ gọi crypto có đúng không? | **Tạo ground truth bằng tay.** Lấy mẫu phân tầng khoảng 400 chỗ gọi (theo client, ngôn ngữ, thuật toán) cùng khoảng 200 file ngẫu nhiên để tìm các chỗ công cụ bỏ sót. Hai người gán nhãn độc lập, báo Cohen κ, rồi báo precision và recall của công cụ theo từng ngôn ngữ. |
| W2 | Có đúng là cần call graph không, hay grep cũng đủ? | **So với baseline.** Dùng hai baseline: (a) grep theo import và tên hàm, (b) Semgrep với bộ rule crypto. Báo precision, recall và F1 của CAScan so với cả hai. Riêng với Go, so thêm front-end tree-sitter với front-end VTA chính xác, để chứng minh front-end gần đúng cho Rust, Java, C# và C++ vẫn chấp nhận được. |
| W3 | Thang L0–L4 do tác giả tự đặt ra. Có ý nghĩa gì không? | **Kiểm định tính đúng của thang đo.** Thang đo có ý nghĩa nếu mức agility *trước* một lần đổi thuật toán dự đoán được công sức của lần đổi đó. Cần báo tương quan Spearman giữa A trước sự kiện và churn Δ cùng thời gian D, kèm khoảng tin cậy bootstrap. Ngoài ra chạy phân tích độ nhạy theo λ và theo cách gán trọng số giữa các mức. |
| W4 | Gán vai trò có đúng không? | Đo độ chính xác của ρ trên chính mẫu ground truth ở W1. So hai cách gán: reachability thuần và anchor gần nhất. Báo tỉ lệ chỗ gọi không gán được vai trò. |
| W5 | Có bao nhiêu lần đổi thuật toán? Quá ít thì mô hình công sức vô nghĩa. | **Mở rộng tập sự kiện lên ít nhất 60.** Ngoài các lần đổi chữ ký lớn, tính cả đổi thư viện (herumi→blst, btcec v1→v2, libsecp256k1 bump lớn), đổi hàm hash hay KDF, thêm precompile, đổi transport (BIP-324, Noise). Dùng mô hình ít biến (≤ 4), báo LOOCV, bootstrap và hiệu ứng ngẫu nhiên theo client. Kết luận chỉ ở mức "chỉ báo" kèm khoảng tin cậy. |
| W6 | Gán nhãn sự kiện (Algorithm 3) có đúng không? | Hai người gán nhãn tất cả ứng viên, báo κ. Báo precision của bộ dò tự động. Kiểm SZZ thủ công trên một mẫu commit gây lỗi. |
| W7 | Chi phí hậu lượng tử là bịa hay đo? | Kích thước khóa và chữ ký lấy theo spec. Thời gian verify đo thật trên máy (≥ 10.000 lần chạy, báo trung vị và IQR). Phân bố giao dịch lấy từ block thật (mỗi chuỗi ≥ 1.000 block, trải đều trong 30 ngày). Chạy độ nhạy với gộp chữ ký và với nén. |
| W8 | Kết quả có tổng quát được không? | Có 15 repo, 5 ngôn ngữ, 8 hệ sinh thái, cả chuỗi công khai lẫn permissioned (Fabric). Phân tích thêm theo thời gian: chạy lại inventory tại 3 bản phát hành của mỗi client trong 3 năm để xem agility tăng hay giảm. |
| W9 | Có tái lập được không? | Toàn bộ pipeline chạy bằng một lệnh trong WSL Ubuntu (hoặc Docker), tag được ghim, kèm bộ dữ liệu và nhãn tay. Gói này được đưa lên kho ẩn danh khi nộp bài. |
| W10 | Kết quả có dùng được vào việc gì không? | Mỗi RQ kết thúc bằng một hàm ý cụ thể cho người bảo trì và người viết spec, ví dụ thứ tự nên chuyển giữa các vai trò, hoặc các anti-pattern làm lộ kiểu dữ liệu. |

### Câu hỏi nghiên cứu sau khi chỉnh

- **RQ1 (Inventory):** Mật mã được dùng ở đâu và dùng như thế nào trong blockchain client? Trả lời bằng phân bố theo vai trò và thuật toán, cùng độ lan qua các module. Kèm phần kiểm chứng công cụ (W1, W2, W4).
- **RQ2 (Agility):** Các client agile đến mức nào theo từng vai trò, và những mẫu thiết kế nào cản trở việc thay thuật toán? Kèm phần kiểm định thang đo (W3).
- **RQ3 (History):** Các lần đổi thuật toán trong quá khứ tốn bao nhiêu công sức và để lại bao nhiêu lỗi? Agility trước sự kiện có giải thích được công sức không?
- **RQ4 (PQ cost):** Chuyển sang hậu lượng tử tốn bao nhiêu công sức và tài nguyên, theo từng client và từng vai trò?

## 3. Môi trường chạy

- **Mã nguồn và dữ liệu:** toàn bộ nằm trong `D:\Dev\EASE 2027 Rank A\crypto-agility\Code`. Mã được commit; `data/` (repo đã clone) và `out/` (kết quả trung gian) bị gitignore.
- **WSL Ubuntu:** có sẵn trên máy, gồm 16 luồng, khoảng 27 GB RAM và gcc. Mình dùng WSL cho:
  - phân tích Go có bật cgo, để Prysm và các binding blst được phân tích đầy đủ;
  - benchmark, vì có `taskset` để ghim core và đo ổn định hơn;
  - script tái lập chính thức (`scripts/run_all.sh`), vì reviewer chạy Linux.

  WSL đọc thẳng `/mnt/d/Dev/EASE 2027 Rank A/crypto-agility/Code`.
- **Windows:** dùng cho phần Python còn lại, khi tiện.

**Toolchain cần cài thêm trong WSL:** Go, Rust, JDK 21, .NET SDK, Python packages. Có script `scripts/setup_wsl.sh`.

## 4. Lịch làm việc đề xuất

| Tuần | Việc |
|---|---|
| 1 | Clone xong. Chạy front-end Go cho 5 client. Hoàn thiện catalog và anchors. Viết front-end tree-sitter (Rust trước). |
| 2 | Front-end Java, C#, C++. Chạy baseline grep và Semgrep. Lấy mẫu ground truth và gán nhãn hai người (W1, W2, W4). |
| 3 | Tính thuộc tính và mức agility. Đào lịch sử, gán nhãn sự kiện, SZZ (W5, W6). |
| 4 | Snapshot trước sự kiện và kiểm định thang đo (W3). Chạy mô hình công sức. Benchmark và lấy mẫu block (W7). Phân tích theo thời gian (W8). |
| 5 | Vẽ hình kết quả, điền số vào bài, viết Threats, đóng gói bộ tái lập (W9). |

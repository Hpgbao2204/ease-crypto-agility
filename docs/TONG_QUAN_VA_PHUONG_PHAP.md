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

## 2. Thực nghiệm theo từng câu hỏi nghiên cứu

Reviewer bài SE thực nghiệm chấm nặng nhất ở câu hỏi "làm sao biết con số này đúng". Vì vậy mỗi RQ đều mang theo phần kiểm chứng của chính nó.

**RQ1 (Inventory). Mật mã được dùng ở đâu và như thế nào trong blockchain client?**
- Đối tượng: 15 repo, 5 ngôn ngữ.
- Cách đo:
  - Front-end Go dùng call graph chính xác (VTA).
  - Front-end Rust, Java, C#, C++ dùng tree-sitter, có phân giải import.
  - Catalog API crypto, wrapper được phát hiện tự động.
  - Vai trò được gán theo anchor gần nhất.
- Đầu ra: số chỗ gọi theo thuật toán và vai trò, kích thước đồ thị, tỉ lệ chỗ gọi chưa gán vai trò.
- Kiểm chứng:
  - Hai người gán nhãn một mẫu phân tầng khoảng 400 chỗ gọi và khoảng 200 file ngẫu nhiên, để đo precision và recall theo từng ngôn ngữ, kèm Cohen κ.
  - So với hai baseline grep: grep theo token và grep theo lời gọi.

**RQ2 (Agility). Các client agile đến mức nào theo từng vai trò, và mẫu thiết kế nào cản trở việc thay thuật toán?**
- Cách đo:
  - 5 thuộc tính τ δ γ ι ω của từng chỗ gọi, xếp vào mức L0–L4.
  - Điểm A(c, r) với λ ∈ {0; 0,25; 0,5; 0,75; 1}.
  - Độ lan H̃(c, a) và số chỗ lộ kiểu Λ(c, a).
- Kiểm chứng: hai người gán nhãn 5 thuộc tính trên cùng mẫu của RQ1, để đo độ chính xác của bộ phân loại.
- Kiểm định thang đo: tương quan giữa mức agility trước mỗi lần đổi thuật toán với công sức thật của lần đổi đó. Phần này được trình bày chung với RQ3.

**RQ3 (History). Các lần đổi thuật toán trong quá khứ tốn bao nhiêu công sức, để lại bao nhiêu lỗi, và agility trước sự kiện có giải thích được công sức không?**
- Cách đo:
  - Tìm ứng viên trong commit message và trong file manifest phụ thuộc.
  - Gom ứng viên thành sự kiện.
  - Đo công sức D, Δ, F, P và hậu quả B_W (SZZ), R.
  - Chạy snapshot trước mỗi sự kiện.
- Kiểm chứng: hai người xác nhận từng sự kiện (cột `label`) và báo κ. Kiểm tra tay SZZ trên một mẫu.

**RQ4 (PQ cost). Chuyển sang hậu lượng tử tốn bao nhiêu công sức và tài nguyên?**
- Mô hình công sức: OLS với khoảng tin cậy bootstrap và sai số LOOCV, dự đoán Δ_PQ(c, r).
- Mô hình tài nguyên:
  - Kích thước khóa và chữ ký theo FIPS 204/205 và đặc tả Falcon.
  - Mẫu block thật của Bitcoin, Ethereum, Cosmos, Solana và Aptos.
  - Thời gian ký và verify đo bằng benchmark.
  - Kết quả ra θ(Σ), cùng việc chữ ký có còn vừa một gói tin Solana hay không.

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

| Giai đoạn | Việc |
|---|---|
| Chạy máy | `scripts/run_all.sh` chạy toàn bộ RQ1–RQ4 (xem `docs/RUN.md`). |
| Gán nhãn | Hai người gán nhãn `out/validation/sample_sites.csv`, `sample_files.csv` và cột `label` trong `out/mining/*.events.csv`. |
| Chạy lại | `STAGES="pre pq validate report"` để lấy kết quả theo nhãn, sau đó chạy `python -m cascan evaluate`. |
| Viết | Điền số vào bài, vẽ hình kết quả, viết Threats, đóng gói bộ tái lập. |

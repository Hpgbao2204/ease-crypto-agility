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
3. Chấm mức agility L0–L4 cho từng chỗ gọi dựa trên 5 thuộc tính tại chỗ gọi: lộ kiểu dữ liệu, có dispatch, chọn thuật toán lúc chạy, có định danh thuật toán trên dây, hàm được gọi thuộc về client. Sau đó tổng hợp thành điểm A(c, r).
4. Đào lịch sử git tìm các lần đổi thuật toán đã thật sự xảy ra (Taproot/Schnorr, precompile BLS12-381, precompile P-256, các lần đổi thư viện BLS hay secp256k1…). Với mỗi lần đổi, đo công sức bỏ ra và số lỗi phát sinh sau đó.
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

Định nghĩa đầy đủ nằm ở `docs/EXPERIMENT_PLAN.md`. Mỗi RQ mang theo phần kiểm chứng của chính nó.

**RQ1 (Inventory). Mật mã được dùng ở đâu và như thế nào trong blockchain client?**
- Đơn vị đếm là một lời gọi thật sự thực hiện phép toán mật mã (ký, verify, băm, mã hóa…). Hàm lấy độ dài khóa, hàm parse hay hàm kiểm tra đều không tính.
- Go dùng call graph có kiểu (VTA). Rust, Java, C#, C++ dùng tree-sitter có phân giải import, kiểu của receiver và quan hệ kế thừa.
- Vai trò của một chỗ gọi là vai trò của anchor gần nhất trong call graph.
- Kiểm chứng: đối chiếu với các lời gọi mà trình biên dịch của từng ngôn ngữ ghi lại. Công cụ được đóng băng rồi chạy một lần trên bản phát hành cuối năm 2024; precision và recall của bài lấy từ lần chạy này.

**RQ2 (Agility). Các client agile đến mức nào theo từng vai trò, và mẫu thiết kế nào cản trở việc thay thuật toán?**
- Năm thuộc tính τ δ γ ι ω đọc từ hàm gọi và hàm được gọi tại chỗ gọi đó, rồi xếp mức L0–L4.
- A(c, r) = λ(1 − h) + (1 − λ)·(mức trung bình)/4, với h là tỉ lệ chỗ gọi ở L0 hoặc L1. Công thức cũ lấy mức thấp nhất, nên chỉ một chỗ gọi lệch đã kéo cả client về 0.
- Kiểm chứng: xóa khai báo của từng thuật toán rồi để bộ kiểm tra kiểu của Go báo những hàm không còn biên dịch được. Chỗ gọi ở L0, L1 phải hỏng; từ L2 trở lên phải còn nguyên. Ngoài ra, lần lượt bỏ từng anchor và đảo từng giá trị ι để xem điểm thay đổi bao nhiêu.

**RQ3 (History). Các lần đổi thuật toán trong quá khứ tốn bao nhiêu công sức, và agility trước sự kiện có liên hệ với công sức đó không?**
- Sự kiện đặc tả: commit nêu tên BIP, EIP hoặc tương đương. Sự kiện thư viện: commit làm thay đổi tập thư viện mật mã; chỉ nâng phiên bản thì không tính.
- Δ và F chỉ đếm các file có patch nhắc đến thuật toán, thư viện hoặc đặc tả của sự kiện.
- Tương quan Spearman giữa 1 − A trước sự kiện và công sức, có kiểm soát số chỗ gọi, bootstrap theo client. Đây là bằng chứng thang đo agility có ý nghĩa, nên là kết quả trung tâm của bài.
- Kiểm chứng: sự kiện chỉ được giữ nếu bản vá đổi thư viện mật mã hoặc đổi dòng gọi phép toán mật mã. Recall đo trên các cặp (client, đặc tả mà mạng bắt buộc). Độ chính xác của SZZ đo trên các bản sửa lỗi mà chính lập trình viên ghi rõ commit gây lỗi.

**RQ4 (PQ cost). Chuyển sang hậu lượng tử tốn bao nhiêu công sức và tài nguyên?**
- Mô hình công sức chỉ được dùng để dự đoán nếu nó tốt hơn trung vị khi bỏ lần lượt từng client. Nếu không, bài chỉ báo phân bố của các sự kiện đã xảy ra.
- Mô hình tài nguyên chạy theo kịch bản của từng chain, dùng mẫu block thật của Bitcoin, Ethereum, Cosmos, Solana và thời gian verify đo bằng benchmark.

## 3. Môi trường chạy

- **Mã nguồn và dữ liệu:** toàn bộ nằm trong `D:\Dev\EASE 2027 Rank A\crypto-agility\Code`. Mã được commit; `data/` (repo đã clone) và `out/` (kết quả trung gian) bị gitignore.
- **WSL Ubuntu:** có sẵn trên máy, gồm 16 luồng, khoảng 27 GB RAM và gcc. Mình dùng WSL cho:
  - phân tích Go có bật cgo, để Prysm và các binding blst được phân tích đầy đủ;
  - benchmark, vì có `taskset` để ghim core và đo ổn định hơn;
  - script tái lập chính thức (`scripts/run_all.sh`), vì reviewer chạy Linux.

  WSL đọc thẳng `/mnt/d/Dev/EASE 2027 Rank A/crypto-agility/Code`.
- **Windows:** dùng cho phần Python còn lại, khi tiện.

**Toolchain cần cài thêm trong WSL:** Go, Rust, JDK 21, .NET SDK, Python packages. Có script `scripts/setup_wsl.sh`.

## 4. Thứ tự công việc

| Bước | Việc |
|---|---|
| Chạy máy | `scripts/run_all.sh` chạy toàn bộ RQ1–RQ4 (xem `docs/RUN.md`). |
| Kiểm chứng RQ1 | Đã chạy trên Windows, kết quả lưu ở `results/oracle/` (xem `docs/VALIDATION.md`). |
| Viết | Điền số vào bài, vẽ hình kết quả, viết Threats, đóng gói bộ tái lập. |

# Hướng dẫn cấu hình Minisign Release Signing (Tiếng Việt)

Tài liệu hướng dẫn từng bước cấu hình **Minisign Ed25519** cho pipeline phát hành GitHub Actions ([`.github/workflows/release.yml`](../.github/workflows/release.yml)) và cơ chế tự cập nhật fail-closed (`F-17.3` / `F-17.7`). Xem bản đầy đủ (gồm Apple Developer ID, Windows Authenticode, GPG, Cosign, dual-key rotation) tại [`docs/release-signing.md`](./release-signing.md).

---

## 1. Cài `minisign` và tạo cặp khóa offline

```bash
# Cài minisign (chọn đúng hệ điều hành)
brew install minisign                      # macOS
sudo pacman -S minisign                    # Arch / Omarchy
sudo apt-get install -y minisign           # Ubuntu / Debian
# Windows: winget install jedisct1.minisign  hoặc  scoop install minisign

# Tạo thư mục an toàn NGOÀI git repository
mkdir -p ~/.clustivo-signing && chmod 700 ~/.clustivo-signing

# Sinh cặp khóa Ed25519 (sẽ hỏi mật khẩu 2 lần — nhớ lưu vào password manager).
# LƯU Ý: Trên Minisign 2.x, BẮT BUỘC truyền `-E` để tạo khóa Ed25519 (`Ed` / `RW...`),
# vì mặc định Minisign 2.x sinh khóa SLH-DSA (`SL` / `U0...`) không tương thích updater & release.yml!
minisign -G -E -p ~/.clustivo-signing/clustivo-release.pub \
               -s ~/.clustivo-signing/clustivo-release.key
# (Nếu dùng Minisign 0.11 / 1.x không có cờ `-E` thì bỏ `-E`.)
```

---

## 2. Xem và lấy chính xác từng giá trị

```bash
# 1. Public key — CHỈ lấy dòng thứ 2 (bắt đầu bằng `RW...`, không khoảng trắng)
cat ~/.clustivo-signing/clustivo-release.pub
# Ví dụ:
#   untrusted comment: minisign public key A1B2C3D4E5F60718
#   RWQRs1tUvWxYz...   <-- copy ĐÚNG dòng này cho CLUSTIVO_RELEASE_MINISIGN_PUBKEY

# 2. Secret key — workflow hỗ trợ cả 2 dòng raw HOẶC base64 1 dòng
cat ~/.clustivo-signing/clustivo-release.key

# Encode base64 1 dòng (tùy chọn, tránh lỗi mất xuống dòng khi copy)
base64 -w 0 ~/.clustivo-signing/clustivo-release.key              # Linux
base64 -i ~/.clustivo-signing/clustivo-release.key | tr -d '\n'   # macOS
```

---

## 3. Set vào GitHub Repo (`era-oss/clustivo`)

### Cách A — Dùng `gh` CLI (khuyến nghị)

```bash
# 1. Secret: MINISIGN_SECRET_KEY (file private key)
gh secret set MINISIGN_SECRET_KEY -R era-oss/clustivo < ~/.clustivo-signing/clustivo-release.key

# 2. Secret: MINISIGN_PASSWORD (bỏ qua nếu tạo key không mật khẩu)
gh secret set MINISIGN_PASSWORD -R era-oss/clustivo

# 3. Variable: CLUSTIVO_RELEASE_MINISIGN_PUBKEY (CHỈ dòng 2 bắt đầu bằng RW...)
PUBKEY="$(grep -v '^untrusted comment:' ~/.clustivo-signing/clustivo-release.pub | tr -d '[:space:]')"
gh variable set CLUSTIVO_RELEASE_MINISIGN_PUBKEY -R era-oss/clustivo --body "$PUBKEY"

# 4. Variable: CLUSTIVO_SIGNING_POLICY
# - `optional`: CHỈ ký Minisign (không cần Apple Developer ID / Windows PFX / GPG)
# - `required`: BẮT BUỘC đủ cả Minisign + GPG + Apple + Windows (thiếu 1 cái sẽ fail build)
gh variable set CLUSTIVO_SIGNING_POLICY -R era-oss/clustivo --body "optional"
```

### Cách B — Trên GitHub Web UI

Vào `https://github.com/era-oss/clustivo/settings/secrets/actions`:

- **Tab Secrets → New repository secret:**

  | Name | Value lấy từ đâu | Bắt buộc? |
  | :--- | :--- | :--- |
  | `MINISIGN_SECRET_KEY` | Toàn bộ `~/.clustivo-signing/clustivo-release.key` (2 dòng raw hoặc base64 1 dòng) | Có |
  | `MINISIGN_PASSWORD` | Mật khẩu đã nhập khi chạy `minisign -G` | Khi key có mật khẩu |

- **Tab Variables → New repository variable:**

  | Name | Value lấy từ đâu | Bắt buộc? |
  | :--- | :--- | :--- |
  | `CLUSTIVO_RELEASE_MINISIGN_PUBKEY` | **Dòng 2** của `clustivo-release.pub` (khớp `^RW[A-Za-z0-9+/=]{40,}$`) | Có (hoặc pin sẵn trong `crypto.rs`) |
  | `CLUSTIVO_SIGNING_POLICY` | `optional` (chỉ Minisign) hoặc `required` (đủ cả Apple/Windows/GPG) | Tùy chọn (mặc định `optional`) |

---

## 4. Kiểm tra lại & xử lý lỗi thường gặp (Minisign 2.x `SL` vs `Ed`)

```bash
gh secret list -R era-oss/clustivo
gh variable list -R era-oss/clustivo

# Kiểm tra đúng thuật toán Ed25519 (`b'Ed'` / tiền tố `RW...`, độ dài giải mã 42 bytes)
PUB="$(grep -v '^untrusted comment:' ~/.clustivo-signing/clustivo-release.pub | tr -d '[:space:]')"
python3 -c "import sys,base64; s=sys.argv[1]; b=base64.b64decode(s); print('len=',len(s),'alg=',b[:2],'ok=',s.startswith('RW') and len(b)==42 and b[:2]==b'Ed')" "$PUB"
# Kết quả đúng: len= 56 alg= b'Ed' ok= True
```

Nếu thấy `alg= b'SL'` (`minisign2 public key`, tiền tố `U0...`) do chạy `minisign -G` trên Minisign 2.x thiếu cờ `-E`, hãy sinh lại bằng `-E -f` và cập nhật lại Secrets/Variable (nhớ cập nhật luôn `MINISIGN_PASSWORD` nếu đổi mật khẩu):

```bash
minisign -G -E -f -p ~/.clustivo-signing/clustivo-release.pub \
                  -s ~/.clustivo-signing/clustivo-release.key
gh secret set MINISIGN_SECRET_KEY -R era-oss/clustivo < ~/.clustivo-signing/clustivo-release.key
gh secret set MINISIGN_PASSWORD -R era-oss/clustivo
```

Public key release hiện tại đang kích hoạt (ID `1C81DFDBC8DCA363`):

```text
untrusted comment: minisign public key 1C81DFDBC8DCA363
RWRjo9zI29+BHKaaZLPnp/noEpXFSX9pe29G97UNpApji8My9SxHRW7n
```

Khi phát hành tag mới (`vX.Y.Z`), [`.github/workflows/release.yml`](../.github/workflows/release.yml) tự động:

1. Kiểm tra định dạng `RW...` của public key tại job `plan`.
2. Ký `SHA256SUMS` → `SHA256SUMS.minisig` với trusted comment `"clustivo <tag> SHA256SUMS"`.
3. Chạy `minisign -V` xác minh secret key khớp public key (nếu lệch sẽ abort).
4. Tại job `publish`, bắt buộc phải có `SHA256SUMS.minisig` và `clustivo-release-signing-key.minisign.pub` trước khi xuất bản (kể cả khi `CLUSTIVO_SIGNING_POLICY=optional`).

---

## 5. Xác minh bản phát hành từ phía người dùng

```bash
minisign -Vm SHA256SUMS -p clustivo-release-signing-key.minisign.pub
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify <artifact> -R era-oss/clustivo
```

---

## 6. Bảo mật & Pin public key vào mã nguồn

- **Backup offline** cả `clustivo-release.key` và mật khẩu vào password manager (Bitwarden/1Password/...). **Tuyệt đối không commit** file `.key` vào Git.
- Để các bản **build từ source / distro** (không qua GitHub Actions) cũng tự xác minh chữ ký update, pin dòng public key `RW...` (public key hoàn toàn an toàn khi công khai) vào `DEFAULT_RELEASE_MINISIGN_PUBKEY` trong [`crates/clustivo-platform/src/updater/crypto.rs`](../crates/clustivo-platform/src/updater/crypto.rs) theo hướng dẫn `concat!` ở [`docs/release-signing.md`](./release-signing.md#22-pinning-default_release_minisign_pubkey-in-source).
- Các bản build cũ chưa chứa public key sẽ từ chối auto-update (fail-closed) — người dùng cài thủ công 1 lần lên bản đầu tiên có chứa key `RW...`, từ các bản sau đó auto-update sẽ tự xác minh & nâng cấp bình thường.
- Xem quy trình xoay khóa không gián đoạn (dual-key rotation qua `EXTRA_RELEASE_MINISIGN_PUBKEYS`) tại mục 3 của [`docs/release-signing.md`](./release-signing.md#3-zero-downtime-dual-key-rotation-procedure).

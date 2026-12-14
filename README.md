# Spring Boot 3 + Spring Security 6 — Nimbus JOSE + JWT & Token Management

> **Môn học:** Lập Trình Web (`WEBPR330479`) — Khoa Công Nghệ Thông Tin, Trường ĐH Sư Phạm Kỹ Thuật TP.HCM (HCMUTE)  
> **Ngày thực hiện:** 14/12/2026

---

## 1. Yêu cầu đề bài & Mức độ hoàn thành

| STT | Yêu cầu | Giải pháp triển khai | Trạng thái |
| :-: | :--- | :--- | :---: |
| 1 | **Làm bài tập ví dụ trong bài giảng JWT (`04_JWT.pdf`)** | Xây dựng đầy đủ dự án `JWT_springboot3` với Spring Boot 3.4.1, Spring Security 6 (Stateless), Spring Data JPA, Thymeleaf + AJAX (`login.html`, `profile.html`, `mainjs.js`), `GlobalExceptionHandler`. | Hoàn thành |
| 2 | **Sử dụng thư viện Nimbus thay thế `jjwt`** | Loại bỏ `io.jsonwebtoken:jjwt-*`, tích hợp `com.nimbusds:nimbus-jose-jwt` (`SignedJWT`, `JWTClaimsSet`, `JWSHeader`, `MACSigner`, `MACVerifier`, chuẩn RFC 7515 / RFC 7519). | Hoàn thành |
| 3 | **Bổ sung quản lý token (Refresh Token, Revoke Token) trong Database** | Bổ sung bảng `tokens` (`Token` entity + `TokenRepository` + `TokenService`), hỗ trợ **Refresh Token Rotation**, **Revoke từng token**, **Revoke toàn bộ phiên**, và **Logout thu hồi token**. | Hoàn thành |

---

## 2. Luồng hoạt động & Kiến trúc xác thực

```mermaid
sequenceDiagram
    autonumber
    actor Client as Client (Browser / Postman)
    participant Filter as JwtAuthenticationFilter
    participant Auth as AuthenticationController
    participant Jwt as JwtService (Nimbus)
    participant DB as Database (users, tokens)

    Client->>Auth: POST /auth/login (email, password)
    Auth->>Jwt: Tạo Access Token (HS256, jti) & Refresh Token
    Jwt-->>Auth: SignedJWT (Nimbus MACSigner)
    Auth->>DB: Lưu cặp token vào bảng tokens (revoked=false)
    Auth-->>Client: { token, refreshToken, expiresIn, refreshExpiresIn }

    Client->>Filter: GET /users/me (Authorization: Bearer <token>)
    Filter->>Jwt: Parse & verify chữ ký (MACVerifier) + hạn dùng
    Filter->>DB: Kiểm tra token còn active (!revoked && !expired)
    DB-->>Filter: Hợp lệ
    Filter-->>Client: 200 OK (User Profile)

    Client->>Auth: POST /auth/refresh ({ refreshToken })
    Auth->>DB: Kiểm tra refreshToken hợp lệ & chưa bị thu hồi
    Auth->>DB: Thu hồi cặp token cũ (Token Rotation)
    Auth->>DB: Lưu cặp token mới
    Auth-->>Client: 200 OK (Cặp Access + Refresh Token mới)

    Client->>Auth: POST /auth/logout hoặc /auth/revoke
    Auth->>DB: Đánh dấu revoked=true, expired=true
    Auth-->>Client: 200 OK (Token đã bị vô hiệu hóa)
```

---

## 3. Điểm nổi bật khi chuyển đổi từ `jjwt` sang Nimbus JOSE + JWT

- **Thư viện:** `com.nimbusds:nimbus-jose-jwt:9.47`
- **Tạo & Ký Token (`JwtService`):**
  - Sử dụng `JWTClaimsSet.Builder` với đầy đủ các Registered Claims (`sub`, `iss`, `iat`, `exp`, `jti = UUID`) và Private Claim (`token_type`: `access` / `refresh`).
  - Khởi tạo `JWSHeader` với thuật toán `JWSAlgorithm.HS256`, `JOSEObjectType.JWT`.
  - Ký số bằng `SignedJWT` + `MACSigner`.
- **Xác thực Token (`parseAndVerifyClaims`):**
  - Phân tích chuỗi compact JWT qua `SignedJWT.parse(token)`.
  - Kiểm tra chữ ký bằng `MACVerifier` và kiểm tra thời gian hết hạn `exp`.
  - Kết hợp kiểm tra trạng thái trong Database (`TokenService.isTokenActiveInDatabase`) để từ chối ngay các token đã bị **Revoke** hoặc **Logout** với mã lỗi **401 Unauthorized**.

---

## 4. Cấu trúc thư mục dự án

```text
src/
├── main/
│   ├── java/vn/iotstar/
│   │   ├── JwtSpringboot3Application.java
│   │   ├── configs/
│   │   │   ├── ApplicationConfiguration.java   # UserDetailsService, BCrypt, AuthenticationProvider
│   │   │   └── SecurityConfiguration.java      # SecurityFilterChain (Stateless), CORS
│   │   ├── controllers/
│   │   │   ├── AuthController.java             # Web views: /login, /user/profile
│   │   │   ├── AuthenticationController.java   # REST: /auth/signup, /login, /refresh, /logout, /revoke, /revoke-all
│   │   │   └── UserController.java             # REST: /users/me, /users/, /users/tokens
│   │   ├── entity/
│   │   │   ├── User.java                       # Bảng users (implements UserDetails)
│   │   │   ├── Token.java                      # Bảng tokens (quản lý Access & Refresh Token)
│   │   │   └── TokenType.java
│   │   ├── exceptions/
│   │   │   ├── GlobalExceptionHandler.java     # Trả về ProblemDetail chuẩn HTTP 400/401/403/409/500
│   │   │   ├── InvalidTokenException.java
│   │   │   ├── TokenExpiredException.java
│   │   │   ├── TokenRevokedException.java
│   │   │   └── EmailAlreadyExistsException.java
│   │   ├── filter/
│   │   │   └── JwtAuthenticationFilter.java    # Xác thực Bearer JWT + kiểm tra trạng thái DB
│   │   ├── models/                             # Request & Response DTOs
│   │   ├── repository/
│   │   │   ├── UserRepository.java
│   │   │   └── TokenRepository.java
│   │   └── services/
│   │       ├── JwtService.java                 # Xử lý JWT bằng Nimbus JOSE + JWT
│   │       ├── TokenService.java               # Quản lý lưu, kiểm tra, thu hồi token trong DB
│   │       ├── AuthenticationService.java      # Đăng ký, đăng nhập, Refresh Token Rotation
│   │       └── UserService.java
│   └── resources/
│       ├── application.properties              # Mặc định chạy H2 (port 8005)
│       ├── application-mysql.properties        # Profile MySQL giống bài giảng
│       ├── static/js/mainjs.js                 # AJAX client (Login, Signup, Refresh, Revoke, Logout)
│       ├── static/images/default-avatar.svg
│       └── templates/
│           ├── login.html                      # Giao diện Đăng nhập / Đăng ký
│           └── profile.html                    # Giao diện Hồ sơ & Bảng quản lý Token
└── test/
    ├── java/vn/iotstar/JwtSpringboot3ApplicationTests.java
    └── resources/application-test.properties
```

---

## 5. Danh sách API Endpoints

### A. Authentication & Token Management (`/auth`)

| Method | Endpoint | Auth | Mô tả |
| :---: | :--- | :---: | :--- |
| `POST` | `/auth/signup` | Public | Đăng ký tài khoản mới (`email`, `password`, `fullName`) |
| `POST` | `/auth/login` | Public | Đăng nhập, sinh cặp Access Token & Refresh Token (lưu vào DB) |
| `POST` | `/auth/refresh` | Public | Làm mới token bằng `refreshToken` (Token Rotation: thu hồi cặp cũ, cấp cặp mới) |
| `POST` | `/auth/logout` | Bearer | Đăng xuất, thu hồi Access Token hiện tại trong Database |
| `POST` | `/auth/revoke` | Bearer | Thu hồi 1 token cụ thể theo `tokenId`, `token` hoặc `refreshToken` |
| `POST` | `/auth/revoke-all` | Bearer | Thu hồi toàn bộ token đang hoạt động của user hiện tại |

### B. User & Session Info (`/users`)

| Method | Endpoint | Auth | Mô tả |
| :---: | :--- | :---: | :--- |
| `GET` | `/users/me` | Bearer | Lấy thông tin người dùng đang đăng nhập |
| `GET` | `/users/` | Bearer | Lấy danh sách toàn bộ người dùng |
| `GET` | `/users/tokens` | Bearer | Lấy danh sách các phiên token của người dùng hiện tại trong DB |

### C. Giao diện Web & Tài liệu API

- **Trang Đăng nhập / Đăng ký:** `http://localhost:8005/login`
- **Trang Hồ sơ & Quản lý Token:** `http://localhost:8005/user/profile`
- **Swagger UI (OpenAPI 3):** `http://localhost:8005/swagger-ui.html`
- **H2 Console (chế độ mặc định):** `http://localhost:8005/h2-console`

---

## 6. Hướng dẫn cài đặt & chạy dự án

### Yêu cầu môi trường
- **Java:** JDK 21+
- **Maven:** Có sẵn Maven Wrapper (`mvnw.cmd` / `./mvnw`)

### Cách 1: Chạy trực tiếp với H2 Database (mặc định, không cần cấu hình thêm)

```bash
.\mvnw.cmd spring-boot:run
```

### Cách 2: Chạy với MySQL 8 (theo cấu hình bài giảng `jwt_springboot3`)

Cập nhật thông tin kết nối trong `src/main/resources/application-mysql.properties` nếu cần, sau đó chạy:

```bash
.\mvnw.cmd spring-boot:run -Dspring-boot.run.profiles=mysql
```

---

## 7. Kiểm thử tự động (Integration Tests)

Bộ kiểm thử `JwtSpringboot3ApplicationTests` sử dụng `MockMvc` + H2 in-memory kiểm tra toàn bộ 8 kịch bản cốt lõi:
1. Đăng ký, đăng nhập bằng Nimbus JWT và truy cập `/users/me`.
2. Từ chối JWT giả mạo / sai chữ ký với HTTP `401 Unauthorized`.
3. `POST /auth/refresh` thực hiện Token Rotation và chặn tái sử dụng `refreshToken` cũ.
4. `POST /auth/logout` thu hồi token trong Database và chặn truy cập tiếp theo.
5. `POST /auth/revoke-all` vô hiệu hóa toàn bộ phiên đăng nhập của người dùng.
6. `POST /auth/revoke` thu hồi 1 token theo `tokenId` và chặn thu hồi chéo tài khoản (`403 Forbidden`).
7. Trả về `409 Conflict` khi đăng ký trùng email và `401 Unauthorized` khi sai mật khẩu.
8. Kiểm tra render giao diện Thymeleaf (`/login`, `/user/profile`), tài nguyên tĩnh và `/v3/api-docs` (`200 OK`).

Chạy kiểm thử:

```bash
.\mvnw.cmd test
```

Kết quả: `Tests run: 8, Failures: 0, Errors: 0, Skipped: 0` (`BUILD SUCCESS`).

# Core OAuth 2.0 Authorization Code + PKCE (BFF) cho ABAP Cloud

Phần lõi dùng chung để app UI5 trên FLP gọi API chuẩn của S/4HANA Cloud Public Edition **dưới tên business user**
bằng OAuth 2.0 Authorization Code + PKCE theo mô hình **BFF (backend-for-frontend)**:

- ABAP sinh `code_verifier` + `state`, giữ ở server; trình duyệt chỉ nhận chuỗi query cho trang authorize.
- Sau khi người dùng bấm **Allow**, trình duyệt gửi `code` + `state` về; ABAP đổi code lấy token.
- Access/refresh token lưu ở bảng `ZOAUTH_PKCE_TOK` theo khoá **(client, app_id, user)**, tự refresh khi hết hạn.
- Trình duyệt **không bao giờ** thấy access/refresh token.

Tách ra từ demo [RAP_demo_OAuth_2_PKCE](https://github.com/cuongus/RAP_demo_OAuth_2_PKCE)
(lớp `ZCL_DEMO_PKCE_TOKEN_STORE`), mở rộng cho nhiều app.

## Object (package `ZPK_OAUTH_PKCE_CORE`, con của `ZPK_CASLA`)

| Object | Loại | Vai trò |
|---|---|---|
| `ZOAUTH_PKCE_TOK` | Bảng | Token theo app + user (`access_token`/`refresh_token` kiểu `string`) |
| `ZD_OAUTH_PKCE_STATUS` | Abstract entity | Kết quả action: `LoggedIn`, `HasRefreshToken`, `ExpiresAt`, `AuthorizeQuery` (string), `Message` |
| `ZD_OAUTH_PKCE_LOGIN` | Abstract entity | Tham số `StartLogin`: `RedirectUri` |
| `ZD_OAUTH_PKCE_CODE` | Abstract entity | Tham số `ExchangeCode`: `Code`, `State`, `RedirectUri` |
| `ZCL_OAUTH_PKCE_BFF` | Class | `for_app( config )` → `start_login`, `exchange_code`, `get_access_token`, `status`, `logout`; static `save` / `cleanup` |

## Dùng trong một app

1. Communication System (Inbound Only) + inbound user OAuth 2.0 (Public Client), Client Redirect URI =
   `https://<tenant>.s4hana.cloud.sap/sap/bc/ui5_ui5/sap/<bsp>/index.html`; Communication Arrangement cho API cần gọi.
2. Behavior pool của app (BO unmanaged, static action) — mẫu đầy đủ ở [`example/`](example):

```abap
DATA(lo_bff) = zcl_oauth_pkce_bff=>for_app( VALUE #(
  app_id        = 'ZMYAPP'
  client_id     = `ZMYAPP_OAUTH_PKCE`
  scope         = `OV4:API_PRODUCTIONORDER OV4:API_WORK_CENTER`
  token_url     = `https://<tenant>-api.s4hana.cloud.sap/sap/public/bc/sec/oauth2/token`
  callback_path = `/sap/bc/ui5_ui5/sap/zmyapp/index.html` ) ).

DATA(lv_token) = lo_bff->get_access_token( ).   " rỗng -> trả 401 + LOGIN_REQUIRED cho UI
```

3. Saver của app **bắt buộc** gọi:

```abap
METHOD save.    zcl_oauth_pkce_bff=>save( ).    ENDMETHOD.
METHOD cleanup. zcl_oauth_pkce_bff=>cleanup( ). ENDMETHOD.
```

4. UI: `StartLogin` → `location.assign( origin + "/sap/bc/sec/oauth2/authorize?" + AuthorizeQuery )`;
   ở redirect_uri đọc `code`/`state` → `ExchangeCode`. Mẫu UI5 (`model/pkce.js`, `callback.js`) ở repo demo.

## Lưu ý (đã gặp thật trên tenant)

- Không ghi DB trong handler action (pha modify): core chỉ **đệm**, ghi ở `saver~save`.
- Không dùng `cl_abap_tstmp=>add` trong RAP (`BEHAVIOR_ILLEGAL_STATEMENT`) → core dùng `utclong_add`.
- Token chỉ dùng được cho scope đã xin; nhiều API → nhiều scope cách nhau dấu cách, một lần Allow.
- Mỗi scope phải có trong arrangement và user phải có business catalog cấp scope đó.
- `AuthorizeQuery` là `string` (trước đây `char(1024)` cắt ngầm khi nhiều scope).
- Token lưu **không mã hoá** trong bảng Z; `logout` chỉ xoá phía ABAP, không revoke ở OAuth server.
- `redirect_uri` phải kết thúc bằng `host_suffix` (mặc định `.s4hana.cloud.sap`) + `callback_path`.

## Trạng thái

Activate sạch trên tenant DEV (07/12/2026). Chưa chạy end-to-end qua app thật bằng core này
(demo cũ dùng lớp riêng đã chạy end-to-end).

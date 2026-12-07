"! <p class="shorttext synchronized">Core OAuth 2.0 PKCE BFF - token store dùng chung</p>
"! Core OAuth 2.0 Authorization Code + PKCE theo mô hình BFF (backend-for-frontend), dùng chung cho nhiều app.
"! ABAP sinh code_verifier/state, đổi code lấy token, giữ token ở bảng ZOAUTH_PKCE_TOK theo (app_id, user),
"! tự refresh. Trình duyệt chỉ nhận chuỗi authorize và trả code dùng một lần, không bao giờ nhận token.
"! Ghi DB được đệm: behavior pool của app gọi save( ) trong saver~save và cleanup( ) trong saver~cleanup.
CLASS zcl_oauth_pkce_bff DEFINITION PUBLIC FINAL CREATE PRIVATE.
  PUBLIC SECTION.
    TYPES ty_app_id TYPE c LENGTH 30.
    " Cấu hình của từng app gọi API
    TYPES: BEGIN OF ty_config,
             "! Khoá phân biệt app trong bảng token (vd tên BSP)
             app_id        TYPE ty_app_id,
             "! Client ID của inbound user OAuth 2.0 (Communication System)
             client_id     TYPE string,
             "! Một hoặc nhiều scope, cách nhau dấu cách (vd `OV4:API_PRODUCTIONORDER OV4:API_WORK_CENTER`)
             scope         TYPE string,
             "! https://TENANT-api.s4hana.cloud.sap/sap/public/bc/sec/oauth2/token
             token_url     TYPE string,
             "! Path redirect_uri cố định đã khai ở Communication System (vd /sap/bc/ui5_ui5/sap/BSP/index.html)
             callback_path TYPE string,
             "! Đuôi host hợp lệ của redirect_uri; rỗng = .s4hana.cloud.sap
             host_suffix   TYPE string,
           END OF ty_config.

    "! Message trả về cho UI khi chưa có token hoặc refresh thất bại (HttpStatus 401)
    CONSTANTS gc_login_required TYPE string VALUE `LOGIN_REQUIRED` ##NO_TEXT.

    CLASS-METHODS for_app
      IMPORTING is_config     TYPE ty_config
      RETURNING VALUE(ro_bff) TYPE REF TO zcl_oauth_pkce_bff.
    "! Gọi từ saver~save của behavior pool app
    CLASS-METHODS save.
    "! Gọi từ saver~cleanup của behavior pool app
    CLASS-METHODS cleanup.

    "! Sinh verifier/state (giữ ở server), trả chuỗi query cho /sap/bc/sec/oauth2/authorize
    METHODS start_login
      IMPORTING iv_redirect_uri  TYPE string
      RETURNING VALUE(rs_status) TYPE zd_oauth_pkce_status.
    "! Kiểm state, đổi code lấy token, đệm để lưu ở saver
    METHODS exchange_code
      IMPORTING iv_code          TYPE string
                iv_state         TYPE string
                iv_redirect_uri  TYPE string
      RETURNING VALUE(rs_status) TYPE zd_oauth_pkce_status.
    "! Access token còn hạn; hết hạn thì tự refresh; rỗng = cần đăng nhập (trả gc_login_required cho UI)
    METHODS get_access_token
      RETURNING VALUE(rv_token) TYPE string.
    METHODS status
      RETURNING VALUE(rs_status) TYPE zd_oauth_pkce_status.
    "! Xoá token phía server (không revoke ở OAuth server)
    METHODS logout
      RETURNING VALUE(rs_status) TYPE zd_oauth_pkce_status.

  PRIVATE SECTION.
    TYPES: BEGIN OF ty_token_resp,
             access_token      TYPE string,
             expires_in        TYPE i,
             refresh_token     TYPE string,
             error             TYPE string,
             error_description TYPE string,
           END OF ty_token_resp.
    TYPES BEGIN OF ty_buffer.
    INCLUDE TYPE zoauth_pkce_tok.
    TYPES deleted TYPE abap_boolean.
    TYPES END OF ty_buffer.
    TYPES tt_buffer TYPE HASHED TABLE OF ty_buffer WITH UNIQUE KEY app_id username.

    CONSTANTS gc_default_host_suffix TYPE string VALUE `.s4hana.cloud.sap` ##NO_TEXT.

    CLASS-DATA gt_buffer TYPE tt_buffer.

    DATA ms_config TYPE ty_config.

    METHODS check_config
      RETURNING VALUE(rv_error) TYPE string.
    METHODS load
      RETURNING VALUE(rs_row) TYPE zoauth_pkce_tok.
    METHODS put
      IMPORTING is_row     TYPE zoauth_pkce_tok
                iv_deleted TYPE abap_boolean DEFAULT abap_false.
    METHODS post_token
      IMPORTING iv_body        TYPE string
      RETURNING VALUE(rs_resp) TYPE ty_token_resp.
    CLASS-METHODS to_status
      IMPORTING is_row           TYPE zoauth_pkce_tok
                iv_message       TYPE string OPTIONAL
      RETURNING VALUE(rs_status) TYPE zd_oauth_pkce_status.
    CLASS-METHODS store_tokens
      IMPORTING is_resp      TYPE ty_token_resp
      CHANGING  cs_row       TYPE zoauth_pkce_tok
      RETURNING VALUE(rv_ok) TYPE abap_boolean.
    CLASS-METHODS current_user
      RETURNING VALUE(rv_user) TYPE zoauth_pkce_tok-username.
    CLASS-METHODS now
      RETURNING VALUE(rv_ts) TYPE timestampl.
    CLASS-METHODS b64url
      IMPORTING iv_data       TYPE xstring
      RETURNING VALUE(rv_txt) TYPE string.
    CLASS-METHODS esc
      IMPORTING iv_txt        TYPE string
      RETURNING VALUE(rv_txt) TYPE string.
ENDCLASS.



CLASS zcl_oauth_pkce_bff IMPLEMENTATION.

  METHOD for_app.
    ro_bff = NEW #( ).
    ro_bff->ms_config = is_config.
    IF ro_bff->ms_config-host_suffix IS INITIAL.
      ro_bff->ms_config-host_suffix = gc_default_host_suffix.
    ENDIF.
  ENDMETHOD.

  METHOD check_config.
    IF ms_config-app_id IS INITIAL OR ms_config-client_id IS INITIAL OR ms_config-scope IS INITIAL
       OR ms_config-token_url IS INITIAL OR ms_config-callback_path IS INITIAL.
      rv_error = |Cấu hình OAuth PKCE thiếu app_id/client_id/scope/token_url/callback_path| ##NO_TEXT.
    ENDIF.
  ENDMETHOD.

  METHOD current_user.
    rv_user = cl_abap_context_info=>get_user_technical_name( ).
  ENDMETHOD.

  METHOD now.
    GET TIME STAMP FIELD rv_ts.
  ENDMETHOD.

  METHOD b64url.
    rv_txt = cl_web_http_utility=>encode_x_base64( iv_data ).
    rv_txt = translate( val = rv_txt from = `+/` to = `-_` ).
    REPLACE ALL OCCURRENCES OF `=` IN rv_txt WITH ``.
  ENDMETHOD.

  METHOD esc.
    rv_txt = cl_web_http_utility=>escape_url( iv_txt ).
  ENDMETHOD.

  METHOD load.
    DATA(lv_user) = current_user( ).
    READ TABLE gt_buffer WITH TABLE KEY app_id = ms_config-app_id username = lv_user INTO DATA(ls_buf).
    IF sy-subrc = 0.
      rs_row = COND #( WHEN ls_buf-deleted = abap_true
                       THEN VALUE #( app_id = ms_config-app_id username = lv_user )
                       ELSE CORRESPONDING #( ls_buf ) ).
      RETURN.
    ENDIF.
    SELECT SINGLE * FROM zoauth_pkce_tok
      WHERE app_id = @ms_config-app_id AND username = @lv_user
      INTO @rs_row.
    IF sy-subrc <> 0.
      rs_row = VALUE #( app_id = ms_config-app_id username = lv_user ).
    ENDIF.
  ENDMETHOD.

  METHOD put.
    DATA(ls_buf) = CORRESPONDING ty_buffer( is_row ).
    ls_buf-changed_at = now( ).
    ls_buf-deleted    = iv_deleted.
    INSERT ls_buf INTO TABLE gt_buffer.
    IF sy-subrc <> 0.
      MODIFY TABLE gt_buffer FROM ls_buf.
    ENDIF.
  ENDMETHOD.

  METHOD to_status.
    rs_status = VALUE #( loggedin        = xsdbool( is_row-access_token IS NOT INITIAL OR is_row-refresh_token IS NOT INITIAL )
                         hasrefreshtoken = xsdbool( is_row-refresh_token IS NOT INITIAL )
                         expiresat       = is_row-expires_at
                         message         = iv_message ).
  ENDMETHOD.

  METHOD start_login.
    DATA(lv_error) = check_config( ).
    IF lv_error IS NOT INITIAL.
      rs_status = VALUE #( message = lv_error ).
      RETURN.
    ENDIF.
    " redirect_uri phải đúng https://<host><host_suffix><callback_path> đã khai ở Communication System
    IF NOT ( iv_redirect_uri CP `https://*` AND
             substring_after( val = iv_redirect_uri sub = ms_config-host_suffix ) = ms_config-callback_path ).
      rs_status = VALUE #( message = |Redirect URI không hợp lệ| ) ##NO_TEXT.
      RETURN.
    ENDIF.
    TRY.
        DATA(ls_row) = load( ).
        " code_verifier 64 ký tự hex (2 UUID ngẫu nhiên), state 32 ký tự
        ls_row-code_verifier = to_lower( cl_system_uuid=>create_uuid_c32_static( ) && cl_system_uuid=>create_uuid_c32_static( ) ).
        ls_row-state         = to_lower( cl_system_uuid=>create_uuid_c32_static( ) ).
        cl_abap_message_digest=>calculate_hash_for_char(
          EXPORTING if_algorithm   = 'SHA256'
                    if_data        = CONV string( ls_row-code_verifier )
          IMPORTING ef_hashxstring = DATA(lv_hash) ).
        put( ls_row ).
        rs_status = to_status( ls_row ).
        rs_status-authorizequery = |response_type=code&client_id={ esc( ms_config-client_id ) }| &&
                                   |&redirect_uri={ esc( iv_redirect_uri ) }&scope={ esc( ms_config-scope ) }| &&
                                   |&state={ ls_row-state }&code_challenge={ b64url( lv_hash ) }| &&
                                   |&code_challenge_method=S256| ##NO_TEXT.
      CATCH cx_uuid_error cx_abap_message_digest INTO DATA(lx).
        rs_status = VALUE #( message = lx->get_text( ) ).
    ENDTRY.
  ENDMETHOD.

  METHOD exchange_code.
    DATA(lv_error) = check_config( ).
    IF lv_error IS NOT INITIAL.
      rs_status = VALUE #( message = lv_error ).
      RETURN.
    ENDIF.
    DATA(ls_row) = load( ).
    IF ls_row-state IS INITIAL OR ls_row-state <> iv_state.
      rs_status = to_status( is_row = ls_row iv_message = |State không khớp, hãy đăng nhập lại| ) ##NO_TEXT.
      RETURN.
    ENDIF.
    DATA(ls_resp) = post_token( |grant_type=authorization_code&code={ esc( iv_code ) }| &&
                                |&redirect_uri={ esc( iv_redirect_uri ) }&client_id={ esc( ms_config-client_id ) }| &&
                                |&code_verifier={ ls_row-code_verifier }| ) ##NO_TEXT.
    " verifier/state chỉ dùng một lần
    CLEAR: ls_row-state, ls_row-code_verifier.
    IF store_tokens( EXPORTING is_resp = ls_resp CHANGING cs_row = ls_row ) = abap_false.
      put( ls_row ).
      rs_status = to_status( is_row = ls_row iv_message = |Đổi code lỗi: { ls_resp-error } { ls_resp-error_description }| ) ##NO_TEXT.
      RETURN.
    ENDIF.
    put( ls_row ).
    rs_status = to_status( ls_row ).
  ENDMETHOD.

  METHOD get_access_token.
    IF check_config( ) IS NOT INITIAL.
      RETURN.
    ENDIF.
    DATA(ls_row) = load( ).
    IF ls_row-access_token IS NOT INITIAL AND ls_row-expires_at > now( ).
      rv_token = ls_row-access_token.
      RETURN.
    ENDIF.
    IF ls_row-refresh_token IS INITIAL.
      RETURN.
    ENDIF.
    DATA(ls_resp) = post_token( |grant_type=refresh_token&refresh_token={ esc( ls_row-refresh_token ) }| &&
                                |&client_id={ esc( ms_config-client_id ) }| ) ##NO_TEXT.
    IF store_tokens( EXPORTING is_resp = ls_resp CHANGING cs_row = ls_row ) = abap_false.
      " Refresh hỏng: xoá token, lần sau phải đăng nhập lại
      CLEAR: ls_row-access_token, ls_row-refresh_token, ls_row-expires_at.
      put( ls_row ).
      RETURN.
    ENDIF.
    put( ls_row ).
    rv_token = ls_row-access_token.
  ENDMETHOD.

  METHOD store_tokens.
    IF is_resp-access_token IS INITIAL.
      RETURN.
    ENDIF.
    cs_row-access_token = is_resp-access_token.
    IF is_resp-refresh_token IS NOT INITIAL.
      cs_row-refresh_token = is_resp-refresh_token.
    ENDIF.
    " cl_abap_tstmp=>add dùng RAISE nội bộ -> BEHAVIOR_ILLEGAL_STATEMENT trong RAP; dùng utclong
    DATA lv_secs TYPE i.
    DATA lv_date TYPE d.
    DATA lv_time TYPE t.
    lv_secs = is_resp-expires_in - 30.
    DATA(lv_exp) = utclong_add( val = utclong_current( ) seconds = lv_secs ).
    CONVERT UTCLONG lv_exp TIME ZONE 'UTC' INTO DATE lv_date TIME lv_time.
    CONVERT DATE lv_date TIME lv_time INTO TIME STAMP DATA(lv_ts) TIME ZONE 'UTC'.
    cs_row-expires_at = lv_ts.
    rv_ok = abap_true.
  ENDMETHOD.

  METHOD post_token.
    TRY.
        DATA(lo_client) = cl_web_http_client_manager=>create_by_http_destination(
          cl_http_destination_provider=>create_by_url( ms_config-token_url ) ).
        DATA(lo_req) = lo_client->get_http_request( ).
        lo_req->set_header_field( i_name = `Content-Type` i_value = `application/x-www-form-urlencoded` ) ##NO_TEXT.
        lo_req->set_header_field( i_name = `Accept` i_value = `application/json` ) ##NO_TEXT.
        lo_req->set_text( iv_body ).
        DATA(lo_resp) = lo_client->execute( if_web_http_client=>post ).
        /ui2/cl_json=>deserialize( EXPORTING json = lo_resp->get_text( )
                                   CHANGING  data = rs_resp ).
        lo_client->close( ).
      CATCH cx_web_http_client_error cx_http_dest_provider_error INTO DATA(lx).
        rs_resp-error = lx->get_text( ).
    ENDTRY.
  ENDMETHOD.

  METHOD status.
    rs_status = to_status( load( ) ).
  ENDMETHOD.

  METHOD logout.
    " Chỉ xoá token phía ABAP; token đã cấp vẫn hợp lệ tới khi hết hạn
    put( is_row = VALUE #( app_id = ms_config-app_id username = current_user( ) ) iv_deleted = abap_true ).
    rs_status = VALUE #( message = |Đã xoá token phía server| ) ##NO_TEXT.
  ENDMETHOD.

  METHOD save.
    DATA lt_modify TYPE STANDARD TABLE OF zoauth_pkce_tok WITH EMPTY KEY.
    DATA lt_delete TYPE STANDARD TABLE OF zoauth_pkce_tok WITH EMPTY KEY.
    LOOP AT gt_buffer INTO DATA(ls_buf).
      IF ls_buf-deleted = abap_true.
        APPEND CORRESPONDING #( ls_buf ) TO lt_delete.
      ELSE.
        APPEND CORRESPONDING #( ls_buf ) TO lt_modify.
      ENDIF.
    ENDLOOP.
    IF lt_delete IS NOT INITIAL.
      DELETE zoauth_pkce_tok FROM TABLE @lt_delete.
    ENDIF.
    IF lt_modify IS NOT INITIAL.
      MODIFY zoauth_pkce_tok FROM TABLE @lt_modify.
    ENDIF.
    cleanup( ).
  ENDMETHOD.

  METHOD cleanup.
    CLEAR gt_buffer.
  ENDMETHOD.

ENDCLASS.

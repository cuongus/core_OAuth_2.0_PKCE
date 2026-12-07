" Ví dụ behavior pool của một app dùng core ZCL_OAUTH_PKCE_BFF (không có trong package core)
CLASS lhc_myapp DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    CLASS-METHODS bff RETURNING VALUE(ro_bff) TYPE REF TO zcl_oauth_pkce_bff.
    METHODS get_global_authorizations FOR GLOBAL AUTHORIZATION
      IMPORTING REQUEST requested_authorizations FOR MyApp RESULT result.
    METHODS startlogin FOR MODIFY IMPORTING keys FOR ACTION MyApp~StartLogin RESULT result.
    METHODS exchangecode FOR MODIFY IMPORTING keys FOR ACTION MyApp~ExchangeCode RESULT result.
    METHODS loginstatus FOR MODIFY IMPORTING keys FOR ACTION MyApp~LoginStatus RESULT result.
    METHODS logout FOR MODIFY IMPORTING keys FOR ACTION MyApp~Logout RESULT result.
    METHODS callapi FOR MODIFY IMPORTING keys FOR ACTION MyApp~CallApi RESULT result.
ENDCLASS.

CLASS lhc_myapp IMPLEMENTATION.

  METHOD bff.
    " Cấu hình riêng của app: client ID, scope, token URL, redirect path
    ro_bff = zcl_oauth_pkce_bff=>for_app( VALUE #(
      app_id        = 'ZMYAPP'
      client_id     = `ZMYAPP_OAUTH_PKCE`
      scope         = `OV4:API_PRODUCTIONORDER OV4:API_WORK_CENTER`
      token_url     = `https://<tenant>-api.s4hana.cloud.sap/sap/public/bc/sec/oauth2/token`
      callback_path = `/sap/bc/ui5_ui5/sap/zmyapp/index.html` ) ) ##NO_TEXT.
  ENDMETHOD.

  METHOD get_global_authorizations.
    result-%action-startlogin   = if_abap_behv=>auth-allowed.
    result-%action-exchangecode = if_abap_behv=>auth-allowed.
    result-%action-loginstatus  = if_abap_behv=>auth-allowed.
    result-%action-logout       = if_abap_behv=>auth-allowed.
    result-%action-callapi      = if_abap_behv=>auth-allowed.
  ENDMETHOD.

  METHOD startlogin.
    LOOP AT keys INTO DATA(ls_key).
      APPEND VALUE #( %cid = ls_key-%cid
                      %param = bff( )->start_login( condense( CONV string( ls_key-%param-redirecturi ) ) ) ) TO result.
    ENDLOOP.
  ENDMETHOD.

  METHOD exchangecode.
    LOOP AT keys INTO DATA(ls_key).
      APPEND VALUE #( %cid = ls_key-%cid
                      %param = bff( )->exchange_code(
                                 iv_code         = condense( CONV string( ls_key-%param-code ) )
                                 iv_state        = condense( CONV string( ls_key-%param-state ) )
                                 iv_redirect_uri = condense( CONV string( ls_key-%param-redirecturi ) ) ) ) TO result.
    ENDLOOP.
  ENDMETHOD.

  METHOD loginstatus.
    LOOP AT keys INTO DATA(ls_key).
      APPEND VALUE #( %cid = ls_key-%cid %param = bff( )->status( ) ) TO result.
    ENDLOOP.
  ENDMETHOD.

  METHOD logout.
    LOOP AT keys INTO DATA(ls_key).
      APPEND VALUE #( %cid = ls_key-%cid %param = bff( )->logout( ) ) TO result.
    ENDLOOP.
  ENDMETHOD.

  METHOD callapi.
    DATA(lv_token) = bff( )->get_access_token( ).
    LOOP AT keys INTO DATA(ls_key).
      IF lv_token IS INITIAL.
        " UI thấy 401 + LOGIN_REQUIRED thì gọi StartLogin
        APPEND VALUE #( %cid = ls_key-%cid
                        %param = VALUE #( httpstatus = 401 message = zcl_oauth_pkce_bff=>gc_login_required ) ) TO result.
        CONTINUE.
      ENDIF.
      " ... gọi API chuẩn với header Authorization: Bearer <lv_token> ...
    ENDLOOP.
  ENDMETHOD.

ENDCLASS.

CLASS lsc_zr_my_app DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS save REDEFINITION.
    METHODS cleanup REDEFINITION.
ENDCLASS.

CLASS lsc_zr_my_app IMPLEMENTATION.
  METHOD save.
    " Pha modify không được ghi DB: core đệm token, ghi ở đây
    zcl_oauth_pkce_bff=>save( ).
  ENDMETHOD.
  METHOD cleanup.
    zcl_oauth_pkce_bff=>cleanup( ).
  ENDMETHOD.
ENDCLASS.

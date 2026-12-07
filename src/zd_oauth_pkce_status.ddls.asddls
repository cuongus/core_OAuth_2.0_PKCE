@EndUserText.label: 'OAuth PKCE BFF - trang thai dang nhap'
define abstract entity ZD_OAUTH_PKCE_STATUS
{
  LoggedIn        : abap_boolean;
  HasRefreshToken : abap_boolean;
  ExpiresAt       : timestampl;
  AuthorizeQuery  : abap.string(0);
  Message         : abap.char(255);
}

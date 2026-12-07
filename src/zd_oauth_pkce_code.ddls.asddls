@EndUserText.label: 'OAuth PKCE BFF - tham so ExchangeCode'
define abstract entity ZD_OAUTH_PKCE_CODE
{
  Code        : abap.char(512);
  State       : abap.char(32);
  RedirectUri : abap.char(255);
}

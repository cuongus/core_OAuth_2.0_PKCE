@EndUserText.label : 'OAuth PKCE BFF token theo app + user'
@AbapCatalog.enhancement.category : #NOT_EXTENSIBLE
@AbapCatalog.tableCategory : #TRANSPARENT
@AbapCatalog.deliveryClass : #A
@AbapCatalog.dataMaintenance : #ALLOWED
define table zoauth_pkce_tok {

  key client    : abap.clnt not null;
  key app_id    : abap.char(30) not null;
  key username  : abap.char(12) not null;
  state         : abap.char(32);
  code_verifier : abap.char(64);
  access_token  : abap.string(0);
  refresh_token : abap.string(0);
  expires_at    : timestampl;
  changed_at    : timestampl;

}

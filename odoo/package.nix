# Odoo 17 Community, packaged from source as a Nix derivation. This is the
# UNTRUSTED backend NullEgress isolates — it lives in the testkit, not the core.
{ pkgs }:
let
  pyEnv = pkgs.python3.withPackages (p: with p; [
    babel chardet cryptography decorator docutils freezegun geoip2 gevent greenlet
    idna jinja2 libsass lxml lxml-html-clean markupsafe num2words ofxparse passlib
    pillow polib psutil psycopg2 pydot pyopenssl pypdf pyserial python-ldap
    python-stdnum python-dateutil pytz pyusb qrcode reportlab requests rjsmin
    urllib3 vobject werkzeug xlrd xlsxwriter xlwt zeep setuptools
  ]);
in
pkgs.stdenv.mkDerivation {
  pname = "odoo";
  version = "17.0";
  src = pkgs.fetchFromGitHub {
    owner = "odoo";
    repo = "odoo";
    rev = "17.0";
    hash = "sha256-xZ0KRwCInDkaUt1iNkradxwdAVxDKvkTcMGS1lRJue8=";
  };
  nativeBuildInputs = [ pkgs.makeWrapper ];
  dontBuild = true;
  installPhase = ''
    mkdir -p $out/libexec/odoo $out/bin
    cp -r . $out/libexec/odoo/
    makeWrapper ${pyEnv}/bin/python $out/bin/odoo \
      --add-flags "$out/libexec/odoo/odoo-bin" \
      --set ODOO_ADDONS "$out/libexec/odoo/addons,$out/libexec/odoo/odoo/addons" \
      --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.postgresql ]}
  '';
  passthru = { addonsPath = "addons,odoo/addons"; };
}

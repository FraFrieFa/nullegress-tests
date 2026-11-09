# Odoo 19 Community, packaged from source as a Nix derivation. This is the
# UNTRUSTED backend NullEgress isolates — it lives in the testkit, not the core.
{ pkgs }:
let
  pyEnv = pkgs.python3.withPackages (p: with p; [
    asn1crypto babel cbor2 chardet cryptography decorator docutils freezegun geoip2 gevent greenlet
    idna jinja2 libsass lxml lxml-html-clean markupsafe num2words ofxparse openpyxl passlib
    pillow polib psutil psycopg2 pydot pyopenssl pypdf pyserial python-ldap python-magic
    python-stdnum python-dateutil pytz pyusb qrcode reportlab requests rjsmin
    urllib3 vobject werkzeug xlrd xlsxwriter xlwt zeep setuptools
  ]);
in
pkgs.stdenv.mkDerivation {
  pname = "odoo";
  version = "19.0";
  src = pkgs.fetchFromGitHub {
    owner = "odoo";
    repo = "odoo";
    rev = "60657b50d171ddf84ab58717fdee5ac26031065b";
    hash = "sha256-xnet3C41on/N3F3q3k3X5wvrepsVuHfAm3zs5vtQL0g=";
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

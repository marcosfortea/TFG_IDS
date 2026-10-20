ATRIBUTOS_NUMERICOS = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]

DOMINIO_PROTO = ["tcp", "udp", "icmp", "unknown_transport"]

DOMINIO_CONN_STATE = ["S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH", "NONE"]

# Valores de service en la union de data/labeled/ddos_ventana_labeled.csv y
# data/labeled/benigno_1130_1330_labeled.csv (comas -> _), mas none y other
DOMINIO_SERVICE = [
    "dce_rpc",
    "dns",
    "ftp",
    "ftp-data",
    "gssapi_krb_smb",
    "gssapi_ntlm_smb",
    "gssapi_smb_dce_rpc",
    "gssapi_smb_krb",
    "http",
    "krb",
    "krb_gssapi_dce_rpc",
    "krb_gssapi_ldap_tcp",
    "krb_tcp",
    "ldap_tcp",
    "ldap_tcp_krb_gssapi",
    "ldap_udp",
    "ntp",
    "ssh",
    "ssl",
    "none",
    "other",
]

DOMINIO_CLASE = ["BENIGN", "DDoS"]

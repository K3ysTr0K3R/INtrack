import socket
import ssl
import re
import struct
from typing import Optional, Dict, Any, List, Tuple

SERVICE_SIGNATURES = {
    21: {
        'name': 'FTP',
        'patterns': [
            (rb'220[ \-]([^\r\n]+)', 'FTP Server'),
            (rb'vsFTPd ([0-9.]+)', 'vsFTPd'),
            (rb'ProFTPD ([0-9.]+)', 'ProFTPD'),
            (rb'Pure-FTPd ([0-9.]+)', 'Pure-FTPd'),
            (rb'FileZilla Server ([0-9.]+)', 'FileZilla Server'),
            (rb'Microsoft FTP Service', 'Microsoft IIS FTP'),
            (rb'WU-FTPD ([0-9.]+)', 'WU-FTPD'),
            (rb'Serv-U FTP Server v([0-9.]+)', 'Serv-U'),
            (rb'CrushFTP ([0-9.]+)', 'CrushFTP'),
            (rb'Titan FTP Server', 'Titan FTP Server'),
            (rb'NcFTPd', 'NcFTPd'),
        ]
    },
    22: {
        'name': 'SSH',
        'patterns': [
            (rb'SSH-([0-9.]+)-OpenSSH[_ ]([0-9.a-zA-Z]+)', 'SSH (OpenSSH)'),
            (rb'SSH-([0-9.]+)-([^\s]+)', 'SSH'),
            (rb'SSH-([0-9.]+)', 'SSH'),
            (rb'Dropbear v?([0-9.]+)', 'Dropbear SSH'),
            (rb'libssh[-_]([0-9.]+)', 'libssh'),
            (rb'RomSShell', 'RomSShell'),
            (rb'CoreFTP', 'CoreFTP SSH'),
        ]
    },
    23: {
        'name': 'Telnet',
        'patterns': [
            (rb'([^\r\n]+)', 'Telnet banner'),
        ]
    },
    25: {
        'name': 'SMTP',
        'patterns': [
            (rb'220[ \-]([^\r\n]+)', 'SMTP Server'),
            (rb'ESMTP ([^\s]+)', 'ESMTP'),
            (rb'Postfix', 'Postfix'),
            (rb'Exim ([0-9.]+)', 'Exim'),
            (rb'Sendmail ([0-9./]+)', 'Sendmail'),
            (rb'Microsoft ESMTP MAIL Service', 'Microsoft Exchange SMTP'),
            (rb'qmail', 'qmail'),
            (rb'Zimbra', 'Zimbra SMTP'),
            (rb'MailEnable', 'MailEnable'),
        ]
    },
    37: {
        'name': 'Time Protocol',
        'patterns': []
    },
    42: {
        'name': 'WINS',
        'patterns': []
    },
    53: {
        'name': 'DNS',
        'patterns': []
    },
    69: {
        'name': 'TFTP',
        'patterns': []
    },
    79: {
        'name': 'Finger',
        'patterns': [
            (rb'([^\r\n]+)', 'Finger banner'),
        ]
    },
    80: {
        'name': 'HTTP',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
            (rb'Apache/([0-9.]+)', 'Apache'),
            (rb'nginx/([0-9.]+)', 'nginx'),
            (rb'Microsoft-IIS/([0-9.]+)', 'IIS'),
            (rb'lighttpd/([0-9.]+)', 'lighttpd'),
            (rb'[Cc]addy', 'Caddy'),
            (rb'LiteSpeed', 'LiteSpeed'),
            (rb'Jetty\(([0-9.]+)', 'Jetty'),
            (rb'Tomcat', 'Apache Tomcat'),
            (rb'Werkzeug/([0-9.]+)', 'Werkzeug (Flask dev server)'),
            (rb'gunicorn/([0-9.]+)', 'Gunicorn'),
            (rb'openresty/([0-9.]+)', 'OpenResty'),
            (rb'cloudflare', 'Cloudflare'),
            (rb'AmazonS3', 'Amazon S3'),
            (rb'Kestrel', 'Kestrel (ASP.NET Core)'),
            (rb'X-Powered-By: PHP/([0-9.]+)', 'PHP'),
            (rb'X-Powered-By: ASP\.NET', 'ASP.NET'),
            (rb'X-AspNet-Version: ([0-9.]+)', 'ASP.NET'),
        ]
    },
    88: {
        'name': 'Kerberos',
        'patterns': []
    },
    102: {
        'name': 'MS Exchange / ISO-TSAP',
        'patterns': []
    },
    110: {
        'name': 'POP3',
        'patterns': [
            (rb'\+OK[ \-]([^\r\n]+)', 'POP3 Server'),
            (rb'POP3 ([^\s]+)', 'POP3'),
            (rb'Dovecot', 'Dovecot POP3'),
            (rb'Courier-IMAP', 'Courier POP3'),
        ]
    },
    111: {
        'name': 'RPCBind',
        'patterns': [
            (rb'([^\r\n]+)', 'RPCBind')
        ]
    },
    119: {
        'name': 'NNTP',
        'patterns': [
            (rb'200 ([^\r\n]+)', 'NNTP Server'),
            (rb'INN ([0-9.]+)', 'INN'),
        ]
    },
    123: {
        'name': 'NTP',
        'patterns': []
    },
    135: {
        'name': 'MSRPC',
        'patterns': []
    },
    137: {
        'name': 'NetBIOS Name Service',
        'patterns': []
    },
    139: {
        'name': 'NetBIOS Session Service / SMB',
        'patterns': []
    },
    143: {
        'name': 'IMAP',
        'patterns': [
            (rb'\* OK ([^\r\n]+)', 'IMAP Server'),
            (rb'IMAP4rev1', 'IMAP4rev1'),
            (rb'Dovecot', 'Dovecot IMAP'),
            (rb'Courier-IMAP', 'Courier IMAP'),
            (rb'Microsoft Exchange', 'Microsoft Exchange IMAP'),
        ]
    },
    161: {
        'name': 'SNMP',
        'patterns': []
    },
    179: {
        'name': 'BGP',
        'patterns': []
    },
    194: {
        'name': 'IRC',
        'patterns': [
            (rb'NOTICE AUTH :([^\r\n]+)', 'IRC Server'),
            (rb'UnrealIRCd', 'UnrealIRCd'),
            (rb'InspIRCd', 'InspIRCd'),
        ]
    },
    201: {
        'name': 'AppleTalk',
        'patterns': []
    },
    264: {
        'name': 'FW1/VPN1 (Check Point)',
        'patterns': []
    },
    311: {
        'name': 'Apple Mac OS X Server Admin',
        'patterns': []
    },
    389: {
        'name': 'LDAP',
        'patterns': []
    },
    427: {
        'name': 'SLP',
        'patterns': []
    },
    443: {
        'name': 'HTTPS',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
            (rb'Apache/([0-9.]+)', 'Apache'),
            (rb'nginx/([0-9.]+)', 'nginx'),
            (rb'Microsoft-IIS/([0-9.]+)', 'IIS'),
            (rb'cloudflare', 'Cloudflare'),
            (rb'LiteSpeed', 'LiteSpeed'),
            (rb'openresty/([0-9.]+)', 'OpenResty'),
        ]
    },
    445: {
        'name': 'SMB',
        'patterns': []
    },
    464: {
        'name': 'Kerberos Change/Set password',
        'patterns': []
    },
    465: {
        'name': 'SMTPS',
        'patterns': [
            (rb'220[ \-]([^\r\n]+)', 'SMTP Server'),
        ]
    },
    500: {
        'name': 'IKE/ISAKMP (IPsec VPN)',
        'patterns': []
    },
    513: {
        'name': 'rlogin',
        'patterns': []
    },
    514: {
        'name': 'Syslog',
        'patterns': []
    },
    515: {
        'name': 'LPD/LPR Printer',
        'patterns': []
    },
    520: {
        'name': 'RIP',
        'patterns': []
    },
    540: {
        'name': 'UUCP',
        'patterns': []
    },
    548: {
        'name': 'AFP (Apple Filing Protocol)',
        'patterns': []
    },
    554: {
        'name': 'RTSP',
        'patterns': [
            (rb'RTSP/([0-9.]+)', 'RTSP'),
            (rb'Server: ([^\r\n]+)', 'RTSP Server'),
        ]
    },
    587: {
        'name': 'SMTP (Submission)',
        'patterns': [
            (rb'220[ \-]([^\r\n]+)', 'SMTP Server'),
        ]
    },
    623: {
        'name': 'IPMI',
        'patterns': []
    },
    631: {
        'name': 'IPP (CUPS)',
        'patterns': [
            (rb'CUPS/([0-9.]+)', 'CUPS'),
            (rb'Server: ([^\r\n]+)', 'IPP Server'),
        ]
    },
    636: {
        'name': 'LDAPS',
        'patterns': []
    },
    873: {
        'name': 'rsync',
        'patterns': [
            (rb'@RSYNCD: ([0-9.]+)', 'rsync daemon'),
        ]
    },
    902: {
        'name': 'VMware Server / ESXi',
        'patterns': [
            (rb'220 VMware Authentication Daemon Version ([0-9.]+)', 'VMware Auth Daemon'),
        ]
    },
    989: {
        'name': 'FTPS (data)',
        'patterns': []
    },
    990: {
        'name': 'FTPS (control)',
        'patterns': [
            (rb'220[ \-]([^\r\n]+)', 'FTPS Server'),
        ]
    },
    993: {
        'name': 'IMAPS',
        'patterns': [
            (rb'\* OK ([^\r\n]+)', 'IMAP Server'),
        ]
    },
    995: {
        'name': 'POP3S',
        'patterns': [
            (rb'\+OK[ \-]([^\r\n]+)', 'POP3 Server'),
        ]
    },
    1080: {
        'name': 'SOCKS Proxy',
        'patterns': []
    },
    1099: {
        'name': 'Java RMI Registry',
        'patterns': []
    },
    1194: {
        'name': 'OpenVPN',
        'patterns': []
    },
    1234: {
        'name': 'VLC / HotLine (varies)',
        'patterns': []
    },
    1311: {
        'name': 'Dell OpenManage',
        'patterns': []
    },
    1352: {
        'name': 'Lotus Notes/Domino',
        'patterns': []
    },
    1433: {
        'name': 'MSSQL',
        'patterns': [
            (rb'Microsoft SQL Server', 'MSSQL'),
        ]
    },
    1434: {
        'name': 'MSSQL Monitor (UDP)',
        'patterns': []
    },
    1521: {
        'name': 'Oracle TNS',
        'patterns': [
            (rb'\(DESCRIPTION=', 'Oracle'),
            (rb'TNSLSNR for ([^\r\n:]+)', 'Oracle TNS Listener'),
        ]
    },
    1723: {
        'name': 'PPTP',
        'patterns': []
    },
    1883: {
        'name': 'MQTT',
        'patterns': []
    },
    2049: {
        'name': 'NFS',
        'patterns': []
    },
    2082: {
        'name': 'cPanel',
        'patterns': []
    },
    2083: {
        'name': 'cPanel (SSL)',
        'patterns': []
    },
    2086: {
        'name': 'WHM',
        'patterns': []
    },
    2087: {
        'name': 'WHM (SSL)',
        'patterns': []
    },
    2181: {
        'name': 'ZooKeeper',
        'patterns': [
            (rb'Zookeeper version: ([0-9.]+)', 'ZooKeeper'),
        ]
    },
    2222: {
        'name': 'SSH (alt) / DirectAdmin',
        'patterns': [
            (rb'SSH-([0-9.]+)-([^\s]+)', 'SSH (alt port)'),
        ]
    },
    2375: {
        'name': 'Docker (unencrypted API)',
        'patterns': [
            (rb'"ApiVersion":"([0-9.]+)"', 'Docker API'),
            (rb'Docker/([0-9.]+)', 'Docker'),
        ]
    },
    2376: {
        'name': 'Docker (TLS API)',
        'patterns': []
    },
    2483: {
        'name': 'Oracle DB (unencrypted)',
        'patterns': []
    },
    2484: {
        'name': 'Oracle DB (SSL)',
        'patterns': []
    },
    3000: {
        'name': 'Dev HTTP (Node/Grafana/Rails common default)',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
            (rb'X-Grafana-Version: ([0-9.]+)', 'Grafana'),
        ]
    },
    3128: {
        'name': 'Squid Proxy',
        'patterns': [
            (rb'Server: squid/([0-9.]+)', 'Squid'),
            (rb'squid/([0-9.]+)', 'Squid'),
        ]
    },
    3260: {
        'name': 'iSCSI',
        'patterns': []
    },
    3268: {
        'name': 'Global Catalog (LDAP)',
        'patterns': []
    },
    3269: {
        'name': 'Global Catalog (LDAPS)',
        'patterns': []
    },
    3306: {
        'name': 'MySQL',
        'patterns': [
            (rb'([0-9]+\.[0-9]+\.[0-9]+)\-MariaDB', 'MariaDB'),
            (rb'([0-9.]+)\-', 'MySQL'),
            (rb'mysql_native_password', 'MySQL'),
            (rb'caching_sha2_password', 'MySQL 8+'),
        ]
    },
    3389: {
        'name': 'RDP',
        'patterns': []
    },
    3690: {
        'name': 'Subversion (SVN)',
        'patterns': [
            (rb'\( success \( ([0-9]+) ([0-9]+) \)', 'SVN Server'),
        ]
    },
    4369: {
        'name': 'EPMD (Erlang Port Mapper / RabbitMQ)',
        'patterns': []
    },
    4506: {
        'name': 'SaltStack',
        'patterns': []
    },
    4664: {
        'name': 'Google Desktop Search',
        'patterns': []
    },
    4848: {
        'name': 'GlassFish Admin',
        'patterns': []
    },
    5000: {
        'name': 'HTTP-Alt / Flask default / UPnP / Synology',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
        ]
    },
    5044: {
        'name': 'Logstash Beats',
        'patterns': []
    },
    5060: {
        'name': 'SIP',
        'patterns': [
            (rb'SIP/([0-9.]+)', 'SIP'),
            (rb'Server: ([^\r\n]+)', 'SIP Server'),
        ]
    },
    5061: {
        'name': 'SIP-TLS',
        'patterns': []
    },
    5222: {
        'name': 'XMPP (Jabber)',
        'patterns': [
            (rb'<stream:stream[^>]*>', 'XMPP Server'),
        ]
    },
    5269: {
        'name': 'XMPP Server-to-Server',
        'patterns': []
    },
    5353: {
        'name': 'mDNS',
        'patterns': []
    },
    5432: {
        'name': 'PostgreSQL',
        'patterns': [
            (rb'PostgreSQL ([0-9.]+)', 'PostgreSQL'),
            (rb'FATAL', 'PostgreSQL (auth response)'),
        ]
    },
    5601: {
        'name': 'Kibana',
        'patterns': [
            (rb'kbn-version: ([0-9.]+)', 'Kibana'),
        ]
    },
    5672: {
        'name': 'AMQP (RabbitMQ)',
        'patterns': [
            (rb'AMQP', 'RabbitMQ/AMQP'),
        ]
    },
    5900: {
        'name': 'VNC',
        'patterns': [
            (rb'RFB ([0-9.]+)', 'VNC'),
            (rb'RFB (\d{3}\.\d{3})', 'VNC (RFB protocol)'),
        ]
    },
    5901: {
        'name': 'VNC (display :1)',
        'patterns': [
            (rb'RFB ([0-9.]+)', 'VNC'),
        ]
    },
    5984: {
        'name': 'CouchDB',
        'patterns': [
            (rb'"couchdb":"Welcome"', 'CouchDB'),
            (rb'"version":"([0-9.]+)"', 'CouchDB'),
        ]
    },
    6000: {
        'name': 'X11',
        'patterns': []
    },
    6082: {
        'name': 'Varnish Admin',
        'patterns': []
    },
    6379: {
        'name': 'Redis',
        'patterns': [
            (rb'\+OK', 'Redis'),
            (rb'redis_version:([0-9.]+)', 'Redis'),
            (rb'-NOAUTH', 'Redis (auth required)'),
            (rb'-ERR unknown command', 'Redis'),
        ]
    },
    6443: {
        'name': 'Kubernetes API Server',
        'patterns': [
            (rb'"gitVersion":"([^"]+)"', 'Kubernetes'),
        ]
    },
    6660: {
        'name': 'IRC (alt)',
        'patterns': []
    },
    7001: {
        'name': 'WebLogic',
        'patterns': [
            (rb'WebLogic Server', 'Oracle WebLogic'),
        ]
    },
    7077: {
        'name': 'Apache Spark Master',
        'patterns': []
    },
    7199: {
        'name': 'Cassandra JMX',
        'patterns': []
    },
    7474: {
        'name': 'Neo4j HTTP',
        'patterns': [
            (rb'"neo4j_version" : "([0-9.]+)"', 'Neo4j'),
            (rb'Neo4j/([0-9.]+)', 'Neo4j'),
        ]
    },
    7687: {
        'name': 'Neo4j Bolt',
        'patterns': []
    },
    8000: {
        'name': 'HTTP-Alt (dev servers)',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
            (rb'SimpleHTTP/([0-9.]+)', 'Python SimpleHTTPServer'),
        ]
    },
    8009: {
        'name': 'AJP (Tomcat)',
        'patterns': []
    },
    8020: {
        'name': 'Hadoop HDFS NameNode',
        'patterns': []
    },
    8069: {
        'name': 'Odoo',
        'patterns': []
    },
    8080: {
        'name': 'HTTP-Alt',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
            (rb'Apache Tomcat/([0-9.]+)', 'Apache Tomcat'),
            (rb'Jenkins', 'Jenkins'),
            (rb'X-Jenkins: ([0-9.]+)', 'Jenkins'),
        ]
    },
    8081: {
        'name': 'HTTP-Alt (Nexus/Artifactory common)',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
            (rb'Nexus/([0-9.]+)', 'Sonatype Nexus'),
        ]
    },
    8086: {
        'name': 'InfluxDB',
        'patterns': [
            (rb'X-Influxdb-Version: ([0-9.]+)', 'InfluxDB'),
        ]
    },
    8088: {
        'name': 'Hadoop YARN ResourceManager',
        'patterns': []
    },
    8161: {
        'name': 'ActiveMQ Admin',
        'patterns': [
            (rb'ActiveMQ', 'Apache ActiveMQ'),
        ]
    },
    8181: {
        'name': 'HTTP-Alt / GlassFish',
        'patterns': []
    },
    8200: {
        'name': 'HashiCorp Vault',
        'patterns': [
            (rb'"version":"([0-9.]+)"', 'Vault'),
        ]
    },
    8222: {
        'name': 'NATS Monitoring',
        'patterns': []
    },
    8300: {
        'name': 'Consul (Server RPC)',
        'patterns': []
    },
    8443: {
        'name': 'HTTPS-Alt',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
        ]
    },
    8500: {
        'name': 'Consul HTTP API',
        'patterns': [
            (rb'"Version": "([0-9.]+)"', 'Consul'),
        ]
    },
    8529: {
        'name': 'ArangoDB',
        'patterns': []
    },
    8600: {
        'name': 'Consul DNS',
        'patterns': []
    },
    8649: {
        'name': 'Ganglia',
        'patterns': []
    },
    8686: {
        'name': 'JMX Remote',
        'patterns': []
    },
    8888: {
        'name': 'HTTP-Alt / Jupyter Notebook',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
            (rb'jupyter', 'Jupyter Notebook'),
        ]
    },
    9000: {
        'name': 'PHP-FPM / SonarQube / Portainer',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Web Server'),
        ]
    },
    9042: {
        'name': 'Cassandra (native transport)',
        'patterns': []
    },
    9090: {
        'name': 'Prometheus',
        'patterns': [
            (rb'Prometheus', 'Prometheus'),
        ]
    },
    9092: {
        'name': 'Kafka',
        'patterns': []
    },
    9100: {
        'name': 'Node Exporter / RAW Printer',
        'patterns': [
            (rb'# HELP', 'Prometheus Node Exporter'),
        ]
    },
    9160: {
        'name': 'Cassandra (Thrift, legacy)',
        'patterns': []
    },
    9200: {
        'name': 'Elasticsearch',
        'patterns': [
            (rb'"number" : "([0-9.]+)"', 'Elasticsearch'),
            (rb'"version" : \{[^}]*"number" : "([0-9.]+)"', 'Elasticsearch'),
            (rb'"cluster_name"', 'Elasticsearch'),
        ]
    },
    9300: {
        'name': 'Elasticsearch (transport)',
        'patterns': []
    },
    9418: {
        'name': 'Git (git:// protocol)',
        'patterns': []
    },
    9999: {
        'name': 'JMX/Java Debug (common alt)',
        'patterns': []
    },
    10000: {
        'name': 'Webmin',
        'patterns': [
            (rb'Server: MiniServ/([0-9.]+)', 'Webmin'),
            (rb'MiniServ/([0-9.]+)', 'Webmin'),
        ]
    },
    10250: {
        'name': 'Kubernetes Kubelet API',
        'patterns': []
    },
    10255: {
        'name': 'Kubernetes Kubelet (read-only, legacy)',
        'patterns': []
    },
    11211: {
        'name': 'Memcached',
        'patterns': [
            (rb'VERSION ([0-9.]+)', 'Memcached'),
            (rb'STAT version ([0-9.]+)', 'Memcached'),
        ]
    },
    15672: {
        'name': 'RabbitMQ Management',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'RabbitMQ Management'),
        ]
    },
    16379: {
        'name': 'Redis Cluster Bus',
        'patterns': []
    },
    17000: {
        'name': 'Oracle DB (alt)',
        'patterns': []
    },
    18080: {
        'name': 'Monero / Cryptonote RPC (common)',
        'patterns': []
    },
    19999: {
        'name': 'Netdata',
        'patterns': [
            (rb'Server: ([^\r\n]+)', 'Netdata'),
        ]
    },
    20000: {
        'name': 'DNP3 (SCADA)',
        'patterns': []
    },
    24800: {
        'name': 'Synergy',
        'patterns': []
    },
    25565: {
        'name': 'Minecraft Server',
        'patterns': []
    },
    27017: {
        'name': 'MongoDB',
        'patterns': [
            (rb'MongoDB ([0-9.]+)', 'MongoDB'),
            (rb'"version" : "([0-9.]+)"', 'MongoDB'),
            (rb'ismaster', 'MongoDB'),
        ]
    },
    27018: {
        'name': 'MongoDB (shard)',
        'patterns': []
    },
    27019: {
        'name': 'MongoDB (config server)',
        'patterns': []
    },
    28015: {
        'name': 'RethinkDB',
        'patterns': []
    },
    28017: {
        'name': 'MongoDB HTTP status interface',
        'patterns': [
            (rb'MongoDB', 'MongoDB (HTTP interface)'),
        ]
    },
    50000: {
        'name': 'DB2',
        'patterns': []
    },
    50070: {
        'name': 'Hadoop HDFS NameNode Web UI (legacy)',
        'patterns': []
    },
    61616: {
        'name': 'ActiveMQ OpenWire',
        'patterns': [
            (rb'ActiveMQ', 'Apache ActiveMQ'),
        ]
    },
}

EXTENDED_SIGNATURES = {
    7: {'name': 'Echo', 'patterns': []},
    9: {'name': 'Discard', 'patterns': []},
    13: {'name': 'Daytime', 'patterns': [(rb'([^\r\n]+)', 'Daytime banner')]},
    17: {'name': 'QOTD', 'patterns': [(rb'([^\r\n]+)', 'QOTD banner')]},
    19: {'name': 'Chargen', 'patterns': []},
    43: {'name': 'WHOIS', 'patterns': [(rb'([^\r\n]+)', 'WHOIS banner')]},
    49: {'name': 'TACACS', 'patterns': []},
    70: {'name': 'Gopher', 'patterns': []},
    77: {'name': 'RJE (private)', 'patterns': []},
    87: {'name': 'Link (unofficial)', 'patterns': []},
    95: {'name': 'SUPDUP', 'patterns': []},
    101: {'name': 'NIC Host Name', 'patterns': []},
    105: {'name': 'CCSO Nameserver', 'patterns': []},
    107: {'name': 'Remote Telnet', 'patterns': []},
    109: {'name': 'POP2', 'patterns': [(rb'\+ ([^\r\n]+)', 'POP2 Server')]},
    113: {'name': 'Ident/Auth', 'patterns': [(rb'([^\r\n]+)', 'Ident response')]},
    115: {'name': 'SFTP (legacy Simple FTP)', 'patterns': []},
    117: {'name': 'UUCP-Path', 'patterns': []},
    118: {'name': 'SQL Services', 'patterns': []},
    137: {'name': 'NetBIOS Name Service', 'patterns': []},
    150: {'name': 'SQL-NET', 'patterns': []},
    156: {'name': 'SQL Service', 'patterns': []},
    158: {'name': 'PC Mail Server', 'patterns': []},
    170: {'name': 'Network PostScript (print)', 'patterns': []},
    175: {'name': 'VMNET', 'patterns': []},
    177: {'name': 'XDMCP', 'patterns': []},
    178: {'name': 'NextStep Window Server', 'patterns': []},
    191: {'name': 'Prospero', 'patterns': []},
    199: {'name': 'SMUX', 'patterns': []},
    210: {'name': 'Z39.50', 'patterns': []},
    213: {'name': 'IPX', 'patterns': []},
    218: {'name': 'MPP (Netix Message Posting Protocol)', 'patterns': []},
    220: {'name': 'IMAP3', 'patterns': [(rb'\* OK ([^\r\n]+)', 'IMAP3 Server')]},
    259: {'name': 'ESRO', 'patterns': []},
    262: {'name': 'Arcisdms', 'patterns': []},
    280: {'name': 'HTTP-MGMT', 'patterns': [(rb'Server: ([^\r\n]+)', 'HTTP Mgmt')]},
    308: {'name': 'Novastor Backup', 'patterns': []},
    318: {'name': 'PKIX-TIMESTAMP', 'patterns': []},
    323: {'name': 'IMMP', 'patterns': []},
    366: {'name': 'ODMR/On-Demand Mail Relay', 'patterns': []},
    369: {'name': 'Rpc2portmap', 'patterns': []},
    370: {'name': 'Codaauth2', 'patterns': []},
    371: {'name': 'ClearCase', 'patterns': []},
    383: {'name': 'HP data alarm manager', 'patterns': []},
    384: {'name': 'A Remote Network Server System', 'patterns': []},
    387: {'name': 'AURP (AppleTalk Update-based Routing)', 'patterns': []},
    401: {'name': 'UPS (Uninterruptible Power Supply)', 'patterns': []},
    402: {'name': 'Genie (Unisys)', 'patterns': []},
    404: {'name': 'NCP (multiplex)', 'patterns': []},
    411: {'name': 'Direct Connect Hub', 'patterns': [(rb'\$Lock ([^\|\r\n]+)', 'DC Hub')]},
    412: {'name': 'Direct Connect (TLS)', 'patterns': []},
    420: {'name': 'SMPTE', 'patterns': []},
    425: {'name': 'ICAD', 'patterns': []},
    433: {'name': 'NNSP', 'patterns': []},
    434: {'name': 'Mobile IP-Agent', 'patterns': []},
    435: {'name': 'MPTN', 'patterns': []},
    444: {'name': 'SNPP (Simple Network Paging Protocol)', 'patterns': []},
    445: {'name': 'SMB/CIFS', 'patterns': []},
    446: {'name': 'DDM-RDB', 'patterns': []},
    447: {'name': 'DDM-Dist', 'patterns': []},
    448: {'name': 'DDM-SSL', 'patterns': []},
    458: {'name': 'AppleQTC (QuickTime)', 'patterns': []},
    464: {'name': 'Kerberos Change/Set Password', 'patterns': []},
    468: {'name': 'Photuris', 'patterns': []},
    475: {'name': 'TCPNETHASPSRV (HASP license manager)', 'patterns': []},
    481: {'name': 'DVS', 'patterns': []},
    484: {'name': 'ESRO-gen', 'patterns': []},
    487: {'name': 'AED-512 emulation', 'patterns': []},
    488: {'name': 'GSS-HTTP', 'patterns': []},
    496: {'name': 'PIM-RP-DISC', 'patterns': []},
    497: {'name': 'Dantz Retrospect', 'patterns': []},
    500: {'name': 'IKE/ISAKMP (IPsec)', 'patterns': []},
    502: {'name': 'Modbus TCP (ICS/SCADA)', 'patterns': []},
    503: {'name': 'CITRIX-ICA (alt)', 'patterns': []},
    505: {'name': 'ACCESSBUILDER', 'patterns': []},
    512: {'name': 'exec/comsat/biff', 'patterns': []},
    513: {'name': 'rlogin/who', 'patterns': []},
    514: {'name': 'shell/syslog', 'patterns': []},
    515: {'name': 'LPD/LPR Printer', 'patterns': []},
    517: {'name': 'talk', 'patterns': []},
    518: {'name': 'ntalk', 'patterns': []},
    519: {'name': 'UTIME', 'patterns': []},
    524: {'name': 'NCP (NetWare Core Protocol)', 'patterns': []},
    525: {'name': 'timed/timeserver', 'patterns': []},
    526: {'name': 'tempo/newdate', 'patterns': []},
    530: {'name': 'RPC (courier)', 'patterns': []},
    531: {'name': 'conference/AOL IM', 'patterns': []},
    532: {'name': 'netnews', 'patterns': []},
    533: {'name': 'netwall', 'patterns': []},
    538: {'name': 'GDOMAP', 'patterns': []},
    539: {'name': 'Apertus Technologies Load Determination', 'patterns': []},
    546: {'name': 'DHCPv6 Client', 'patterns': []},
    547: {'name': 'DHCPv6 Server', 'patterns': []},
    550: {'name': 'new-rwho', 'patterns': []},
    555: {'name': 'phone / dsf', 'patterns': []},
    556: {'name': 'remotefs', 'patterns': []},
    560: {'name': 'rmonitor', 'patterns': []},
    561: {'name': 'monitor', 'patterns': []},
    563: {'name': 'NNTPS', 'patterns': [(rb'200 ([^\r\n]+)', 'NNTPS Server')]},
    564: {'name': '9PFS (Plan 9)', 'patterns': []},
    565: {'name': 'whoami', 'patterns': []},
    568: {'name': 'MeterMaid', 'patterns': []},
    569: {'name': 'MSExchangeRouting', 'patterns': []},
    570: {'name': 'demon (Sun)', 'patterns': []},
    571: {'name': 'MeterMaid (alt)', 'patterns': []},
    593: {'name': 'HTTP-RPC-EPMAP (DCOM)', 'patterns': []},
    596: {'name': 'SMSD', 'patterns': []},
    598: {'name': 'SCO Web Server Manager (SSL)', 'patterns': []},
    599: {'name': 'ESRO-EMSDP', 'patterns': []},
    601: {'name': 'Reliable Syslog', 'patterns': []},
    604: {'name': 'TUNNEL', 'patterns': []},
    605: {'name': 'SoftPC', 'patterns': []},
    606: {'name': 'Unify/URM', 'patterns': []},
    607: {'name': 'nqs', 'patterns': []},
    608: {'name': 'sift-uft', 'patterns': []},
    609: {'name': 'npmp-trap', 'patterns': []},
    610: {'name': 'npmp-local', 'patterns': []},
    611: {'name': 'npmp-gui', 'patterns': []},
    612: {'name': 'HMMP-Ind', 'patterns': []},
    613: {'name': 'HMMP-Op', 'patterns': []},
    614: {'name': 'SSHELL (SSL Shell)', 'patterns': []},
    615: {'name': 'SCO-Inetmgr', 'patterns': []},
    616: {'name': 'SCO-Sysmgr', 'patterns': []},
    617: {'name': 'SCO-Dtmgr', 'patterns': []},
    618: {'name': 'Dei-ICDA', 'patterns': []},
    619: {'name': 'Compaq-EVM', 'patterns': []},
    620: {'name': 'SCO-Websrvrmgr', 'patterns': []},
    625: {'name': 'Apple DirectoryServices (DSMLv2)', 'patterns': []},
    626: {'name': 'ASIA (Apple Serial Number)', 'patterns': []},
    627: {'name': 'PassGo Tivoli', 'patterns': []},
    628: {'name': 'QMQP', 'patterns': []},
    631: {'name': 'IPP (CUPS)', 'patterns': [(rb'CUPS/([0-9.]+)', 'CUPS'), (rb'Server: ([^\r\n]+)', 'IPP Server')]},
    632: {'name': 'BMPP', 'patterns': []},
    633: {'name': 'Servistator', 'patterns': []},
    635: {'name': 'RLZ-DBase', 'patterns': []},
    636: {'name': 'LDAPS', 'patterns': []},
    639: {'name': 'MSDP (Multicast Source Discovery)', 'patterns': []},
    641: {'name': 'LISTEN (RFA)', 'patterns': []},
    643: {'name': 'SANity', 'patterns': []},
    646: {'name': 'LDP (MPLS Label Distribution)', 'patterns': []},
    647: {'name': 'DHCP Failover', 'patterns': []},
    648: {'name': 'RRP (Registry Registrar Protocol)', 'patterns': []},
    651: {'name': 'IEEE MMS', 'patterns': []},
    653: {'name': 'REPScmd', 'patterns': []},
    654: {'name': 'AODV', 'patterns': []},
    655: {'name': 'Tinc VPN', 'patterns': []},
    657: {'name': 'IBM RMC (Resource Monitoring)', 'patterns': []},
    660: {'name': 'Mac OS X Server Admin', 'patterns': []},
    666: {'name': 'Doom (id Software)', 'patterns': []},
    674: {'name': 'ACAP', 'patterns': []},
    691: {'name': 'MS Exchange Routing', 'patterns': []},
    694: {'name': 'HA Cluster (Linux-HA)', 'patterns': []},
    695: {'name': 'IEEE-MMS-SSL', 'patterns': []},
    696: {'name': 'RUSHD', 'patterns': []},
    698: {'name': 'OLSR (Optimized Link State Routing)', 'patterns': []},
    700: {'name': 'EPP (Extensible Provisioning Protocol)', 'patterns': []},
    701: {'name': 'LMP (Link Mgmt Protocol)', 'patterns': []},
    706: {'name': 'SILC', 'patterns': []},
    711: {'name': 'Cisco TDP', 'patterns': []},
    712: {'name': 'TBRPF', 'patterns': []},
    720: {'name': 'SMQP', 'patterns': []},
    749: {'name': 'Kerberos Admin', 'patterns': []},
    750: {'name': 'kerberos-iv / loadav', 'patterns': []},
    751: {'name': 'kerberos_master', 'patterns': []},
    754: {'name': 'krb-prop / tell', 'patterns': []},
    760: {'name': 'krbupdate/ns / krb524', 'patterns': []},
    765: {'name': 'webster', 'patterns': []},
    767: {'name': 'phonebook', 'patterns': []},
    775: {'name': 'moira_update', 'patterns': []},
    777: {'name': 'multiling HTTP / Netscape server admin', 'patterns': []},
    778: {'name': 'moira_ureg', 'patterns': []},
    780: {'name': 'wpgs', 'patterns': []},
    800: {'name': 'mdbs_daemon', 'patterns': []},
    801: {'name': 'device (Apple Device Mgmt)', 'patterns': []},
    810: {'name': 'FCP-Udp', 'patterns': []},
    828: {'name': 'ITM-MCELL-S', 'patterns': []},
    829: {'name': 'PKIX-3-CA-RA', 'patterns': []},
    847: {'name': 'DHCP Failover 2', 'patterns': []},
    848: {'name': 'GDOI (Group Domain of Interpretation)', 'patterns': []},
    860: {'name': 'iSCSI (RFC 3720)', 'patterns': []},
    861: {'name': 'OWAMP-Control', 'patterns': []},
    862: {'name': 'TWAMP-Control', 'patterns': []},
    873: {'name': 'rsync', 'patterns': [(rb'@RSYNCD: ([0-9.]+)', 'rsync daemon')]},
    880: {'name': 'HTTP-Alt (unofficial)', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server')]},
    888: {'name': 'CDDBP / Accessbuilder', 'patterns': []},
    898: {'name': 'Sun Web Console (Solaris)', 'patterns': []},
    900: {'name': 'OMG Initial Refs / VMware VNC', 'patterns': []},
    901: {'name': 'Samba SWAT / VMware', 'patterns': [(rb'Server: ([^\r\n]+)', 'SWAT/Web')]},
    902: {'name': 'VMware Server / ESXi', 'patterns': [(rb'220 VMware Authentication Daemon Version ([0-9.]+)', 'VMware Auth Daemon')]},
    903: {'name': 'VMware Auth (alt)', 'patterns': []},
    910: {'name': 'kink (Kerberized IKE)', 'patterns': []},
    911: {'name': 'Xact Backup', 'patterns': []},
    912: {'name': 'VMware Server Management UI', 'patterns': []},
    981: {'name': 'Remote HTTPS Mgmt (SonicWall/Check Point)', 'patterns': []},
    987: {'name': 'MICROSOFT-DS (alt)', 'patterns': []},
    989: {'name': 'FTPS (data)', 'patterns': []},
    990: {'name': 'FTPS (control)', 'patterns': [(rb'220[ \-]([^\r\n]+)', 'FTPS Server')]},
    991: {'name': 'NAS (Netnews Admin System)', 'patterns': []},
    992: {'name': 'TELNETS', 'patterns': []},
    993: {'name': 'IMAPS', 'patterns': [(rb'\* OK ([^\r\n]+)', 'IMAP Server')]},
    994: {'name': 'IRCS', 'patterns': []},
    995: {'name': 'POP3S', 'patterns': [(rb'\+OK[ \-]([^\r\n]+)', 'POP3 Server')]},
    999: {'name': 'ScimoreDB / Garena', 'patterns': []},
    1010: {'name': 'ThinLinc (Cendio)', 'patterns': []},
    1025: {'name': 'MS RPC (dynamic) / NFS-or-IIS', 'patterns': []},
    1026: {'name': 'MS RPC (dynamic)', 'patterns': []},
    1027: {'name': 'MS RPC (dynamic)', 'patterns': []},
    1029: {'name': 'MS RPC / Solaris ttdbserv', 'patterns': []},
    1080: {'name': 'SOCKS Proxy', 'patterns': []},
    1085: {'name': 'WebObjects', 'patterns': []},
    1098: {'name': 'Java RMI Activation', 'patterns': []},
    1099: {'name': 'Java RMI Registry', 'patterns': []},
    1101: {'name': 'PT2-discover', 'patterns': []},
    1109: {'name': 'KPOP (Kerberos POP)', 'patterns': []},
    1112: {'name': 'msql (miniSQL)', 'patterns': []},
    1129: {'name': 'Cadis / Perceptive Automation Indigo', 'patterns': []},
    1155: {'name': 'Network File Access', 'patterns': []},
    1158: {'name': 'Oracle Names Server', 'patterns': []},
    1167: {'name': 'Phone (Cisco)', 'patterns': []},
    1169: {'name': 'Tripwire', 'patterns': []},
    1174: {'name': 'FlashFiler', 'patterns': []},
    1183: {'name': 'LL Manager', 'patterns': []},
    1194: {'name': 'OpenVPN', 'patterns': []},
    1200: {'name': 'SCOL', 'patterns': []},
    1214: {'name': 'Kazaa / FastTrack P2P', 'patterns': []},
    1215: {'name': 'Scriptview Network', 'patterns': []},
    1220: {'name': 'QT SERVER ADMIN', 'patterns': []},
    1234: {'name': 'VLC HTTP / Infoseek Search Agent', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server')]},
    1241: {'name': 'Nessus / SSL Client Auth Port', 'patterns': []},
    1248: {'name': 'Hermes', 'patterns': []},
    1270: {'name': 'SCOM/Microsoft Ops Manager', 'patterns': []},
    1311: {'name': 'Dell OpenManage HTTPS', 'patterns': []},
    1337: {'name': 'Menandmice DNS/WASTE', 'patterns': []},
    1344: {'name': 'ICAP (Internet Content Adaptation)', 'patterns': []},
    1352: {'name': 'Lotus Notes/Domino', 'patterns': []},
    1414: {'name': 'IBM MQ Series', 'patterns': []},
    1417: {'name': 'Timbuktu (Timbuktu Remote)', 'patterns': []},
    1433: {'name': 'MSSQL', 'patterns': [(rb'Microsoft SQL Server', 'MSSQL')]},
    1434: {'name': 'MSSQL Monitor (UDP)', 'patterns': []},
    1494: {'name': 'Citrix ICA / MetaFrame', 'patterns': []},
    1500: {'name': 'NetGuru Server / VLSI License', 'patterns': []},
    1503: {'name': 'H.323 (NetMeeting)', 'patterns': []},
    1512: {'name': 'WINS (Microsoft)', 'patterns': []},
    1515: {'name': 'ifor-protocol', 'patterns': []},
    1521: {'name': 'Oracle TNS', 'patterns': [(rb'\(DESCRIPTION=', 'Oracle'), (rb'TNSLSNR for ([^\r\n:]+)', 'Oracle TNS Listener')]},
    1524: {'name': 'ingreslock (common backdoor shell port)', 'patterns': []},
    1533: {'name': 'Sametime (IBM)', 'patterns': []},
    1547: {'name': 'Laplink', 'patterns': []},
    1550: {'name': 'Gadu-Gadu (multiplexer)', 'patterns': []},
    1583: {'name': 'Simba CS', 'patterns': []},
    1589: {'name': 'Cisco VQP/VLAN Query', 'patterns': []},
    1594: {'name': '3Com AMP3', 'patterns': []},
    1600: {'name': 'Shivadiscovery', 'patterns': []},
    1604: {'name': 'Citrix MetaFrame ICA Browser', 'patterns': []},
    1701: {'name': 'L2TP', 'patterns': []},
    1707: {'name': 'L2F/L2TP', 'patterns': []},
    1723: {'name': 'PPTP', 'patterns': []},
    1741: {'name': 'CiscoWorks 2000', 'patterns': []},
    1755: {'name': 'MS Media Services (WMS)', 'patterns': []},
    1761: {'name': 'CFT (Computer File Transfer)', 'patterns': []},
    1782: {'name': 'Hp-hcip', 'patterns': []},
    1801: {'name': 'MSMQ (Microsoft Message Queuing)', 'patterns': []},
    1812: {'name': 'RADIUS Auth', 'patterns': []},
    1813: {'name': 'RADIUS Accounting', 'patterns': []},
    1863: {'name': 'MSNP (MSN Messenger)', 'patterns': []},
    1880: {'name': 'Node-RED', 'patterns': [(rb'Server: ([^\r\n]+)', 'Node-RED')]},
    1883: {'name': 'MQTT', 'patterns': []},
    1900: {'name': 'UPnP/SSDP', 'patterns': []},
    1935: {'name': 'RTMP (Flash Media)', 'patterns': [(rb'Server: ([^\r\n]+)', 'RTMP Server')]},
    1962: {'name': 'BioNet PICP', 'patterns': []},
    1967: {'name': 'Cisco IP SLA', 'patterns': []},
    1984: {'name': 'BB (Big Brother monitoring)', 'patterns': []},
    1998: {'name': 'Cisco X.25 service (XOT)', 'patterns': []},
    2000: {'name': 'Cisco SCCP / OpenWebNet', 'patterns': []},
    2001: {'name': 'Cisco Mgmt (dc)', 'patterns': []},
    2002: {'name': 'Globe (Cisco)', 'patterns': []},
    2003: {'name': 'Graphite (carbon plaintext)', 'patterns': []},
    2004: {'name': 'Graphite (carbon pickle)', 'patterns': []},
    2020: {'name': 'Xinupageserver / IBM zVM', 'patterns': []},
    2049: {'name': 'NFS', 'patterns': []},
    2064: {'name': 'DLSw (Data Link Switching)', 'patterns': []},
    2067: {'name': 'DLSw', 'patterns': []},
    2074: {'name': 'Vrtstrapserver (Veritas)', 'patterns': []},
    2082: {'name': 'cPanel', 'patterns': []},
    2083: {'name': 'cPanel (SSL)', 'patterns': []},
    2086: {'name': 'WHM', 'patterns': []},
    2087: {'name': 'WHM (SSL)', 'patterns': []},
    2095: {'name': 'cPanel Webmail', 'patterns': []},
    2096: {'name': 'cPanel Webmail (SSL)', 'patterns': []},
    2100: {'name': 'Oracle FTP (Amiga)', 'patterns': []},
    2103: {'name': 'MS Zone / Cluster mgmt', 'patterns': []},
    2105: {'name': 'MS-Rome / Eklogin', 'patterns': []},
    2121: {'name': 'CCProxy FTP / alt FTP', 'patterns': [(rb'220[ \-]([^\r\n]+)', 'FTP Server')]},
    2135: {'name': 'GRID FTP / MS-RPC', 'patterns': []},
    2144: {'name': 'LV-Ferraro (LiveVault)', 'patterns': []},
    2160: {'name': 'APCPCNS', 'patterns': []},
    2161: {'name': 'APC PowerNet', 'patterns': []},
    2181: {'name': 'ZooKeeper', 'patterns': [(rb'Zookeeper version: ([0-9.]+)', 'ZooKeeper')]},
    2196: {'name': 'Airport Admin (Apple)', 'patterns': []},
    2210: {'name': 'MSDP', 'patterns': []},
    2222: {'name': 'SSH (alt) / DirectAdmin', 'patterns': [(rb'SSH-([0-9.]+)-([^\s]+)', 'SSH (alt port)')]},
    2251: {'name': 'DNP-SEC', 'patterns': []},
    2260: {'name': 'Apani Networks CTL', 'patterns': []},
    2302: {'name': 'ArmA / Halo Multiplayer', 'patterns': []},
    2323: {'name': 'Telnet (alt) / IoT malware target', 'patterns': []},
    2362: {'name': 'DIGIMAN', 'patterns': []},
    2375: {'name': 'Docker (unencrypted API)', 'patterns': [(rb'"ApiVersion":"([0-9.]+)"', 'Docker API'), (rb'Docker/([0-9.]+)', 'Docker')]},
    2376: {'name': 'Docker (TLS API)', 'patterns': []},
    2379: {'name': 'etcd client', 'patterns': [(rb'"etcdserver":"([0-9.]+)"', 'etcd')]},
    2380: {'name': 'etcd peer', 'patterns': []},
    2381: {'name': 'Compaq HTTPS Mgmt', 'patterns': []},
    2401: {'name': 'CVSpserver (CVS)', 'patterns': [(rb'([^\r\n]+)', 'CVS pserver banner')]},
    2427: {'name': 'MGCP Gateway', 'patterns': []},
    2447: {'name': 'OpenType Font Cache (ovsdb?)', 'patterns': []},
    2456: {'name': 'ALTAV-TUNNEL', 'patterns': []},
    2483: {'name': 'Oracle DB (unencrypted)', 'patterns': []},
    2484: {'name': 'Oracle DB (SSL)', 'patterns': []},
    2500: {'name': 'RTSserver', 'patterns': []},
    2601: {'name': 'Zebra/Quagga/FRR routing daemon (vty)', 'patterns': [(rb'Password: ', 'Zebra/Quagga vty')]},
    2604: {'name': 'Zebra/Quagga BGPD (vty)', 'patterns': []},
    2605: {'name': 'Zebra/Quagga RIPD (vty)', 'patterns': []},
    2628: {'name': 'DICT (dictionary protocol)', 'patterns': [(rb'220 ([^\r\n]+)', 'DICT Server')]},
    2638: {'name': 'Sybase SQL Anywhere', 'patterns': []},
    2809: {'name': 'CORBA IIOP (WebSphere)', 'patterns': []},
    2947: {'name': 'GPSD', 'patterns': [(rb'\{"class":"VERSION"[^}]*"release":"([0-9.]+)"', 'GPSD')]},
    2967: {'name': 'Symantec AV (System Center)', 'patterns': []},
    3000: {'name': 'Dev HTTP (Node/Grafana/Rails common default)', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server'), (rb'X-Grafana-Version: ([0-9.]+)', 'Grafana')]},
    3001: {'name': 'Nessus (legacy) / Redwood', 'patterns': []},
    3020: {'name': 'CIFS (alt)', 'patterns': []},
    3050: {'name': 'InterBase/Firebird DB', 'patterns': []},
    3057: {'name': 'RadminHTTPD', 'patterns': []},
    3128: {'name': 'Squid Proxy', 'patterns': [(rb'Server: squid/([0-9.]+)', 'Squid'), (rb'squid/([0-9.]+)', 'Squid')]},
    3260: {'name': 'iSCSI', 'patterns': []},
    3268: {'name': 'Global Catalog (LDAP)', 'patterns': []},
    3269: {'name': 'Global Catalog (LDAPS)', 'patterns': []},
    3283: {'name': 'Apple Remote Desktop Net Assistant', 'patterns': []},
    3299: {'name': 'SAPRouter', 'patterns': []},
    3306: {'name': 'MySQL', 'patterns': [(rb'([0-9]+\.[0-9]+\.[0-9]+)\-MariaDB', 'MariaDB'), (rb'([0-9.]+)\-', 'MySQL'), (rb'mysql_native_password', 'MySQL'), (rb'caching_sha2_password', 'MySQL 8+')]},
    3310: {'name': 'ClamAV (clamd)', 'patterns': [(rb'ClamAV ([0-9.]+)', 'ClamAV')]},
    3333: {'name': 'DEC Notes / Monero RPC (some configs)', 'patterns': []},
    3372: {'name': 'MS Distributed Transaction Coordinator', 'patterns': []},
    3389: {'name': 'RDP', 'patterns': [(rb'\x03\x00\x00', 'RDP')]},
    3396: {'name': 'Novell NDPS Printer Agent', 'patterns': []},
    3421: {'name': 'Bull Apprise (agent)', 'patterns': []},
    3455: {'name': 'RSVP/PRS-VP', 'patterns': []},
    3456: {'name': 'VAT (audio conferencing) / IBM Rational', 'patterns': []},
    3493: {'name': 'NUT (Network UPS Tools)', 'patterns': [(rb'Network UPS Tools', 'NUT UPS Daemon')]},
    3527: {'name': 'MySQL Instance Manager', 'patterns': []},
    3542: {'name': 'Enterasys / IEEE 802.15.4', 'patterns': []},
    3551: {'name': 'Apcupsd (APC UPS Daemon)', 'patterns': []},
    3628: {'name': 'EndPoint (Aventail)', 'patterns': []},
    3632: {'name': 'distcc', 'patterns': []},
    3689: {'name': 'DAAP (iTunes sharing)', 'patterns': []},
    3690: {'name': 'Subversion (SVN)', 'patterns': [(rb'\( success \( ([0-9]+) ([0-9]+) \)', 'SVN Server')]},
    3766: {'name': 'Sitewatch-S / PKIX-3', 'patterns': []},
    3784: {'name': 'BFD Control (Cisco)', 'patterns': []},
    3785: {'name': 'BFD Echo (Cisco)', 'patterns': []},
    3790: {'name': 'IBM Total Storage', 'patterns': []},
    3817: {'name': 'Juniper JMR', 'patterns': []},
    3872: {'name': 'Oracle E-Business Suite', 'patterns': []},
    3899: {'name': 'ITU-T Q.931 gateway', 'patterns': []},
    3900: {'name': 'UDT_OS (Unidata)', 'patterns': []},
    3945: {'name': 'EMCADS', 'patterns': []},
    3986: {'name': 'MAPPER-nodemgr', 'patterns': []},
    3995: {'name': 'ITP (iSeries)', 'patterns': []},
    4000: {'name': 'ICQ / Terabase (varies)', 'patterns': []},
    4001: {'name': 'NewOak / Cisco IP camera', 'patterns': []},
    4002: {'name': 'Mlchat / pxc-splr', 'patterns': []},
    4045: {'name': 'NFS Lock Manager (lockd)', 'patterns': []},
    4070: {'name': 'Sybase DB (alt)', 'patterns': []},
    4111: {'name': 'Xgrid', 'patterns': []},
    4145: {'name': 'VVR Data (Veritas)', 'patterns': []},
    4155: {'name': 'iBar / Bee-Eye-Ess', 'patterns': []},
    4200: {'name': 'Vrml-multi-use / Elasticsearch alt', 'patterns': []},
    4224: {'name': 'Xtell', 'patterns': []},
    4321: {'name': 'RWHOIS', 'patterns': [(rb'%rwhois ([^\r\n]+)', 'RWHOIS Server')]},
    4333: {'name': 'mSQL (msql) alt', 'patterns': []},
    4353: {'name': 'F5 iControl', 'patterns': []},
    4369: {'name': 'EPMD (Erlang Port Mapper / RabbitMQ)', 'patterns': []},
    4443: {'name': 'Pharos / HTTPS-Alt (Mac)', 'patterns': []},
    4444: {'name': 'Krb524 / common trojan/backdoor default (verify context)', 'patterns': []},
    4445: {'name': 'Upnotifyp', 'patterns': []},
    4500: {'name': 'IPsec NAT-T', 'patterns': []},
    4506: {'name': 'SaltStack', 'patterns': []},
    4557: {'name': 'FastRemote / Backup Express', 'patterns': []},
    4559: {'name': 'HylaFAX', 'patterns': []},
    4569: {'name': 'IAX2 (Asterisk)', 'patterns': []},
    4600: {'name': 'PIRANHA1 (Piranha Cluster)', 'patterns': []},
    4664: {'name': 'Google Desktop Search', 'patterns': []},
    4672: {'name': 'eMule', 'patterns': []},
    4713: {'name': 'PulseAudio', 'patterns': []},
    4784: {'name': 'BigANT Server', 'patterns': []},
    4800: {'name': 'IcAd-El', 'patterns': []},
    4840: {'name': 'OPC UA (Industrial)', 'patterns': []},
    4848: {'name': 'GlassFish Admin', 'patterns': []},
    4899: {'name': 'Radmin (Remote Admin)', 'patterns': []},
    4949: {'name': 'Munin monitoring', 'patterns': [(rb'# munin node at ([^\r\n]+)', 'Munin Node')]},
    5000: {'name': 'HTTP-Alt / Flask default / UPnP / Synology', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server')]},
    5001: {'name': 'Synology / iperf3', 'patterns': []},
    5002: {'name': 'RFE (Radio Free Ethernet)', 'patterns': []},
    5009: {'name': 'Airport Admin (Apple)', 'patterns': []},
    5030: {'name': 'Surfpass', 'patterns': []},
    5044: {'name': 'Logstash Beats', 'patterns': []},
    5050: {'name': 'MMCC / Apache Mesos', 'patterns': []},
    5051: {'name': 'ida-agent', 'patterns': []},
    5060: {'name': 'SIP', 'patterns': [(rb'SIP/([0-9.]+)', 'SIP'), (rb'Server: ([^\r\n]+)', 'SIP Server')]},
    5061: {'name': 'SIP-TLS', 'patterns': []},
    5093: {'name': 'Sentinel LM (license mgr)', 'patterns': []},
    5104: {'name': 'Actifio / IBM SC', 'patterns': []},
    5120: {'name': 'BeyondCorp / NBT', 'patterns': []},
    5190: {'name': 'AIM/ICQ (OSCAR)', 'patterns': []},
    5200: {'name': 'TARGUS Get Data', 'patterns': []},
    5222: {'name': 'XMPP (Jabber)', 'patterns': [(rb'<stream:stream[^>]*>', 'XMPP Server')]},
    5223: {'name': 'XMPP over SSL', 'patterns': []},
    5228: {'name': 'Android/Google Play (Google Cloud Messaging)', 'patterns': []},
    5242: {'name': 'iBoss / Nokia Content Filter', 'patterns': []},
    5250: {'name': 'iSeries Access (TN5250)', 'patterns': []},
    5269: {'name': 'XMPP Server-to-Server', 'patterns': []},
    5280: {'name': 'XMPP BOSH/ejabberd Admin', 'patterns': [(rb'Server: ([^\r\n]+)', 'ejabberd')]},
    5304: {'name': 'HA-cluster (Symantec)', 'patterns': []},
    5306: {'name': 'SIA (Symantec Intruder Alert)', 'patterns': []},
    5308: {'name': 'CFengine', 'patterns': []},
    5351: {'name': 'NAT-PMP', 'patterns': []},
    5353: {'name': 'mDNS', 'patterns': []},
    5354: {'name': 'mDNS Responder (alt)', 'patterns': []},
    5355: {'name': 'LLMNR', 'patterns': []},
    5357: {'name': 'WSDAPI (WSD/Web Services Discovery)', 'patterns': [(rb'Server: ([^\r\n]+)', 'WSDAPI')]},
    5379: {'name': 'Cimplex', 'patterns': []},
    5405: {'name': 'NetSupport', 'patterns': []},
    5414: {'name': 'StatusD (NetIQ)', 'patterns': []},
    5432: {'name': 'PostgreSQL', 'patterns': [(rb'PostgreSQL ([0-9.]+)', 'PostgreSQL'), (rb'FATAL', 'PostgreSQL (auth response)')]},
    5480: {'name': 'VMware vCenter Server Appliance Mgmt', 'patterns': []},
    5495: {'name': 'Applix (ac)', 'patterns': []},
    5498: {'name': 'Hotline Tracker', 'patterns': []},
    5500: {'name': 'VNC over HTTP / Hotline', 'patterns': []},
    5544: {'name': 'Vformserver', 'patterns': []},
    5550: {'name': 'CCiva (schoold)', 'patterns': []},
    5555: {'name': 'ADB (Android Debug Bridge) / EPT-MACHINE', 'patterns': []},
    5560: {'name': 'ISQL*Plus (Oracle)', 'patterns': []},
    5566: {'name': 'westec-connect (alarm)', 'patterns': []},
    5601: {'name': 'Kibana', 'patterns': [(rb'kbn-version: ([0-9.]+)', 'Kibana')]},
    5631: {'name': 'pcAnywhere Data', 'patterns': []},
    5632: {'name': 'pcAnywhere Status', 'patterns': []},
    5666: {'name': 'NRPE (Nagios Remote Plugin Executor)', 'patterns': [(rb'NRPE v([0-9.]+)', 'NRPE')]},
    5671: {'name': 'AMQP over TLS (RabbitMQ)', 'patterns': []},
    5672: {'name': 'AMQP (RabbitMQ)', 'patterns': [(rb'AMQP', 'RabbitMQ/AMQP')]},
    5674: {'name': 'Hyperscale-hyperbus', 'patterns': []},
    5678: {'name': 'MikroTik Neighbor Discovery / n8n', 'patterns': []},
    5683: {'name': 'CoAP (Constrained App Protocol, IoT)', 'patterns': []},
    5800: {'name': 'VNC over HTTP', 'patterns': [(rb'Server: ([^\r\n]+)', 'VNC HTTP')]},
    5900: {'name': 'VNC', 'patterns': [(rb'RFB ([0-9.]+)', 'VNC'), (rb'RFB (\d{3}\.\d{3})', 'VNC (RFB protocol)')]},
    5901: {'name': 'VNC (display :1)', 'patterns': [(rb'RFB ([0-9.]+)', 'VNC')]},
    5902: {'name': 'VNC (display :2)', 'patterns': [(rb'RFB ([0-9.]+)', 'VNC')]},
    5938: {'name': 'TeamViewer', 'patterns': []},
    5984: {'name': 'CouchDB', 'patterns': [(rb'"couchdb":"Welcome"', 'CouchDB'), (rb'"version":"([0-9.]+)"', 'CouchDB')]},
    5985: {'name': 'WinRM (HTTP)', 'patterns': [(rb'Server: ([^\r\n]+)', 'WinRM')]},
    5986: {'name': 'WinRM (HTTPS)', 'patterns': []},
    5999: {'name': 'CVSup', 'patterns': []},
    6000: {'name': 'X11', 'patterns': []},
    6001: {'name': 'X11:1', 'patterns': []},
    6005: {'name': 'X11:5 / Device Mgmt', 'patterns': []},
    6050: {'name': 'ArcServe (StorageTek)', 'patterns': []},
    6060: {'name': 'X11 alt / arcserve', 'patterns': []},
    6068: {'name': 'GSMP (Cisco)', 'patterns': []},
    6082: {'name': 'Varnish Admin', 'patterns': []},
    6100: {'name': 'SynchroNet-DB / X11', 'patterns': []},
    6101: {'name': 'Veritas Backup Exec Admin', 'patterns': []},
    6106: {'name': 'MPS Raft', 'patterns': []},
    6112: {'name': 'Battle.net / DTSPC', 'patterns': []},
    6129: {'name': 'DameWare Remote Control', 'patterns': []},
    6131: {'name': 'Backup Exec (Veritas)', 'patterns': []},
    6141: {'name': 'Meta Corp License Mgr', 'patterns': []},
    6156: {'name': 'Meta Corp License Mgr (alt)', 'patterns': []},
    6321: {'name': 'ManageEngine Netflow', 'patterns': []},
    6346: {'name': 'Gnutella P2P', 'patterns': []},
    6379: {'name': 'Redis', 'patterns': [(rb'\+OK', 'Redis'), (rb'redis_version:([0-9.]+)', 'Redis'), (rb'-NOAUTH', 'Redis (auth required)'), (rb'-ERR unknown command', 'Redis')]},
    6389: {'name': 'EMC Clariion', 'patterns': []},
    6443: {'name': 'Kubernetes API Server', 'patterns': [(rb'"gitVersion":"([^"]+)"', 'Kubernetes')]},
    6503: {'name': 'Adobe Cold Fusion Cluster', 'patterns': []},
    6510: {'name': 'MC Realm (mIRC)', 'patterns': []},
    6543: {'name': 'MythTV Backend', 'patterns': []},
    6544: {'name': 'LDS Distributed', 'patterns': []},
    6547: {'name': 'AproPos', 'patterns': []},
    6550: {'name': 'Fg-sysupdate', 'patterns': []},
    6566: {'name': 'SANE (network scanner)', 'patterns': []},
    6568: {'name': 'RTLoW (Real-Time License-o-Web)', 'patterns': []},
    6600: {'name': 'MPD (Music Player Daemon)', 'patterns': [(rb'OK MPD ([0-9.]+)', 'MPD')]},
    6602: {'name': 'Wootweb', 'patterns': []},
    6660: {'name': 'IRC (alt)', 'patterns': []},
    6661: {'name': 'IRC (alt)', 'patterns': []},
    6665: {'name': 'IRC (alt)', 'patterns': []},
    6666: {'name': 'IRC (alt) / Voobly / IPP over TCP', 'patterns': []},
    6667: {'name': 'IRC', 'patterns': [(rb'NOTICE AUTH :([^\r\n]+)', 'IRC Server'), (rb'UnrealIRCd', 'UnrealIRCd'), (rb'InspIRCd', 'InspIRCd')]},
    6668: {'name': 'IRC (alt)', 'patterns': []},
    6669: {'name': 'IRC (alt)', 'patterns': []},
    6679: {'name': 'IRC + SSL (alt)', 'patterns': []},
    6697: {'name': 'IRC over SSL/TLS', 'patterns': []},
    6699: {'name': 'Napster', 'patterns': []},
    6881: {'name': 'BitTorrent', 'patterns': []},
    6882: {'name': 'BitTorrent (alt)', 'patterns': []},
    6883: {'name': 'BitTorrent (alt)', 'patterns': []},
    6884: {'name': 'BitTorrent (alt)', 'patterns': []},
    6885: {'name': 'BitTorrent (alt)', 'patterns': []},
    6886: {'name': 'BitTorrent (alt)', 'patterns': []},
    6887: {'name': 'BitTorrent (alt)', 'patterns': []},
    6888: {'name': 'BitTorrent (alt)', 'patterns': []},
    6889: {'name': 'BitTorrent (alt)', 'patterns': []},
    6890: {'name': 'BitTorrent (alt)', 'patterns': []},
    6900: {'name': 'RNDC (BIND remote name daemon control)', 'patterns': []},
    6942: {'name': 'ADSL - remote FDM', 'patterns': []},
    6969: {'name': 'BitTorrent tracker', 'patterns': [(rb'Server: ([^\r\n]+)', 'BitTorrent Tracker')]},
    6996: {'name': 'ICQ (alt)', 'patterns': []},
    7000: {'name': 'Cassandra Inter-node / AFS File Server', 'patterns': []},
    7001: {'name': 'WebLogic', 'patterns': [(rb'WebLogic Server', 'Oracle WebLogic')]},
    7002: {'name': 'WebLogic SSL', 'patterns': []},
    7004: {'name': 'AFS3-BOS (AFS Backup)', 'patterns': []},
    7007: {'name': 'AFS3-BOS / Cassandra JMX (alt)', 'patterns': []},
    7010: {'name': 'ARCP (Ariel/Cassandra tools varies)', 'patterns': []},
    7019: {'name': 'Doughnut (VNC-like)', 'patterns': []},
    7021: {'name': 'PowerSchool (SIS)', 'patterns': []},
    7025: {'name': 'Zenginkyo-1 (varies)', 'patterns': []},
    7070: {'name': 'RealServer / ARCP', 'patterns': [(rb'Server: ([^\r\n]+)', 'RealServer')]},
    7071: {'name': 'iWave-Multicast', 'patterns': []},
    7077: {'name': 'Apache Spark Master', 'patterns': []},
    7080: {'name': 'Empowerid', 'patterns': []},
    7100: {'name': 'X Font Server (xfs)', 'patterns': []},
    7103: {'name': 'Truecm', 'patterns': []},
    7106: {'name': 'ProfileMD (varies)', 'patterns': []},
    7121: {'name': 'Virprot LM', 'patterns': []},
    7135: {'name': 'iaso-pkiman', 'patterns': []},
    7144: {'name': 'FabricPath / IPXL', 'patterns': []},
    7161: {'name': 'AlterPoint Network Config', 'patterns': []},
    7199: {'name': 'Cassandra JMX', 'patterns': []},
    7210: {'name': 'MaxDB Web Agent (SAP)', 'patterns': []},
    7269: {'name': 'GhostSurf (BSD anti-spyware)', 'patterns': []},
    7272: {'name': 'WatchMe Monitoring', 'patterns': []},
    7280: {'name': 'Iavp / Ipcserver', 'patterns': []},
    7365: {'name': 'LifeKeeper Comm (SteelEye)', 'patterns': []},
    7391: {'name': 'MindFilter', 'patterns': []},
    7392: {'name': 'Swx (Cisco)', 'patterns': []},
    7393: {'name': 'Nfoldman', 'patterns': []},
    7395: {'name': 'winqedit', 'patterns': []},
    7396: {'name': 'Hexarc Command Language (HCL)', 'patterns': []},
    7397: {'name': 'DPServer', 'patterns': []},
    7400: {'name': 'RTPS Discovery (DDS/OMG)', 'patterns': []},
    7401: {'name': 'RTPS DataDistribution', 'patterns': []},
    7402: {'name': 'RTPS DataDistribution (alt)', 'patterns': []},
    7410: {'name': 'ApplianceRegistrationServer', 'patterns': []},
    7426: {'name': 'PMDMGR (Cisco)', 'patterns': []},
    7435: {'name': 'Sun Web Console (alt)', 'patterns': []},
    7443: {'name': 'Oracle EM/HTTPS Alt', 'patterns': []},
    7474: {'name': 'Neo4j HTTP', 'patterns': [(rb'"neo4j_version" : "([0-9.]+)"', 'Neo4j'), (rb'Neo4j/([0-9.]+)', 'Neo4j')]},
    7496: {'name': 'Silhouette', 'patterns': []},
    7523: {'name': 'Nsadi / OpenPGP HTTP Keyserver', 'patterns': []},
    7566: {'name': 'Sunfm (VeriTest)', 'patterns': []},
    7570: {'name': 'Aries-kfinder', 'patterns': []},
    7574: {'name': 'Coherence GMS (Oracle Coherence)', 'patterns': []},
    7627: {'name': 'SohoWeb Console', 'patterns': []},
    7629: {'name': 'WAG Service (Progress)', 'patterns': []},
    7631: {'name': 'ImqBrokerd (OpenMQ)', 'patterns': []},
    7633: {'name': 'PMDFmgt', 'patterns': []},
    7648: {'name': 'CU-SeeMe', 'patterns': []},
    7674: {'name': 'IMQTUNNEL (OpenMQ)', 'patterns': []},
    7675: {'name': 'Imqtunnels (OpenMQ)', 'patterns': []},
    7676: {'name': 'IMAP Message Queuing (varies)', 'patterns': []},
    7677: {'name': 'Sun Web Console (alt2)', 'patterns': []},
    7680: {'name': 'Windows Update Delivery Optimization (WSD)', 'patterns': []},
    7687: {'name': 'Neo4j Bolt', 'patterns': []},
    7700: {'name': 'em7 / IBM Sametime', 'patterns': []},
    7770: {'name': 'Family PC Client', 'patterns': []},
    7777: {'name': 'cbt (common game server / Oracle E-Business default)', 'patterns': []},
    7778: {'name': 'Interwise (varies)', 'patterns': []},
    7787: {'name': 'S2S-vo-uc (Cisco)', 'patterns': []},
    7800: {'name': 'Asterix / P4P Portal', 'patterns': []},
    7810: {'name': 'Ranet IP Capture', 'patterns': []},
    7911: {'name': 'CAICCI (Computer Associates)', 'patterns': []},
    7920: {'name': 'iChat Server (Apple)', 'patterns': []},
    7921: {'name': 'iChat Server (Apple, alt)', 'patterns': []},
    7999: {'name': 'iRDMI (alt) / Irdmi', 'patterns': []},
    8000: {'name': 'HTTP-Alt (dev servers)', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server'), (rb'SimpleHTTP/([0-9.]+)', 'Python SimpleHTTPServer')]},
    8001: {'name': 'HTTP-Alt / VCOM Tunnel', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server')]},
    8002: {'name': 'Teradata ORDBMS', 'patterns': []},
    8008: {'name': 'HTTP-Alt / IBM HTTP Server / Chromecast', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server')]},
    8009: {'name': 'AJP (Tomcat)', 'patterns': []},
    8010: {'name': 'XMPP File Transfer / Ampify', 'patterns': []},
    8019: {'name': 'QB-DB-Dynamic (QuickBooks)', 'patterns': []},
    8020: {'name': 'Hadoop HDFS NameNode', 'patterns': []},
    8021: {'name': 'FreeSWITCH Event Socket', 'patterns': []},
    8022: {'name': 'OA-System (SSH alt)', 'patterns': []},
    8025: {'name': 'MailCatcher / Ca Audit', 'patterns': []},
    8032: {'name': 'Hadoop YARN ResourceManager (scheduler)', 'patterns': []},
    8042: {'name': 'FS-agent (Fasoo)', 'patterns': []},
    8060: {'name': 'Aero (Ares)', 'patterns': []},
    8069: {'name': 'Odoo', 'patterns': []},
    8070: {'name': 'Oracle Reports/Ariba (varies)', 'patterns': []},
    8080: {'name': 'HTTP-Alt', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server'), (rb'Apache Tomcat/([0-9.]+)', 'Apache Tomcat'), (rb'Jenkins', 'Jenkins'), (rb'X-Jenkins: ([0-9.]+)', 'Jenkins')]},
    8081: {'name': 'HTTP-Alt (Nexus/Artifactory common)', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server'), (rb'Nexus/([0-9.]+)', 'Sonatype Nexus')]},
    8082: {'name': 'HTTP-Alt / US-SRV', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server')]},
    8083: {'name': 'InfluxDB Admin (legacy) / US-CLI', 'patterns': []},
    8084: {'name': 'InfluxDB (alt) / WebSphere', 'patterns': []},
    8085: {'name': 'HTTP-Alt / Riak', 'patterns': []},
    8086: {'name': 'InfluxDB', 'patterns': [(rb'X-Influxdb-Version: ([0-9.]+)', 'InfluxDB')]},
    8087: {'name': 'Riak Protobuf', 'patterns': []},
    8088: {'name': 'Hadoop YARN ResourceManager', 'patterns': []},
    8089: {'name': 'Splunkd (management)', 'patterns': [(rb'Server: ([^\r\n]+)', 'Splunkd')]},
    8090: {'name': 'Confluence / Atlassian (common)', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server'), (rb'X-Confluence-', 'Confluence')]},
    8091: {'name': 'Couchbase Web Console', 'patterns': [(rb'"implementationVersion":"([0-9.]+)"', 'Couchbase')]},
    8092: {'name': 'Couchbase API', 'patterns': []},
    8096: {'name': 'Jellyfin (HTTP)', 'patterns': [(rb'Server: ([^\r\n]+)', 'Jellyfin')]},
    8112: {'name': 'Deluge Web UI', 'patterns': []},
    8123: {'name': 'ClickHouse HTTP / Home Assistant', 'patterns': [(rb'ClickHouse server', 'ClickHouse')]},
    8140: {'name': 'Puppet Master', 'patterns': []},
    8161: {'name': 'ActiveMQ Admin', 'patterns': [(rb'ActiveMQ', 'Apache ActiveMQ')]},
    8172: {'name': 'Web Deploy Agent Service (MS)', 'patterns': []},
    8180: {'name': 'Tomcat (alt) / Cyberoam', 'patterns': [(rb'Apache Tomcat/([0-9.]+)', 'Apache Tomcat')]},
    8181: {'name': 'HTTP-Alt / GlassFish', 'patterns': []},
    8200: {'name': 'HashiCorp Vault', 'patterns': [(rb'"version":"([0-9.]+)"', 'Vault')]},
    8222: {'name': 'NATS Monitoring / VMware Server Mgmt', 'patterns': []},
    8300: {'name': 'Consul (Server RPC)', 'patterns': []},
    8301: {'name': 'Consul (Serf LAN)', 'patterns': []},
    8302: {'name': 'Consul (Serf WAN)', 'patterns': []},
    8332: {'name': 'Bitcoin RPC', 'patterns': []},
    8333: {'name': 'Bitcoin P2P', 'patterns': []},
    8384: {'name': 'Syncthing Web GUI', 'patterns': [(rb'Server: ([^\r\n]+)', 'Syncthing')]},
    8388: {'name': 'Shadowsocks (common default)', 'patterns': []},
    8400: {'name': 'Common Cluster Manager (CIMPLICITY?)', 'patterns': []},
    8443: {'name': 'HTTPS-Alt', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server')]},
    8444: {'name': 'PDS (Cybergate) / HTTPS-Alt', 'patterns': []},
    8500: {'name': 'Consul HTTP API', 'patterns': [(rb'"Version": "([0-9.]+)"', 'Consul')]},
    8501: {'name': 'Consul HTTPS API', 'patterns': []},
    8529: {'name': 'ArangoDB', 'patterns': []},
    8545: {'name': 'Ethereum JSON-RPC', 'patterns': []},
    8546: {'name': 'Ethereum WebSocket RPC', 'patterns': []},
    8554: {'name': 'RTSP (alt)', 'patterns': []},
    8600: {'name': 'Consul DNS', 'patterns': []},
    8649: {'name': 'Ganglia', 'patterns': []},
    8686: {'name': 'JMX Remote', 'patterns': []},
    8765: {'name': 'Ultraseek HTTP', 'patterns': []},
    8800: {'name': 'Sun Web Console (alt3)', 'patterns': []},
    8834: {'name': 'Nessus Web UI', 'patterns': [(rb'Server: ([^\r\n]+)', 'Nessus')]},
    8880: {'name': 'CDDBP-alt / WebSphere', 'patterns': []},
    8883: {'name': 'MQTT over TLS', 'patterns': []},
    8888: {'name': 'HTTP-Alt / Jupyter Notebook', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server'), (rb'jupyter', 'Jupyter Notebook')]},
    8889: {'name': 'Desktop Central / phpMyAdmin (some default installs)', 'patterns': []},
    8899: {'name': 'ospf-lite / CDDBP', 'patterns': []},
    8983: {'name': 'Apache Solr', 'patterns': [(rb'Server: ([^\r\n]+)', 'Solr'), (rb'"solr-spec-version":"([0-9.]+)"', 'Solr')]},
    8999: {'name': 'Bctp (varies)', 'patterns': []},
    9000: {'name': 'PHP-FPM / SonarQube / Portainer', 'patterns': [(rb'Server: ([^\r\n]+)', 'Web Server')]},
    9001: {'name': 'Tor ORPort / Supervisord', 'patterns': []},
    9002: {'name': 'Dynamid (varies)', 'patterns': []},
    9009: {'name': 'Pichat Server', 'patterns': []},
    9021: {'name': 'Pangolin Laser (varies)', 'patterns': []},
    9042: {'name': 'Cassandra (native transport)', 'patterns': []},
    9050: {'name': 'Tor SOCKS Proxy', 'patterns': []},
    9051: {'name': 'Tor Control Port', 'patterns': [(rb'Tor ([0-9.]+)', 'Tor Control')]},
    9060: {'name': 'WebSphere Admin Console', 'patterns': []},
    9080: {'name': 'WebSphere HTTP (alt) / Glowworm', 'patterns': []},
    9081: {'name': 'WebSphere HTTP (alt2)', 'patterns': []},
    9090: {'name': 'Prometheus', 'patterns': [(rb'Prometheus', 'Prometheus')]},
    9091: {'name': 'Transmission RPC / Prometheus Pushgateway', 'patterns': [(rb'X-Transmission-Session-Id', 'Transmission')]},
    9092: {'name': 'Kafka', 'patterns': []},
    9093: {'name': 'Kafka (SSL) / Alertmanager', 'patterns': []},
    9100: {'name': 'Node Exporter / RAW Printer (JetDirect)', 'patterns': [(rb'# HELP', 'Prometheus Node Exporter')]},
    9101: {'name': 'JetDirect (alt)', 'patterns': []},
    9151: {'name': 'Tor Control (alt)', 'patterns': []},
    9160: {'name': 'Cassandra (Thrift, legacy)', 'patterns': []},
    9200: {'name': 'Elasticsearch', 'patterns': [(rb'"number" : "([0-9.]+)"', 'Elasticsearch'), (rb'"version" : \{[^}]*"number" : "([0-9.]+)"', 'Elasticsearch'), (rb'"cluster_name"', 'Elasticsearch')]},
    9201: {'name': 'Elasticsearch (alt)', 'patterns': []},
    9300: {'name': 'Elasticsearch (transport)', 'patterns': []},
    9389: {'name': 'Active Directory Web Services', 'patterns': []},
    9418: {'name': 'Git (git:// protocol)', 'patterns': []},
    9443: {'name': 'WebSphere HTTPS / Portainer HTTPS', 'patterns': []},
    9500: {'name': 'ISM Server / GridFTP', 'patterns': []},
    9535: {'name': 'ManageEngine', 'patterns': []},
    9600: {'name': 'Logstash Monitoring API', 'patterns': [(rb'"version" : "([0-9.]+)"', 'Logstash')]},
    9695: {'name': 'CCNx (Content-Centric Networking)', 'patterns': []},
    9800: {'name': 'WebDAV (common alt)', 'patterns': []},
    9898: {'name': 'Monkeycom / Sctp-tunneling', 'patterns': []},
    9900: {'name': 'IUA (SS7 over IP)', 'patterns': []},
    9987: {'name': 'TeamSpeak 3 Voice', 'patterns': []},
    9990: {'name': 'OSM-AppSrvr', 'patterns': []},
    9991: {'name': 'OSM-Oev', 'patterns': []},
    9998: {'name': 'DistIndexing (Distinct32)', 'patterns': []},
    9999: {'name': 'JMX/Java Debug (common alt) / Urchin', 'patterns': []},
    10000: {'name': 'Webmin', 'patterns': [(rb'Server: MiniServ/([0-9.]+)', 'Webmin'), (rb'MiniServ/([0-9.]+)', 'Webmin')]},
    10001: {'name': 'SCP Config (3Com) / Webmin (SSL alt)', 'patterns': []},
    10050: {'name': 'Zabbix Agent', 'patterns': []},
    10051: {'name': 'Zabbix Server (trapper)', 'patterns': []},
    10080: {'name': 'Amanda backup (alt)', 'patterns': []},
    10109: {'name': 'POP3 over TLS (alt) / QT MSG', 'patterns': []},
    10110: {'name': 'NMEA-0183 (marine)', 'patterns': []},
    10162: {'name': 'SNMP Trap (alt HTTPS mgmt)', 'patterns': []},
    10243: {'name': 'MS SC Config Manager (WSUS legacy)', 'patterns': []},
    10250: {'name': 'Kubernetes Kubelet API', 'patterns': []},
    10251: {'name': 'Kubernetes kube-scheduler', 'patterns': []},
    10252: {'name': 'Kubernetes kube-controller-manager', 'patterns': []},
    10255: {'name': 'Kubernetes Kubelet (read-only, legacy)', 'patterns': []},
    10256: {'name': 'Kubernetes kube-proxy healthz', 'patterns': []},
    10554: {'name': 'RTSP (IP camera, common)', 'patterns': []},
    11111: {'name': 'Memcached (alt) / Vce4/RemoteMouse', 'patterns': []},
    11210: {'name': 'Couchbase Data (Memcached bucket protocol)', 'patterns': []},
    11211: {'name': 'Memcached', 'patterns': [(rb'VERSION ([0-9.]+)', 'Memcached'), (rb'STAT version ([0-9.]+)', 'Memcached')]},
    11300: {'name': 'Beanstalkd', 'patterns': []},
    12000: {'name': 'CCE (Cisco) / IBM DB2 (alt)', 'patterns': []},
    12345: {'name': 'NetBus (legacy trojan default, verify context) / Italk', 'patterns': []},
    13720: {'name': 'NetBackup Client (Veritas)', 'patterns': []},
    13721: {'name': 'NetBackup Request Service (Veritas)', 'patterns': []},
    13782: {'name': 'NetBackup (Veritas, alt)', 'patterns': []},
    14000: {'name': 'Scotty-FTP (varies) / VCS Backup', 'patterns': []},
    14147: {'name': 'Nessus (SSL, legacy alt)', 'patterns': []},
    15000: {'name': 'Hydap (varies) / OpenNMS', 'patterns': []},
    15672: {'name': 'RabbitMQ Management', 'patterns': [(rb'Server: ([^\r\n]+)', 'RabbitMQ Management')]},
    16379: {'name': 'Redis Cluster Bus', 'patterns': []},
    16992: {'name': 'Intel AMT (HTTP)', 'patterns': [(rb'Server: ([^\r\n]+)', 'Intel AMT')]},
    16993: {'name': 'Intel AMT (HTTPS)', 'patterns': []},
    17000: {'name': 'Oracle DB (alt)', 'patterns': []},
    17185: {'name': 'VxWorks WDB Agent (ICS/embedded)', 'patterns': []},
    17500: {'name': 'Dropbox LAN Sync', 'patterns': []},
    18080: {'name': 'Monero / Cryptonote RPC (common)', 'patterns': []},
    18081: {'name': 'Monero RPC restricted (common)', 'patterns': []},
    19226: {'name': 'AdminModIIS (varies)', 'patterns': []},
    19813: {'name': 'DNP3 Secure (alt)', 'patterns': []},
    19999: {'name': 'Netdata', 'patterns': [(rb'Server: ([^\r\n]+)', 'Netdata')]},
    20000: {'name': 'DNP3 (SCADA)', 'patterns': []},
    20031: {'name': 'CommVault CommServe', 'patterns': []},
    20048: {'name': 'NFS mountd', 'patterns': []},
    20547: {'name': 'CommVault Media Agent', 'patterns': []},
    21025: {'name': 'Ea-Games / Origin (varies)', 'patterns': []},
    22125: {'name': 'DirectAdmin (alt SSL)', 'patterns': []},
    22222: {'name': 'EasyEngine SSH (alt) / GSI FTP', 'patterns': []},
    23023: {'name': 'Symantec Backup Agent (alt)', 'patterns': []},
    23424: {'name': 'Zenimax Online (game)', 'patterns': []},
    24000: {'name': 'Med-Ltp (varies)', 'patterns': []},
    24800: {'name': 'Synergy', 'patterns': []},
    25000: {'name': 'ICL (Fujitsu, varies)', 'patterns': []},
    25565: {'name': 'Minecraft Server', 'patterns': []},
    27015: {'name': 'Source Engine Game Server (Steam/Valve)', 'patterns': []},
    27016: {'name': 'Source Engine (alt) / Steam Client', 'patterns': []},
    27017: {'name': 'MongoDB', 'patterns': [(rb'MongoDB ([0-9.]+)', 'MongoDB'), (rb'"version" : "([0-9.]+)"', 'MongoDB'), (rb'ismaster', 'MongoDB')]},
    27018: {'name': 'MongoDB (shard)', 'patterns': []},
    27019: {'name': 'MongoDB (config server)', 'patterns': []},
    28015: {'name': 'RethinkDB', 'patterns': []},
    28017: {'name': 'MongoDB HTTP status interface', 'patterns': [(rb'MongoDB', 'MongoDB (HTTP interface)')]},
    28960: {'name': 'Call of Duty Dedicated Server', 'patterns': []},
    30000: {'name': 'Minecraft (alt) / Amazon Device Msg', 'patterns': []},
    30303: {'name': 'Ethereum P2P Discovery', 'patterns': []},
    31337: {'name': 'Back Orifice (legacy trojan default, verify context) / Elite', 'patterns': []},
    32400: {'name': 'Plex Media Server', 'patterns': [(rb'X-Plex-Protocol: ([0-9.]+)', 'Plex')]},
    32764: {'name': 'Router backdoor (historical, some Linksys/Netgear) — verify context', 'patterns': []},
    33060: {'name': 'MySQL X Protocol', 'patterns': []},
    33434: {'name': 'traceroute (UDP probe range start)', 'patterns': []},
    37777: {'name': 'Dahua DVR/NVR Protocol', 'patterns': []},
    41795: {'name': 'Aptus (varies)', 'patterns': []},
    44818: {'name': 'EtherNet/IP (Industrial, explicit msg)', 'patterns': []},
    47808: {'name': 'BACnet (Building Automation)', 'patterns': []},
    49152: {'name': 'Windows RPC / UPnP (dynamic range start)', 'patterns': []},
    50000: {'name': 'DB2', 'patterns': []},
    50030: {'name': 'Hadoop JobTracker Web UI (legacy)', 'patterns': []},
    50060: {'name': 'Hadoop TaskTracker Web UI (legacy)', 'patterns': []},
    50070: {'name': 'Hadoop HDFS NameNode Web UI (legacy)', 'patterns': []},
    50075: {'name': 'Hadoop DataNode Web UI (legacy)', 'patterns': []},
    50090: {'name': 'Hadoop Secondary NameNode Web UI (legacy)', 'patterns': []},
    54321: {'name': 'Bitcoin (alt) / Fenimore (varies)', 'patterns': []},
    55553: {'name': 'Metasploit default handler (verify context)', 'patterns': []},
    60000: {'name': 'DeepFreeze (varies)', 'patterns': []},
    61613: {'name': 'STOMP (ActiveMQ)', 'patterns': []},
    61616: {'name': 'ActiveMQ OpenWire', 'patterns': [(rb'ActiveMQ', 'Apache ActiveMQ')]},
    62078: {'name': 'iPhone Sync (lockdownd)', 'patterns': []},
    65535: {'name': 'Reserved/unassigned (often used ad-hoc)', 'patterns': []},
}

for _port, _sig in EXTENDED_SIGNATURES.items():
    if _port in SERVICE_SIGNATURES:
        existing = SERVICE_SIGNATURES[_port]
        merged_patterns = existing.get('patterns', []) + [
            p for p in _sig.get('patterns', []) if p not in existing.get('patterns', [])
        ]
        SERVICE_SIGNATURES[_port] = {
            'name': _sig.get('name', existing.get('name', 'unknown')),
            'patterns': merged_patterns,
        }
    else:
        SERVICE_SIGNATURES[_port] = _sig

PROBES = {
    80: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    443: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    3000: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    5000: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    5601: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    5984: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    7474: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8081: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8086: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8161: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8200: b"GET /v1/sys/health HTTP/1.0\r\nHost: %s\r\n\r\n",
    8443: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8500: b"GET /v1/agent/self HTTP/1.0\r\nHost: %s\r\n\r\n",
    8888: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    9000: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    9090: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    9200: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    10000: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n",
    19999: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    25: b"EHLO test\r\n",
    587: b"EHLO test\r\n",
    465: b"EHLO test\r\n",
    143: b"A001 CAPABILITY\r\n",
    993: b"A001 CAPABILITY\r\n",
    110: b"CAPA\r\n",
    995: b"CAPA\r\n",
    3306: b"\x00\x00\x00\x01",
    6379: b"INFO\r\n",
    11211: b"version\r\n",
    27017: b"\x41\x00\x00\x00\x3A\x30\x00\x00\xFF\xFF\xFF\xFF\xD4\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
}

WINDOWS_VERSIONS = {
    (10, 0, 10240): "Windows 10 1507",
    (10, 0, 10586): "Windows 10 1511",
    (10, 0, 14393): "Windows 10 1607 / Server 2016",
    (10, 0, 15063): "Windows 10 1703",
    (10, 0, 16299): "Windows 10 1709",
    (10, 0, 17134): "Windows 10 1803",
    (10, 0, 17763): "Windows 10 1809 / Server 2019",
    (10, 0, 18362): "Windows 10 1903",
    (10, 0, 18363): "Windows 10 1909",
    (10, 0, 19041): "Windows 10 2004 / Server 2004",
    (10, 0, 19042): "Windows 10 20H2",
    (10, 0, 19043): "Windows 10 21H1",
    (10, 0, 19044): "Windows 10 21H2",
    (10, 0, 19045): "Windows 10 22H2",
    (10, 0, 20348): "Windows Server 2022",
    (10, 0, 22000): "Windows 11 21H2",
    (10, 0, 22621): "Windows 11 22H2",
    (10, 0, 22631): "Windows 11 23H2",
    (6, 3, 9600):  "Windows 8.1 / Server 2012 R2",
    (6, 2, 9200):  "Windows 8 / Server 2012",
    (6, 1, 7601):  "Windows 7 / Server 2008 R2",
    (6, 0, 6002):  "Windows Vista / Server 2008",
    (5, 2, 3790):  "Windows XP x64 / Server 2003",
    (5, 1, 2600):  "Windows XP",
    (5, 0, 2195):  "Windows 2000",
}

def ntlm_challenge_parse(data: bytes) -> dict:
    if data[:8] != b'NTLMSSP\x00':
        return {}
    msg_type = struct.unpack('<I', data[8:12])[0]
    if msg_type != 2:
        return {}

    info = {}
    try:
        tname_len = struct.unpack('<H', data[12:14])[0]
        tname_off = struct.unpack('<I', data[16:20])[0]
        if tname_len > 0:
            tname = data[tname_off:tname_off + tname_len].decode('utf-16-le', errors='ignore')
            info['target_name'] = tname

        flags = struct.unpack('<I', data[20:24])[0]
        if flags & 0x02000000:
            os_major = data[48]
            os_minor = data[49]
            os_build = struct.unpack('<H', data[50:52])[0]
            os_product_type = data[55]
            info['os'] = (os_major, os_minor, os_build, os_product_type)

        tinfo_len = struct.unpack('<H', data[40:42])[0]
        tinfo_off = struct.unpack('<I', data[44:48])[0]
        if tinfo_len > 0 and tinfo_off + tinfo_len <= len(data):
            block = data[tinfo_off:tinfo_off + tinfo_len]
            pos = 0
            while pos + 4 <= len(block):
                av_type = struct.unpack('<H', block[pos:pos+2])[0]
                av_len  = struct.unpack('<H', block[pos+2:pos+4])[0]
                pos += 4
                if av_type == 1:
                    info['hostname'] = block[pos:pos+av_len].decode('utf-16-le', errors='ignore')
                elif av_type == 2:
                    info['domain'] = block[pos:pos+av_len].decode('utf-16-le', errors='ignore')
                elif av_type == 3:
                    info['dns_hostname'] = block[pos:pos+av_len].decode('utf-16-le', errors='ignore')
                elif av_type == 4:
                    info['dns_domain'] = block[pos:pos+av_len].decode('utf-16-le', errors='ignore')
                elif av_type == 0:
                    break
                pos += av_len
    except Exception:
        pass
    return info

def grab_rdp_info(ip: str, port: int, timeout: float = 3.0) -> Optional[str]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        req = b'\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00'
        sock.send(req)
        resp = sock.recv(4096)

        if len(resp) < 4 or resp[0] != 0x03:
            sock.close()
            return None

        tpkt_len = struct.unpack('>H', resp[2:4])[0]
        if tpkt_len > len(resp):
            sock.close()
            return None

        x224_type = resp[4]
        if x224_type != 0xd0:
            sock.close()
            return None

        nego_pos = resp.find(b'\x02\x00', 5)
        if nego_pos == -1:
            nego_pos = resp.find(b'\x03\x00', 5)
        if nego_pos == -1:
            sock.close()
            return None

        if resp[nego_pos] == 0x02:
            selected = struct.unpack('<I', resp[nego_pos+4:nego_pos+8])[0]
            if selected & 0x00000002:
                ntlm_nego = b'\x30\x37\xa0\x03\x02\x01\x60\xa1\x30\x30\x2e\x30\x2c\xa0\x2a\x04\x28' \
                            b'NTLMSSP\x00\x01\x00\x00\x00\xb7\x82\x08\xe2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x06\x01\xb1\x1d\x00\x00\x00\x0f'
                sock.send(ntlm_nego)
                challenge = sock.recv(4096)
                sock.close()
                parsed = ntlm_challenge_parse(challenge)
                if parsed:
                    ver = ''
                    if 'os' in parsed:
                        major, minor, build, ptype = parsed['os']
                        friendly = WINDOWS_VERSIONS.get((major, minor, build))
                        if friendly:
                            ver = f" {friendly}"
                        ver += f" {major}.{minor}.{build}"
                        if ptype == 1:
                            ver += " Workstation"
                        elif ptype == 2:
                            ver += " Domain Controller"
                        elif ptype == 3:
                            ver += " Server"
                    host = parsed.get('hostname', parsed.get('dns_hostname', ''))
                    domain = parsed.get('domain', parsed.get('dns_domain', ''))
                    return f"RDP (NLA):{host}{domain}{ver}".strip()
                else:
                    return "RDP (NLA) [version unknown]"
            elif selected & 0x00000001:
                return "RDP (SSL)"
            else:
                return "RDP (Standard Security)"
        elif resp[nego_pos] == 0x03:
            sock.close()
            return "RDP (Negotiation failed)"
        sock.close()
        return "RDP (unknown)"
    except Exception:
        return None

def grab_banner(ip: str, port: int, timeout: float = 3.0) -> Optional[bytes]:
    if port == 3389:
        info = grab_rdp_info(ip, port, timeout)
        if info:
            return info.encode('utf-8')
        return None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        if port in (443, 465, 993, 995, 8443, 636, 990):
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=ip)

        probe = PROBES.get(port)
        if probe:
            if isinstance(probe, bytes) and b'%s' in probe:
                probe = probe % ip.encode()
            sock.send(probe)

        banner = sock.recv(4096)
        sock.close()
        return banner
    except Exception:
        return None

def detect_version(ip: str, port: int, banner: Optional[bytes]) -> Dict[str, Any]:
    result = {
        'port': port,
        'service': 'unknown',
        'version': 'unknown',
        'raw_banner': ''
    }

    if not banner:
        return result

    result['raw_banner'] = banner[:200].decode('utf-8', errors='ignore').strip()

    if port == 3389 and banner.startswith(b'RDP'):
        result['service'] = 'RDP'
        parts = banner.decode('utf-8', errors='ignore').split(':', 1)
        if len(parts) == 2:
            result['version'] = parts[1].strip()
        else:
            result['version'] = parts[0].strip()
        return result

    signatures = SERVICE_SIGNATURES.get(port)
    if not signatures:
        return result

    service_name = signatures.get('name', 'unknown')
    patterns = signatures.get('patterns', [])

    for pattern, label in patterns:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            if match.groups():
                version = match.group(1).decode('utf-8', errors='ignore').strip()
            else:
                matched = match.group(0).decode('utf-8', errors='ignore')
                version = matched
            result['service'] = label
            result['version'] = version
            break

    if result['service'] == 'unknown' and service_name != 'unknown':
        result['service'] = service_name

    return result

def get_service_version(ip: str, port: int, timeout: float = 3.0) -> Dict[str, Any]:
    banner = grab_banner(ip, port, timeout)
    return detect_version(ip, port, banner)

# BM Block PHP in Uploads
<FilesMatch "(?i)\.ph(p[0-9]*|ps|tml?|ar|t)(\.|$)">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order deny,allow
        Deny from all
    </IfModule>
</FilesMatch>
# BM Block PHP in Uploads END

<?php
/*
 * Katman: phpMyAdmin configuration (installed by ops/cloudpanel-dbadmin into
 * the release directory; root-owned, read-only for the katman-dbadmin pool).
 *
 * The only way in is single sign-on from the panel: katman-signon.php trades a
 * one-time panel token for a per-database MariaDB account (kw-<hex>) and puts
 * it into the KatmanSignon session. The server is always the local MariaDB
 * socket; root logins and password-less logins are refused.
 */
declare(strict_types=1);

$katmanKey = @file_get_contents('/var/lib/katman-dbadmin/blowfish.key');
$cfg['blowfish_secret'] = is_string($katmanKey) && strlen(trim($katmanKey)) === 64
    ? sodium_hex2bin(trim($katmanKey)) : '';

$i = 1;
$cfg['Servers'][$i]['auth_type'] = 'signon';
$cfg['Servers'][$i]['SignonSession'] = 'KatmanSignon';
$cfg['Servers'][$i]['SignonURL'] = '/dbadmin/katman-signon.php';
$cfg['Servers'][$i]['SignonCookieParams'] = [
    'lifetime' => 0, 'path' => '/dbadmin/', 'domain' => '',
    'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
];
$cfg['Servers'][$i]['LogoutURL'] = '/';
$cfg['Servers'][$i]['host'] = 'localhost';
$cfg['Servers'][$i]['AllowRoot'] = false;
$cfg['Servers'][$i]['AllowNoPassword'] = false;
$cfg['Servers'][$i]['hide_db'] = '^information_schema$';
$cfg['Servers'][$i]['verbose'] = 'MariaDB';

$cfg['TempDir'] = '/var/lib/katman-dbadmin/tmp';
$cfg['UploadDir'] = '';
$cfg['SaveDir'] = '';
$cfg['LoginCookieValidity'] = 7200;
$cfg['VersionCheck'] = false;
$cfg['SendErrorReports'] = 'never';
$cfg['ShowServerInfo'] = false;
$cfg['ShowPhpInfo'] = false;
$cfg['ShowChgPassword'] = false;
$cfg['ShowCreateDb'] = false;
$cfg['ShowGitRevision'] = false;
$cfg['PmaNoRelation_DisableWarning'] = true;
$cfg['DefaultLang'] = 'tr';
$cfg['ThemeDefault'] = 'pmahomme';
$cfg['ExecTimeLimit'] = 300;

#!/bin/bash
# Installs a wiki with SQLite and starts it.
set -e
cd /var/www/html
mkdir -p /var/www/data
php maintenance/run.php install --dbtype sqlite --dbpath /var/www/data --server http://wiki.example --scriptpath "" --lang en --pass only-for-the-lab-1 "Lab Wiki" Admin >/dev/null
cat >> LocalSettings.php <<'P'
$wgRateLimits = [];
$wgCaptchaTriggers = [];
$wgPasswordAttemptThrottle = false;
$wgAccountCreationThrottle = [];
$wgJobRunRate = 0;
$wgEnableUploads = false;
$wgMainCacheType = CACHE_ACCEL;
P
chown -R www-data:www-data /var/www/data
exec docker-php-entrypoint apache2-foreground

# Runs the PHP package's tests inside an official php:*-cli image, with the repository mounted
# at /repo and packages/php/vendor installed by the host. SODIUM=with|without selects whether
# ext-sodium is loaded (the official images build it as a shared extension enabled by an ini
# file). Used by tools/verify.sh (PQC_PHP_DOCKER_IMAGES) and by the CI job "php".
# Sourced as a `sh -ec` script; POSIX sh.
if [ "$SODIUM" = without ]; then
    rm -f /usr/local/etc/php/conf.d/docker-php-ext-sodium.ini
fi
php -r '
    $want = getenv("SODIUM") === "with";
    echo "PHP ", PHP_VERSION, ", ", OPENSSL_VERSION_TEXT, ", ext-sodium ", extension_loaded("sodium") ? "loaded" : "not loaded", PHP_EOL;
    exit(extension_loaded("sodium") === $want ? 0 : 1);
'
php vendor/bin/phpunit --do-not-cache-result --fail-on-skipped

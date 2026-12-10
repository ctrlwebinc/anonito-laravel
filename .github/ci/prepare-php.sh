#!/bin/sh
# Prépare l'image officielle php:<version>-cli pour la CI : extensions utiles au package et
# Composer (installeur vérifié par sa signature SHA-384).
set -eu

apt-get update -qq
apt-get install -y -qq --no-install-recommends unzip libzip-dev libpq-dev > /dev/null

docker-php-ext-install -j"$(nproc)" pdo_mysql pdo_pgsql zip > /dev/null

echo 'memory_limit=1G' > /usr/local/etc/php/conf.d/ci.ini

expected="$(php -r 'echo trim(file_get_contents("https://composer.github.io/installer.sig"));')"
php -r 'copy("https://getcomposer.org/installer", "/tmp/composer-setup.php");'
actual="$(php -r 'echo hash_file("sha384", "/tmp/composer-setup.php");')"

if [ "$expected" != "$actual" ]; then
    echo 'Signature de l installeur Composer invalide' >&2
    exit 1
fi

php /tmp/composer-setup.php --quiet --install-dir=/usr/local/bin --filename=composer
rm /tmp/composer-setup.php

php -v
composer --version

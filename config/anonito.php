<?php

declare(strict_types=1);

return [

    /*
    | Adresse du service anonito. Le package ne fait que des appels sortants : aucun port
    | entrant n'est ouvert sur ce serveur.
    */
    'url' => env('ANONITO_URL', 'https://anoni.to'),

    /*
    | Jeton de l'environnement, obtenu par `php artisan anonito:pair`.
    */
    'token' => env('ANONITO_TOKEN'),

    /*
    | Clé de pseudonymisation (source seulement) : 256 bits en base64, générée à
    | l'appariement. Elle ne quitte jamais ce serveur : ni anonito, ni les postes de test
    | ne la reçoivent. La changer rend toutes les valeurs pseudonymisées différentes.
    */
    'key' => env('ANONITO_KEY'),

    /*
    | Connexion à la base à anonymiser (source) ou à restaurer (poste de test). Null : la
    | connexion par défaut de l'application.
    */
    'connection' => env('ANONITO_CONNECTION'),

    /*
    | Dossier de travail : cache des blocs téléchargés, état de la dernière restauration.
    */
    'storage_path' => env('ANONITO_STORAGE_PATH', storage_path('anonito')),

    'schema' => [
        // Tables jamais déclarées ni extraites (motifs `*` permis). Les autres tables sont
        // déclarées, mais leurs colonnes restent exclues tant qu'elles ne sont pas classées.
        'ignore' => [],
    ],

    'schedule' => [
        // Sur une source, `anonito:sync` est planifié toutes les cinq minutes (il faut que le
        // planificateur de Laravel tourne : `php artisan schedule:run` chaque minute).
        'enabled' => (bool) env('ANONITO_SCHEDULE', true),
    ],

    /*
    | Découpage des tables en blocs (octets avant compression). La moyenne visée est
    | d'environ 4 Mo ; anonito refuse un bloc de plus de 20 Mio une fois compressé.
    */
    'chunking' => [
        'min_bytes' => 3 * 1024 * 1024,
        'max_bytes' => 16 * 1024 * 1024,
        'boundary_mask' => 63,
        'batch_size' => 1000,
    ],

    /*
    | Connexion à la copie locale (`anonito:pull --login=…`) : le compte choisi reçoit ce
    | courriel et ce mot de passe dans la base locale seulement ; rien ne remonte à anonito.
    */
    'local_login' => [
        'email' => env('ANONITO_LOCAL_LOGIN'),
        'password' => env('ANONITO_LOCAL_PASSWORD'),
        'table' => 'users',
        'key' => 'id',
        'email_column' => 'email',
        'password_column' => 'password',
    ],

    'encryption' => [
        // Implémentation X-Wing : `auto` (sodium natif de PHP 8.6 s'il fournit X-Wing,
        // sinon l'extension Rust pqcrypto si elle est chargée, sinon le PHP pur), `sodium`,
        // `extension` ou `php`.
        'kem' => env('ANONITO_KEM', 'auto'),

        // (Test) Clé secrète X-Wing de ce poste, générée par `anonito:pair` ou
        // `anonito:key` : elle ouvre les versions chiffrées de bout en bout et ne quitte
        // jamais ce poste. La perdre oblige seulement à en déclarer une nouvelle.
        'secret_key' => env('ANONITO_SECRET_KEY'),
    ],

    'http' => [
        'timeout' => (int) env('ANONITO_HTTP_TIMEOUT', 60),
        'retries' => 3,
    ],

    'pairing' => [
        // Intervalle entre deux interrogations pendant l'appariement, en secondes.
        'poll_interval' => 3,
        // Pendant que le poste d'un membre attend l'approbation d'un propriétaire.
        'awaiting_poll_interval' => 15,
    ],

];

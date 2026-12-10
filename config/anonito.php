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

    'http' => [
        'timeout' => (int) env('ANONITO_HTTP_TIMEOUT', 60),
        'retries' => 3,
    ],

    'pairing' => [
        // Intervalle entre deux interrogations pendant l'appariement, en secondes.
        'poll_interval' => 3,
    ],

];

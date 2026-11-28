<?php

declare(strict_types=1);

/*
 * -----------------------------------------------------------------------
 * CATATAN DESAIN (v3) - "ENCRYPT BERSARANG"
 * -----------------------------------------------------------------------
 * File memiliki 2 TINGKAT enkripsi:
 *
 *   [BOOTSTRAP]   <- plaintext, kecil, titik mulai eksekusi
 *   __STAGE1__
 *   [blob terenkripsi: seluruh logika SPLIT/DECMETA/DECRYPT/MUTATE/RUN]
 *   __META__
 *   [meta payload: key per-generasi, waktu mutasi, interval]
 *   __DATA__
 *   [payload: kode asli user, terenkripsi]
 * -----------------------------------------------------------------------
 */

/**
 * @param string[] $used
 */
function obf_rand_ident(array &$used = [], int $minLen = 8, int $maxLen = 14): string
{
    $first = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_';
    $body  = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_';

    do {
        $len = random_int($minLen, $maxLen);
        $ident = '$' . $first[random_int(0, strlen($first) - 1)];
        for ($i = 1; $i < $len; $i++) {
            $ident .= $body[random_int(0, strlen($body) - 1)];
        }
    } while (in_array($ident, $used, true));

    $used[] = $ident;
    return $ident;
}

function obf_minify_php(string $source): string
{
    $tokens = token_get_all($source);
    $buffer = '';
    $spacePending = false;

    foreach ($tokens as $token) {
        if (is_string($token)) {
            $buffer .= $token;
            $spacePending = false;
            continue;
        }

        [$id, $text] = $token;
        if ($id === T_COMMENT || $id === T_DOC_COMMENT) {
            continue;
        }

        if ($id === T_WHITESPACE) {
            if (!$spacePending) {
                $buffer .= ' ';
                $spacePending = true;
            }
            continue;
        }

        $buffer .= $text;
        $spacePending = false;
    }

    return trim($buffer);
}

function obf_xor_stream(string $data, string $key): string
{
    $result = '';
    $dataLen = strlen($data);
    $keyLen = strlen($key);

    for ($i = 0; $i < $dataLen; $i++) {
        $result .= $data[$i] ^ $key[$i % $keyLen];
    }

    return $result;
}

function obf_rc4_keystream(string $key, int $length): string
{
    $s = range(0, 255);
    $j = 0;
    $keyLen = strlen($key);

    for ($i = 0; $i < 256; $i++) {
        $j = ($j + $s[$i] + ord($key[$i % $keyLen])) % 256;
        $tmp = $s[$i];
        $s[$i] = $s[$j];
        $s[$j] = $tmp;
    }

    $i = 0;
    $j = 0;
    $out = '';
    for ($n = 0; $n < $length; $n++) {
        $i = ($i + 1) % 256;
        $j = ($j + $s[$i]) % 256;
        $tmp = $s[$i];
        $s[$i] = $s[$j];
        $s[$j] = $tmp;
        $out .= chr($s[($s[$i] + $s[$j]) % 256]);
    }

    return $out;
}

function obf_stage1_source(string $selfPathVar): string
{
    $used = [$selfPathVar];
    $names = [
        'RC4', 'XOR', 'SPLIT', 'DECMETA', 'DECRYPT', 'MUTATE', 'RUN',
        'RES1', 'RES2', 'RES3',
    ];
    $map = [];
    foreach ($names as $name) {
        $map['__' . $name . '__'] = obf_rand_ident($used);
    }
    $map['__SELFPATH__'] = $selfPathVar;

    // PERBAIKAN: Tambahkan `use (__SELFPATH__)` pada closure terluar agar
    // variabel path yang dititipkan dari bootstrap dapat terbaca.
    $tpl = <<<'PHP'
(static function () use (__SELFPATH__) {
    __RC4__ = static function (string $key, int $len): string {
        $s = range(0, 255);
        $j = 0;
        $kl = strlen($key);
        for ($i = 0; $i < 256; $i++) {
            $j = ($j + $s[$i] + ord($key[$i % $kl])) % 256;
            $t = $s[$i]; $s[$i] = $s[$j]; $s[$j] = $t;
        }
        $i = 0; $j = 0; $out = '';
        for ($n = 0; $n < $len; $n++) {
            $i = ($i + 1) % 256;
            $j = ($j + $s[$i]) % 256;
            $t = $s[$i]; $s[$i] = $s[$j]; $s[$j] = $t;
            $out .= chr($s[($s[$i] + $s[$j]) % 256]);
        }
        return $out;
    };

    __XOR__ = static function (string $data, string $key): string {
        $out = ''; $n = strlen($data); $kl = strlen($key);
        for ($i = 0; $i < $n; $i++) { $out .= $data[$i] ^ $key[$i % $kl]; }
        return $out;
    };

    __SPLIT__ = static function (string $self): array {
        $sep = strpos($self, "\n__META__\n");
        if ($sep === false) { fwrite(STDERR, "Format error\n"); exit(1); }
        $header = str_replace(["\r\n", "\r"], "\n", substr($self, 0, $sep));
        $rest = substr($self, $sep + strlen("\n__META__\n"));
        $parts = explode("\n__DATA__\n", $rest, 2);
        if (count($parts) !== 2) { fwrite(STDERR, "Format error\n"); exit(1); }
        return [$header, $parts[0], $parts[1]];
    };

    __DECMETA__ = static function (string $metaB64): array {
        $clean = preg_replace('/\s+/', '', $metaB64);
        $raw = is_string($clean) ? base64_decode($clean, true) : false;
        $meta = $raw !== false ? json_decode($raw, true) : null;
        if (!is_array($meta) || !isset($meta['k'], $meta['t'], $meta['i'])) {
            fwrite(STDERR, "Meta error\n");
            exit(1);
        }
        return $meta;
    };

    __DECRYPT__ = static function (string $payloadB64, array $meta, string $headerHash) use (__XOR__, __RC4__): string {
        $clean = preg_replace('/\s+/', '', $payloadB64);
        $raw = is_string($clean) ? base64_decode($clean, true) : false;
        if ($raw === false) { fwrite(STDERR, "Base64 error\n"); exit(1); }

        $k1 = hex2bin($meta['k']);
        if ($k1 === false || strlen($k1) !== 32) { fwrite(STDERR, "Key error\n"); exit(1); }
        $k2 = hash('sha256', $k1 . '|rc4', true);
        $stream = (__RC4__)($k2, strlen($raw));

        $step = (__XOR__)($raw, $k1);
        $step = (__XOR__)($step, $stream);
        $step = (__XOR__)($step, $headerHash);

        $plain = @gzinflate($step);
        if ($plain === false) { fwrite(STDERR, "Integrity error\n"); exit(1); }
        return $plain;
    };

    __MUTATE__ = static function (string $header, string $headerHash, array $meta, string $plain) use (__XOR__, __RC4__, __SELFPATH__): void {
        $now = time();
        if (($now - (int)$meta['t']) < (int)$meta['i'] || !is_writable(__SELFPATH__)) {
            return;
        }
        $newK1 = random_bytes(32);
        $newMeta = json_encode(['k' => bin2hex($newK1), 't' => $now, 'i' => (int)$meta['i']]);
        if ($newMeta === false) { return; }

        $rawDef = gzdeflate($plain, 9);
        if ($rawDef === false) { return; }

        $newK2 = hash('sha256', $newK1 . '|rc4', true);
        $stream = (__RC4__)($newK2, strlen($rawDef));

        $step = (__XOR__)($rawDef, $newK1);
        $step = (__XOR__)($step, $stream);
        $step = (__XOR__)($step, $headerHash);

        $metaOut = chunk_split(base64_encode($newMeta), 76, "\n");
        $payloadOut = chunk_split(base64_encode($step), 76, "\n");
        @file_put_contents(
            __SELFPATH__,
            $header . "\n__META__\n" . $metaOut . "__DATA__\n" . $payloadOut,
            LOCK_EX
        );
    };

    __RUN__ = static function (string $plain): void {
        $tmp = tempnam(sys_get_temp_dir(), 'px');
        if ($tmp === false) { fwrite(STDERR, "Temp file error\n"); exit(1); }
        file_put_contents($tmp, "<?php\n" . $plain, LOCK_EX);
        try {
            include $tmp;
        } finally {
            @unlink($tmp);
        }
    };

    $self = @file_get_contents(__SELFPATH__);
    if ($self === false) { fwrite(STDERR, "Read error\n"); exit(1); }

    (static function (array __RES1__) use (__DECMETA__, __DECRYPT__, __MUTATE__, __RUN__) {
        [$header, $metaB64, $payloadB64] = __RES1__;
        $headerHash = hash('sha256', $header, true);

        (static function (array __RES2__) use ($header, $headerHash, $payloadB64, __DECRYPT__, __MUTATE__, __RUN__) {
            $meta = __RES2__;

            (static function (string __RES3__) use ($header, $headerHash, $meta, __MUTATE__, __RUN__) {
                $plain = __RES3__;
                (__MUTATE__)($header, $headerHash, $meta, $plain);
                (__RUN__)($plain);
            })((__DECRYPT__)($payloadB64, $meta, $headerHash));
        })((__DECMETA__)($metaB64));
    })((__SPLIT__)($self));
})();
PHP;

    return str_replace(array_keys($map), array_values($map), $tpl);
}

function obf_bootstrap_source(string $bootKeyHex, string $selfPathVar): string
{
    $used = [$selfPathVar];
    $names = ['KEY', 'SELF', 'P1', 'P2', 'HDR', 'HASH', 'REST', 'B64', 'RAW', 'STEP1', 'STEP2', 'STG1', 'TMP', 'IDX', 'LEN'];
    $map = [];
    foreach ($names as $name) {
        $map['__' . $name . '__'] = obf_rand_ident($used);
    }
    $map['__BOOT_KEY_HEX__'] = $bootKeyHex;
    $map['__SELFPATH__'] = $selfPathVar;

    $tpl = <<<'PHP'
<?php
(static function () {
    __SELF__ = @file_get_contents(__FILE__);
    if (__SELF__ === false) { fwrite(STDERR, "Read error\n"); exit(1); }

    __P1__ = strpos(__SELF__, "\n__STAGE1__\n");
    if (__P1__ === false) { fwrite(STDERR, "Format error\n"); exit(1); }
    __HDR__ = str_replace(["\r\n", "\r"], "\n", substr(__SELF__, 0, __P1__));
    __HASH__ = hash('sha256', __HDR__, true);

    __REST__ = substr(__SELF__, __P1__ + strlen("\n__STAGE1__\n"));
    __P2__ = strpos(__REST__, "\n__META__\n");
    if (__P2__ === false) { fwrite(STDERR, "Format error\n"); exit(1); }
    __B64__ = substr(__REST__, 0, __P2__);

    __B64__ = preg_replace('/\s+/', '', __B64__);
    __RAW__ = is_string(__B64__) ? base64_decode(__B64__, true) : false;
    if (__RAW__ === false) { fwrite(STDERR, "Base64 error\n"); exit(1); }

    __KEY__ = hex2bin('__BOOT_KEY_HEX__');
    __STEP1__ = '';
    for (__IDX__ = 0, __LEN__ = strlen(__RAW__); __IDX__ < __LEN__; __IDX__++) {
        __STEP1__ .= __RAW__[__IDX__] ^ __KEY__[__IDX__ % 32];
    }
    __STEP2__ = '';
    for (__IDX__ = 0, __LEN__ = strlen(__STEP1__); __IDX__ < __LEN__; __IDX__++) {
        __STEP2__ .= __STEP1__[__IDX__] ^ __HASH__[__IDX__ % 32];
    }

    __STG1__ = @gzinflate(__STEP2__);
    if (__STG1__ === false) { fwrite(STDERR, "Integrity error\n"); exit(1); }

    __SELFPATH__ = __FILE__;
    __TMP__ = tempnam(sys_get_temp_dir(), 'pxb');
    if (__TMP__ === false) { fwrite(STDERR, "Temp file error\n"); exit(1); }
    file_put_contents(__TMP__, "<?php\n" . __STG1__, LOCK_EX);
    try {
        include __TMP__;
    } finally {
        @unlink(__TMP__);
    }
})();
__halt_compiler();
PHP;

    return str_replace(array_keys($map), array_values($map), $tpl);
}

function obf_assemble_artifact(string $rawPlainPhpCode, string $masterSecret, int $mutateIntervalSec = 3600, int $lastMutateTs = 0): string
{
    // --- 1. Siapkan payload (kode asli user) ---
    $strippedTag = preg_replace('/^\s*<\?(?:php)?\s*|\s*\?>\s*$/i', '', $rawPlainPhpCode);
    $minified = obf_minify_php('<?php ' . ($strippedTag ?? ''));
    $minified = preg_replace('/^\s*<\?php\s*/i', '', $minified) ?? '';
    $payloadDef = gzdeflate($minified, 9);
    if ($payloadDef === false) {
        return '';
    }

    // --- 2. Siapkan STAGE1 ---
    $usedGlobal = [];
    $selfPathVar = obf_rand_ident($usedGlobal);
    $stage1Src = obf_minify_php('<?php ' . obf_stage1_source($selfPathVar));
    $stage1Src = preg_replace('/^\s*<\?php\s*/i', '', $stage1Src) ?? '';
    $stage1Def = gzdeflate($stage1Src, 9);
    if ($stage1Def === false) {
        return '';
    }

    // --- 3. Siapkan BOOTSTRAP + kunci tetapnya ---
    $bootKey = random_bytes(32);
    $bootKeyHex = bin2hex($bootKey);
    $bootHeader = str_replace(["\r\n", "\r"], "\n", obf_minify_php(obf_bootstrap_source($bootKeyHex, $selfPathVar)));
    $bootHash = hash('sha256', $bootHeader, true);

    // --- 4. Enkripsi STAGE1 dengan bootKey + bootHash ---
    $stage1Cipher = obf_xor_stream($stage1Def, $bootKey);
    $stage1Cipher = obf_xor_stream($stage1Cipher, $bootHash);
    $stage1Out = chunk_split(base64_encode($stage1Cipher), 76, "\n");

    // --- 5. Header permanen = bootstrap + blob STAGE1 ---
    $header = $bootHeader . "\n__STAGE1__\n" . $stage1Out;
    $headerHash = hash('sha256', $header, true);

    // --- 6. Enkripsi payload 3-lapis, diikat ke $headerHash ---
    $entropyHex = bin2hex(random_bytes(16));
    $k1 = hash('sha256', $masterSecret . '|' . $entropyHex, true);
    $k2 = hash('sha256', $k1 . '|rc4', true);
    $stream = obf_rc4_keystream($k2, strlen($payloadDef));

    $step = obf_xor_stream($payloadDef, $k1);
    $step = obf_xor_stream($step, $stream);
    $step = obf_xor_stream($step, $headerHash);

    $effectiveTs = $lastMutateTs > 0 ? $lastMutateTs : time();
    $meta = json_encode([
        'k' => bin2hex($k1),
        't' => $effectiveTs,
        'i' => $mutateIntervalSec,
    ]);
    if ($meta === false) {
        return '';
    }

    $metaOut = chunk_split(base64_encode($meta), 76, "\n");
    $payloadOut = chunk_split(base64_encode($step), 76, "\n");

    return $header . "\n__META__\n" . $metaOut . "__DATA__\n" . $payloadOut;
}

function obf_build_file(string $inputPath, string $outputPath, string $masterSecret, int $mutateIntervalSec = 3600): bool
{
    if (!is_file($inputPath) || !is_readable($inputPath)) {
        fwrite(STDERR, "File input tidak dapat dibaca: {$inputPath}\n");
        return false;
    }

    $content = file_get_contents($inputPath);
    if ($content === false) {
        fwrite(STDERR, "Gagal membaca konten: {$inputPath}\n");
        return false;
    }

    $artifact = obf_assemble_artifact($content, $masterSecret, $mutateIntervalSec);
    if ($artifact === '') {
        fwrite(STDERR, "Gagal merakit file terproteksi.\n");
        return false;
    }

    return file_put_contents($outputPath, $artifact, LOCK_EX) !== false;
}

$srcFile = __DIR__ . '/app_sumber.php';
$outFile = __DIR__ . '/app_mutasi.php';

#file_put_contents($srcFile, "<?php\necho 'Halo dari skrip terproteksi! Waktu: ' . date('H:i:s') . PHP_EOL;\n", LOCK_EX);

if (obf_build_file($srcFile, $outFile, 'KunciInduk_2026', 5)) {
    echo "Eksekusi 1 (awal):\n";
    passthru('php ' . escapeshellarg($outFile));

    sleep(6);

    echo "Eksekusi 2 (memicu mutasi file):\n";
    passthru('php ' . escapeshellarg($outFile));

    echo "Eksekusi 3 (menjalankan hasil file yang sudah termutasi):\n";
    passthru('php ' . escapeshellarg($outFile));

    sleep(6);

    echo "Eksekusi 4 (memicu mutasi KEDUA):\n";
    passthru('php ' . escapeshellarg($outFile));

    echo "Eksekusi 5 (menjalankan hasil mutasi kedua):\n";
    passthru('php ' . escapeshellarg($outFile));
}

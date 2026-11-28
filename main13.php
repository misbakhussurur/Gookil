<?php

declare(strict_types=1);

/*
 * -----------------------------------------------------------------------
 * CATATAN PERBAIKAN
 * -----------------------------------------------------------------------
 * Bug inti pada versi sebelumnya: logika "mutasi diri" ditulis dengan cara
 * menyisipkan string ter-escape secara manual, satu level per generasi
 * (gen1 membangun kode gen2 lengkap dengan mutator; tapi mutator yang
 * disisipkan ke gen2 hanya membangun gen3 versi "decode-only" TANPA blok
 * mutasi sama sekali). Akibatnya setelah tepat satu kali mutasi
 * (gen2 -> gen3), file berhenti bisa bermutasi lagi untuk selamanya -
 * padahal seluruh ide skrip ini adalah mutasi berkelanjutan setiap
 * $mutateIntervalSec detik.
 *
 * Perbaikan: loader (kode PHP yang sama persis) dibuat 100% STATIS -
 * tidak ada lagi placeholder yang di-str_replace ke dalam source PHP.
 * Yang berubah antar-generasi hanya DATA (marker tidak dipakai lagi,
 * kunci XOR, timestamp mutasi terakhir) yang disimpan sebagai blok
 * metadata JSON ter-base64 setelah __halt_compiler(). Karena kode loader
 * tidak pernah berubah, setiap generasi mampu mem-build generasi
 * berikutnya dengan cara yang PERSIS SAMA - mutasi menjadi tak terbatas.
 * -----------------------------------------------------------------------
 */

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

/**
 * Kode loader statis. SAMA PERSIS di setiap generasi file - tidak pernah
 * di-rewrite, tidak punya placeholder. Hanya metadata + payload di bawahnya
 * yang berubah saat mutasi.
 */
function obf_loader_header(): string
{
    return <<<'PHP'
<?php
(static function(){
    $self = @file_get_contents(__FILE__);
    if ($self === false) { fwrite(STDERR, "Read error\n"); exit(1); }

    $sepPos = strpos($self, "\n__META__\n");
    if ($sepPos === false) { fwrite(STDERR, "Format error\n"); exit(1); }

    $header = str_replace(["\r\n", "\r"], "\n", substr($self, 0, $sepPos));
    $headerHash = hash('sha256', $header, true);

    $rest = substr($self, $sepPos + strlen("\n__META__\n"));
    $parts = explode("\n__DATA__\n", $rest, 2);
    if (count($parts) !== 2) { fwrite(STDERR, "Format error\n"); exit(1); }

    $metaB64 = preg_replace('/\s+/', '', $parts[0]);
    $metaRaw = is_string($metaB64) ? base64_decode($metaB64, true) : false;
    $meta = $metaRaw !== false ? json_decode($metaRaw, true) : null;
    if (!is_array($meta) || !isset($meta['k'], $meta['t'], $meta['i'])) {
        fwrite(STDERR, "Meta error\n");
        exit(1);
    }

    $payloadB64 = preg_replace('/\s+/', '', $parts[1]);
    $decoded = is_string($payloadB64) ? base64_decode($payloadB64, true) : false;
    if ($decoded === false) { fwrite(STDERR, "Base64 error\n"); exit(1); }

    $key = hex2bin($meta['k']);
    if ($key === false || strlen($key) !== 32) { fwrite(STDERR, "Key error\n"); exit(1); }

    $step1 = '';
    for ($i = 0, $n = strlen($decoded); $i < $n; $i++) {
        $step1 .= $decoded[$i] ^ $key[$i % 32];
    }
    $step2 = '';
    for ($i = 0, $n = strlen($step1); $i < $n; $i++) {
        $step2 .= $step1[$i] ^ $headerHash[$i % 32];
    }
    $plain = @gzinflate($step2);
    if ($plain === false) { fwrite(STDERR, "Integrity error\n"); exit(1); }

    $now = time();
    if (($now - (int)$meta['t']) >= (int)$meta['i'] && is_writable(__FILE__)) {
        $newKey = random_bytes(32);
        $newMeta = json_encode(['k' => bin2hex($newKey), 't' => $now, 'i' => (int)$meta['i']]);
        if ($newMeta !== false) {
            $rawDef = gzdeflate($plain, 9);
            if ($rawDef !== false) {
                // $header (kode loader) tidak pernah berubah antar-generasi,
                // jadi $headerHash tetap valid dipakai untuk layer kedua.
                $x1 = '';
                for ($i = 0, $n = strlen($rawDef); $i < $n; $i++) {
                    $x1 .= $rawDef[$i] ^ $newKey[$i % 32];
                }
                $x2 = '';
                for ($i = 0, $n = strlen($x1); $i < $n; $i++) {
                    $x2 .= $x1[$i] ^ $headerHash[$i % 32];
                }
                $metaOut = chunk_split(base64_encode($newMeta), 76, "\n");
                $payloadOut = chunk_split(base64_encode($x2), 76, "\n");
                @file_put_contents(
                    __FILE__,
                    $header . "\n__META__\n" . $metaOut . "__DATA__\n" . $payloadOut,
                    LOCK_EX
                );
            }
        }
    }

    $runTmp = tempnam(sys_get_temp_dir(), 'px');
    if ($runTmp !== false) {
        file_put_contents($runTmp, "<?php\n" . $plain, LOCK_EX);
        include $runTmp;
        @unlink($runTmp);
    } else {
        fwrite(STDERR, "Temp file error\n");
        exit(1);
    }
})();
__halt_compiler();
PHP;
}

function obf_assemble_artifact(string $rawPlainPhpCode, string $masterSecret, int $mutateIntervalSec = 3600, int $lastMutateTs = 0): string
{
    $strippedTag = preg_replace('/^\s*<\?(?:php)?\s*|\s*\?>\s*$/i', '', $rawPlainPhpCode);
    $minified = obf_minify_php('<?php ' . ($strippedTag ?? ''));
    $minified = preg_replace('/^\s*<\?php\s*/i', '', $minified) ?? '';

    $layer1 = gzdeflate($minified, 9);
    if ($layer1 === false) {
        return '';
    }

    $entropyHex = bin2hex(random_bytes(16));
    $secretKey = hash('sha256', $masterSecret . '|' . $entropyHex, true);

    $header = str_replace(["\r\n", "\r"], "\n", obf_loader_header());
    $headerHash = hash('sha256', $header, true);

    $layer2 = obf_xor_stream($layer1, $secretKey);
    $layer3 = obf_xor_stream($layer2, $headerHash);

    $effectiveTs = $lastMutateTs > 0 ? $lastMutateTs : time();
    $meta = json_encode([
        'k' => bin2hex($secretKey),
        't' => $effectiveTs,
        'i' => $mutateIntervalSec,
    ]);
    if ($meta === false) {
        return '';
    }

    $metaOut = chunk_split(base64_encode($meta), 76, "\n");
    $payloadOut = chunk_split(base64_encode($layer3), 76, "\n");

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

file_put_contents($srcFile, "<?php\necho 'Halo dari skrip terproteksi! Waktu: ' . date('H:i:s') . PHP_EOL;\n", LOCK_EX);

if (obf_build_file($srcFile, $outFile, 'KunciInduk_2026', 5)) {
    echo "Eksekusi 1 (awal):\n";
    passthru('php ' . escapeshellarg($outFile));

    sleep(6);

    echo "Eksekusi 2 (memicu mutasi file):\n";
    passthru('php ' . escapeshellarg($outFile));

    echo "Eksekusi 3 (menjalankan hasil file yang sudah termutasi):\n";
    passthru('php ' . escapeshellarg($outFile));

    sleep(6);

    echo "Eksekusi 4 (memicu mutasi KEDUA - ini yang gagal di versi lama):\n";
    passthru('php ' . escapeshellarg($outFile));

    echo "Eksekusi 5 (menjalankan hasil mutasi kedua):\n";
    passthru('php ' . escapeshellarg($outFile));
}

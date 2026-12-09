<?php

declare(strict_types=1);

namespace App\Modules\Osint\Sources;

use Illuminate\Http\Client\Response;

/**
 * IP2Location.io - keyless IP geolocation + ASN + basic proxy flag.
 * GET https://api.ip2location.io/?ip={ip}, no key and no account needed up to
 * 1,000 lookups a day per caller IP (https://www.ip2location.io/pricing).
 * The keyless answer has country, region, city, ASN and AS name, and is_proxy;
 * a proxy flag is reported as a low hit, everything else as clean + location.
 */
class Ip2LocationIoSource implements OsintSource
{
    private const URL = 'https://api.ip2location.io/';

    public function key(): string
    {
        return 'ip2location';
    }

    public function label(): string
    {
        return 'IP2Location.io - IP Geolocation and ASN';
    }

    public function category(): string
    {
        return 'infra';
    }

    public function supports(string $type): bool
    {
        return $type === 'ip';
    }

    public function requests(string $type, string $identifier): array
    {
        return [
            [
                'name' => $this->key() . '.main',
                'method' => 'GET',
                'url' => self::URL . '?ip=' . rawurlencode($identifier),
                'headers' => ['Accept' => 'application/json'],
            ],
        ];
    }

    public function parse(string $type, string $identifier, array $responses): array
    {
        $resp = $responses[$this->key() . '.main'] ?? null;
        if (!$resp instanceof Response || !$resp->ok()) {
            return ['status' => 'unavailable', 'summary' => 'IP geolocation unavailable right now.', 'data' => []];
        }

        $j = $resp->json();
        // Errors come back as {"error": {...}}; a quota hit is HTTP 429 (handled above)
        if (!is_array($j) || isset($j['error']) || !array_key_exists('is_proxy', $j)) {
            return ['status' => 'unavailable', 'summary' => 'IP geolocation returned an unexpected response.', 'data' => []];
        }

        $data = [
            'country' => (string) ($j['country_code'] ?? ''),
            'region' => (string) ($j['region_name'] ?? ''),
            'city' => (string) ($j['city_name'] ?? ''),
            'asn' => is_numeric($j['asn'] ?? null) ? 'AS' . (int) $j['asn'] : '',
            'company' => (string) ($j['as'] ?? ''),
            'proxy' => (bool) $j['is_proxy'],
        ];

        $place = implode(', ', array_filter([$data['city'], $data['region'], $data['country']], fn (string $s): bool => $s !== ''));

        if ($data['proxy']) {
            return [
                'status' => 'hit',
                'summary' => 'IP flagged as a proxy' . ($place !== '' ? ' (located in ' . $place . ').' : '.'),
                // The keyless flag does not say which kind of proxy, so it stays low
                'severity' => 'low',
                'data' => $data,
            ];
        }

        // Reserved/private addresses come back with every location field null
        return [
            'status' => 'clean',
            'summary' => $place !== ''
                ? 'No proxy flag - located in ' . $place . ($data['asn'] !== '' ? ' (' . $data['asn'] . ').' : '.')
                : 'No proxy flag and no location - likely a reserved or private address.',
            'severity' => 'info',
            'data' => $data,
        ];
    }
}

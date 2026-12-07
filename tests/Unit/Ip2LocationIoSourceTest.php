<?php

declare(strict_types=1);

namespace Tests\Unit;

use App\Modules\Osint\Sources\Ip2LocationIoSource;
use GuzzleHttp\Psr7\Response as Psr7Response;
use Illuminate\Http\Client\Response;
use PHPUnit\Framework\TestCase;

/**
 * Ip2LocationIoSource tests: the contract, the field mapping on answers shaped like
 * api.ip2location.io's keyless ones, and the honest-degradation paths. Network-free.
 */
final class Ip2LocationIoSourceTest extends TestCase
{
    private Ip2LocationIoSource $src;

    protected function setUp(): void
    {
        $this->src = new Ip2LocationIoSource();
    }

    private function answer(array $body, int $status = 200): array
    {
        $json = json_encode($body);
        return ['ip2location.main' => new Response(new Psr7Response($status, ['Content-Type' => 'application/json'], $json))];
    }

    private function body(bool $proxy): array
    {
        return [
            'ip' => '8.8.8.8', 'country_code' => 'US', 'country_name' => 'United States of America',
            'region_name' => 'California', 'city_name' => 'Mountain View', 'latitude' => 37.38605,
            'longitude' => -122.08385, 'zip_code' => '94043', 'time_zone' => '-08:00',
            'asn' => '15169', 'as' => 'Google LLC', 'is_proxy' => $proxy,
        ];
    }

    public function testSupportsIpOnly(): void
    {
        $this->assertTrue($this->src->supports('ip'));
        foreach (['email', 'username', 'phone', 'password', 'domain'] as $t) {
            $this->assertFalse($this->src->supports($t), "must not support {$t}");
        }
        $this->assertSame('ip2location', $this->src->key());
        $this->assertSame('infra', $this->src->category());
    }

    public function testRequestsTheAddressKeyless(): void
    {
        $req = $this->src->requests('ip', '2001:db8::1');
        $this->assertCount(1, $req);
        $this->assertSame('https://api.ip2location.io/?ip=2001%3Adb8%3A%3A1', $req[0]['url']);
        $this->assertArrayNotHasKey('Authorization', $req[0]['headers']);
    }

    public function testRegularAddressIsCleanWithLocation(): void
    {
        $r = $this->src->parse('ip', '8.8.8.8', $this->answer($this->body(false)));
        $this->assertSame('clean', $r['status']);
        $this->assertSame('info', $r['severity']);
        $this->assertStringContainsString('Mountain View, California, US', $r['summary']);
        $this->assertSame('AS15169', $r['data']['asn']);
        $this->assertSame('Google LLC', $r['data']['company']);
        $this->assertFalse($r['data']['proxy']);
    }

    public function testProxyFlagIsALowHit(): void
    {
        $r = $this->src->parse('ip', '8.8.8.8', $this->answer($this->body(true)));
        $this->assertSame('hit', $r['status']);
        $this->assertSame('low', $r['severity']);
        $this->assertTrue($r['data']['proxy']);
    }

    public function testReservedAddressWithNullFieldsIsClean(): void
    {
        $body = ['ip' => '10.0.0.1', 'country_code' => null, 'region_name' => null, 'city_name' => null,
            'asn' => null, 'as' => null, 'is_proxy' => false];
        $r = $this->src->parse('ip', '10.0.0.1', $this->answer($body));
        $this->assertSame('clean', $r['status']);
        $this->assertSame('', $r['data']['asn']);
        $this->assertStringContainsString('reserved or private', $r['summary']);
    }

    public function testFailuresAreUnavailableNeverClean(): void
    {
        $err = ['error' => ['error_code' => 10001, 'error_message' => 'Invalid IP address.']];
        $this->assertSame('unavailable', $this->src->parse('ip', '1.1.1.1', [])['status']);
        $this->assertSame('unavailable', $this->src->parse('ip', '1.1.1.1', $this->answer($err, 429))['status']);
        $this->assertSame('unavailable', $this->src->parse('ip', '1.1.1.1', $this->answer($err, 400))['status']);
        $this->assertSame('unavailable', $this->src->parse('ip', '1.1.1.1', $this->answer($err))['status']);
    }
}

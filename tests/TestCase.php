<?php

namespace Tests;

use Litesaml\Enums\BindingType;
use Litesaml\IdentityProviderWrapper;
use Litesaml\Models\Descriptors\Certificate;
use Litesaml\Models\Descriptors\Endpoint;
use Litesaml\Models\Descriptors\Idp;
use Litesaml\Models\Descriptors\PrivateKey;
use Litesaml\Models\Descriptors\PublicKey;
use Litesaml\Models\Descriptors\Sp;
use Litesaml\Models\Messages\AuthnResponse;
use Litesaml\Models\Messages\Context\AllowUnsolicited;
use Litesaml\Models\Messages\Context\AssertionEncryption;
use Litesaml\Models\Messages\Context\AssertionLifetime;
use Litesaml\Models\Messages\Context\Attribute;
use Litesaml\Models\Messages\Context\ClockSkew;
use Litesaml\Models\Messages\Context\Context;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\InResponseTo;
use Litesaml\Models\Messages\Context\NameId;
use Litesaml\Models\Messages\Context\ReplayStore;
use Litesaml\Models\Messages\Context\SessionIndex;
use Litesaml\Models\Messages\Context\Validate;
use Litesaml\ServiceProviderWrapper;
use Litesaml\Support\MessageHandler;
use Nyholm\Psr7\Factory\Psr17Factory;
use phpseclib3\Crypt\PublicKeyLoader;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

abstract class TestCase extends \PHPUnit\Framework\TestCase
{
    protected function fixture(string $name, bool $deflate = true): string
    {
        $xml = file_get_contents(__DIR__ . '/fixtures/' . $name . '.xml');

        return $deflate ? base64_encode(gzdeflate($xml)) : base64_encode($xml);
    }

    protected function makeFactory(): Psr17Factory
    {
        return new Psr17Factory();
    }

    /** @param array<string, string> $params */
    protected function makeGetRequest(string $uri, array $params): ServerRequestInterface
    {
        if (!str_contains($uri, '?') && !empty($params)) {
            $uri .= '?' . http_build_query($params);
        }

        return $this->makeFactory()->createServerRequest('GET', $uri);
    }

    /** @param array<string, string> $params */
    protected function makePostRequest(string $uri, array $params): ServerRequestInterface
    {
        return $this->makeFactory()->createServerRequest('POST', $uri)->withParsedBody($params);
    }

    protected function makeSp(): Sp
    {
        return new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::REDIRECT),
            slo: new Endpoint('https://sp.localhost/slo', BindingType::REDIRECT),
        );
    }

    protected function makeSpWithPostAcs(): Sp
    {
        return new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::POST),
            slo: new Endpoint('https://sp.localhost/slo', BindingType::REDIRECT),
        );
    }

    protected function makeSpWithSigning(): Sp
    {
        return new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::REDIRECT),
            slo: new Endpoint('https://sp.localhost/slo', BindingType::REDIRECT),
            signing: new Certificate(
                publicKey: new PublicKey(file_get_contents(__DIR__ . '/fixtures/signing_cert.pem')),
                privateKey: new PrivateKey(file_get_contents(__DIR__ . '/fixtures/signing_key.pem')),
            ),
        );
    }

    protected function makeSpWithoutSlo(): Sp
    {
        return new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::REDIRECT),
        );
    }

    protected function makeIdp(): Idp
    {
        return new Idp(
            entityId: 'https://idp.localhost',
            sso: new Endpoint('https://idp.localhost/sso', BindingType::REDIRECT),
            slo: new Endpoint('https://idp.localhost/slo', BindingType::REDIRECT),
        );
    }

    /** @param string[] $nameIdFormats */
    protected function makeSpWithNameIdFormats(array $nameIdFormats): Sp
    {
        return new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::REDIRECT),
            slo: new Endpoint('https://sp.localhost/slo', BindingType::REDIRECT),
            nameIdFormats: $nameIdFormats,
        );
    }

    protected function makeSpWithEncryption(): Sp
    {
        return new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::REDIRECT),
            slo: new Endpoint('https://sp.localhost/slo', BindingType::REDIRECT),
            encryption: new Certificate(
                publicKey: new PublicKey(file_get_contents(__DIR__ . '/fixtures/signing_cert.pem')),
                privateKey: new PrivateKey(file_get_contents(__DIR__ . '/fixtures/signing_key.pem')),
            ),
        );
    }

    /** The fixture private key, protected by the passphrase "s3cret". */
    protected function makeProtectedKey(string $format): string
    {
        $key = PublicKeyLoader::loadPrivateKey((string) file_get_contents(__DIR__ . '/fixtures/signing_key.pem'));

        return $key->withPassword('s3cret')->toString($format);
    }

    protected function makeProtectedCertificate(string $format, string $passphrase = 's3cret'): Certificate
    {
        return new Certificate(
            publicKey: new PublicKey((string) file_get_contents(__DIR__ . '/fixtures/signing_cert.pem')),
            privateKey: new PrivateKey($this->makeProtectedKey($format), $passphrase),
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function protectedKeyFormats(): array
    {
        return [
            'PKCS#8' => ['PKCS8', '-----BEGIN ENCRYPTED PRIVATE KEY-----'],
            'PKCS#1' => ['PKCS1', '-----BEGIN RSA PRIVATE KEY-----'],
        ];
    }

    protected function makeIdpWithSigning(): Idp
    {
        return new Idp(
            entityId: 'https://idp.localhost',
            sso: new Endpoint('https://idp.localhost/sso', BindingType::REDIRECT),
            slo: new Endpoint('https://idp.localhost/slo', BindingType::REDIRECT),
            signing: new Certificate(
                publicKey: new PublicKey(file_get_contents(__DIR__ . '/fixtures/signing_cert.pem')),
                privateKey: new PrivateKey(file_get_contents(__DIR__ . '/fixtures/signing_key.pem')),
            ),
        );
    }

    /** A self-signed certificate unrelated to the signing fixture, with its private key. */
    protected function makeOtherCertificate(): Certificate
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $csr = openssl_csr_new(['commonName' => 'other.localhost'], $key);
        openssl_x509_export(openssl_csr_sign($csr, null, $key, 1), $certificatePem);
        openssl_pkey_export($key, $keyPem);

        return new Certificate(new PublicKey($certificatePem), new PrivateKey($keyPem));
    }

    /** An IdP in the middle of a key rollover: it signs with the fixture key, listed second. */
    protected function makeIdpWithKeyRollover(): Idp
    {
        $idp = $this->makeIdpWithSigning();

        return new Idp(
            entityId: $idp->entityId,
            sso: $idp->sso,
            slo: $idp->slo,
            signing: $this->makeOtherCertificate(),
            additionalSigning: [$idp->signing],
        );
    }

    /** @param string[] $nameIdFormats */
    protected function makeIdpWithNameIdFormats(array $nameIdFormats): Idp
    {
        return new Idp(
            entityId: 'https://idp.localhost',
            sso: new Endpoint('https://idp.localhost/sso', BindingType::REDIRECT),
            slo: new Endpoint('https://idp.localhost/slo', BindingType::REDIRECT),
            nameIdFormats: $nameIdFormats,
        );
    }

    protected function makeIdpWithoutSlo(): Idp
    {
        return new Idp(
            entityId: 'https://idp.localhost',
            sso: new Endpoint('https://idp.localhost/sso', BindingType::REDIRECT),
        );
    }

    /**
     * Query parameters of an HTTP-Redirect binding response, as the receiving party gets them.
     *
     * @return array<string, string>
     */
    protected function redirectParams(ResponseInterface $response): array
    {
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);

        /** @var array<string, string> $params */
        return $params;
    }

    /**
     * Sends an AuthnResponse from a signing IdP and hands it to the SP, validated against that IdP.
     * Unless the contexts say otherwise, the response answers a request with a shared ID.
     */
    protected function roundTripAuthnResponse(Sp $sp, ContextList $idpContext, ContextList $spContext = new ContextList()): AuthnResponse
    {
        $requestId = $spContext->first(InResponseTo::class) ?? $idpContext->first(InResponseTo::class) ?? new InResponseTo('_' . bin2hex(random_bytes(10)));
        $idpContexts = $idpContext->first(InResponseTo::class) !== null ? [] : [$requestId];
        $spContexts = $spContext->first(InResponseTo::class) !== null ? [] : [$requestId];

        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendAuthnResponse(
            $sp,
            new ContextList(...$this->contexts($idpContext), ...$idpContexts),
        );

        return $this->makeSpWrapper($sp)->handleAuthnResponse(
            $this->makeGetRequest('/acs', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning()), ...$this->contexts($spContext), ...$spContexts),
        );
    }

    /**
     * @return Context[]
     */
    private function contexts(ContextList $list): array
    {
        $result = [];
        foreach ([Attribute::class, NameId::class, SessionIndex::class, AssertionLifetime::class, AssertionEncryption::class, InResponseTo::class, ReplayStore::class, AllowUnsolicited::class, ClockSkew::class] as $class) {
            $result = [...$result, ...$list->all($class)];
        }

        return $result;
    }

    protected function makeMessageHandler(): MessageHandler
    {
        $f = $this->makeFactory();

        return new MessageHandler($f, $f);
    }

    protected function makeIdpWrapper(?Idp $idp = null): IdentityProviderWrapper
    {
        return new IdentityProviderWrapper($idp ?? $this->makeIdp(), $this->makeMessageHandler());
    }

    protected function makeSpWrapper(?Sp $sp = null): ServiceProviderWrapper
    {
        return new ServiceProviderWrapper($sp ?? $this->makeSp(), $this->makeMessageHandler());
    }
}

<?php

namespace Tests;

use DOMDocument;
use DOMElement;
use Litesaml\Enums\EncryptionAlgorithm;
use Litesaml\Models\Messages\Context\AssertionEncryption;
use Litesaml\Models\Messages\Context\Attribute;
use Litesaml\Models\Messages\Context\ContextList;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class AssertionEncryptionTest extends TestCase
{
    #[Test]
    public function encrypts_with_aes_256_gcm_by_default(): void
    {
        $this->assertSame('http://www.w3.org/2009/xmlenc11#aes256-gcm', $this->dataAlgorithm($this->encryptedResponse()));
    }

    /**
     * lightsaml accepts more algorithms than xmlseclibs, so decrypting with our own service provider
     * does not show whether others can: this uses xmlseclibs 5 with its defaults.
     */
    #[Test]
    public function a_service_provider_with_the_defaults_of_xmlseclibs_can_decrypt(): void
    {
        $document = $this->encryptedResponse();

        $encryption = new XMLSecEnc();
        $data = $encryption->locateEncryptedData($document);
        $this->assertInstanceOf(DOMElement::class, $data);
        $encryption->setNode($data);
        $encryption->type = $data->getAttribute('Type');

        $key = $encryption->locateKey();
        $this->assertInstanceOf(XMLSecurityKey::class, $key);
        $keyInfo = $encryption->locateKeyInfo($key);
        $this->assertInstanceOf(XMLSecurityKey::class, $keyInfo);
        $this->assertNotNull($keyInfo->encryptedCtx);
        $keyInfo->loadKey(__DIR__ . '/fixtures/signing_key.pem', true);
        $key->loadKey($keyInfo->encryptedCtx->decryptKey($keyInfo));

        $this->assertStringContainsString('admin', (string) $encryption->decryptNode($key, false));
    }

    /**
     * @return array<string, array{EncryptionAlgorithm}>
     */
    public static function algorithms(): array
    {
        return array_map(
            fn (EncryptionAlgorithm $algorithm) => [$algorithm],
            array_column(EncryptionAlgorithm::cases(), null, 'name'),
        );
    }

    #[Test]
    #[DataProvider('algorithms')]
    public function encrypts_with_the_requested_algorithm(EncryptionAlgorithm $algorithm): void
    {
        $this->assertSame($algorithm->value, $this->dataAlgorithm($this->encryptedResponse(new AssertionEncryption($algorithm))));

        $response = $this->roundTripAuthnResponse($this->makeSpWithEncryption(), new ContextList(
            new Attribute(name: 'roles', values: ['admin'], encrypted: true),
            new AssertionEncryption($algorithm),
        ));
        $this->assertSame(['admin'], $response->getAttributeByName('roles')?->values);
    }

    private function encryptedResponse(AssertionEncryption ...$encryption): DOMDocument
    {
        $response = $this->makeIdpWrapper()->sendAuthnResponse(
            $this->makeSpWithEncryption(),
            new ContextList(new Attribute(name: 'roles', values: ['admin'], encrypted: true), ...$encryption),
        );

        $document = new DOMDocument();
        $document->loadXML((string) gzinflate((string) base64_decode($this->redirectParams($response)['SAMLResponse'], true)));

        return $document;
    }

    private function dataAlgorithm(DOMDocument $document): string
    {
        $data = $document->getElementsByTagNameNS(XMLSecEnc::XMLENCNS, 'EncryptedData')->item(0);
        $method = $data?->getElementsByTagNameNS(XMLSecEnc::XMLENCNS, 'EncryptionMethod')->item(0);
        $this->assertInstanceOf(DOMElement::class, $method);

        return $method->getAttribute('Algorithm');
    }
}

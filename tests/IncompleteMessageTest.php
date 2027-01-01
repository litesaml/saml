<?php

namespace Tests;

use LightSaml\Context\Model\SerializationContext;
use LightSaml\Credential\KeyHelper;
use LightSaml\Credential\X509Certificate;
use LightSaml\Model\XmlDSig\SignatureWriter;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Messages\Context\AllowUnsolicited;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\Validate;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Messages without an element or attribute the handlers read must be rejected with a SamlException,
 * never with a PHP error.
 */
class IncompleteMessageTest extends TestCase
{
    private const ATTRIBUTES = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
        . ' Version="2.0" IssueInstant="2027-01-01T00:00:00Z"';
    private const STATUS = '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/></samlp:Status>';

    /**
     * @return array<string, array{string}>
     */
    public static function subjectsWithoutNameId(): array
    {
        return [
            'nothing' => [''],
            'empty NameID' => ['<saml:NameID/>'],
            'EncryptedID' => ['<saml:EncryptedID><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:EncryptedID>'],
            'BaseID' => ['<saml:BaseID/>'],
        ];
    }

    #[Test]
    #[DataProvider('subjectsWithoutNameId')]
    public function sp_rejects_a_logout_request_without_name_id(string $subject): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('LogoutRequest has no NameID');

        $this->makeSpWrapper()->handleLogoutRequest(
            $this->request('SAMLRequest', $this->sign('<samlp:LogoutRequest ID="_a" ' . self::ATTRIBUTES . '>' . $this->issuer('idp') . $subject . '</samlp:LogoutRequest>')),
            new ContextList(new Validate($this->makeIdpWithSigning())),
        );
    }

    #[Test]
    #[DataProvider('subjectsWithoutNameId')]
    public function idp_rejects_a_logout_request_without_name_id(string $subject): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('LogoutRequest has no NameID');

        $this->makeIdpWrapper()->handleLogoutRequest(
            $this->request('SAMLRequest', $this->sign('<samlp:LogoutRequest ID="_a" ' . self::ATTRIBUTES . '>' . $this->issuer('sp') . $subject . '</samlp:LogoutRequest>')),
            new ContextList(new Validate($this->makeSpWithSigning())),
        );
    }

    #[Test]
    public function an_invalid_signature_is_reported_before_a_missing_name_id(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $this->makeSpWrapper()->handleLogoutRequest(
            $this->request('SAMLRequest', '<samlp:LogoutRequest ID="_a" ' . self::ATTRIBUTES . '>' . $this->issuer('idp') . '</samlp:LogoutRequest>'),
            new ContextList(new Validate($this->makeIdpWithSigning())),
        );
    }

    #[Test]
    public function rejects_an_authn_request_without_id(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Message has no ID');

        $this->makeIdpWrapper()->handleAuthnRequest(
            $this->request('SAMLRequest', '<samlp:AuthnRequest ' . self::ATTRIBUTES . '>' . $this->issuer('sp') . '</samlp:AuthnRequest>'),
        );
    }

    #[Test]
    public function rejects_an_authn_response_without_id(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Message has no ID');

        $this->makeSpWrapper()->handleAuthnResponse(
            $this->request('SAMLResponse', '<samlp:Response ' . self::ATTRIBUTES . '>' . $this->issuer('idp') . self::STATUS . '</samlp:Response>'),
            new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited()),
        );
    }

    #[Test]
    public function an_authn_response_without_issuer_gets_the_trusted_issuer(): void
    {
        $response = $this->makeSpWrapper()->handleAuthnResponse(
            $this->request('SAMLResponse', '<samlp:Response ID="_a" ' . self::ATTRIBUTES . '>' . self::STATUS . '</samlp:Response>'),
            new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited()),
        );

        $this->assertSame('https://idp.localhost', $response->issuer);
    }

    private function issuer(string $party): string
    {
        return '<saml:Issuer>https://' . $party . '.localhost</saml:Issuer>';
    }

    private function request(string $parameter, string $xml): ServerRequestInterface
    {
        return $this->makePostRequest('/', [$parameter => base64_encode($xml)]);
    }

    private function sign(string $xml): string
    {
        $context = new SerializationContext();
        $context->getDocument()->loadXML($xml);
        $root = $context->getDocument()->documentElement;
        $this->assertNotNull($root);

        (new SignatureWriter(
            X509Certificate::fromFile(__DIR__ . '/fixtures/signing_cert.pem'),
            KeyHelper::createPrivateKey(__DIR__ . '/fixtures/signing_key.pem', '', true),
        ))->serialize($root, $context);

        return (string) $context->getDocument()->saveXML();
    }
}

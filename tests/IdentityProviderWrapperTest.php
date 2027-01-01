<?php

namespace Tests;

use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Messages\AuthnRequest;
use Litesaml\Models\Messages\AuthnResponse;
use Litesaml\Models\Messages\Context\Attribute;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\NameId;
use Litesaml\Models\Messages\Context\RequestId;
use Litesaml\Models\Messages\Context\SessionIndex;
use Litesaml\Models\Messages\Context\Validate;
use Litesaml\Models\Messages\LogoutRequest;
use Litesaml\Models\Messages\LogoutResponse;
use Litesaml\Support\MetadataParser;
use PHPUnit\Framework\Attributes\Test;

class IdentityProviderWrapperTest extends TestCase
{
    #[Test]
    public function can_generate_metadata(): void
    {
        $xml = $this->makeIdpWrapper()->generateMetadata();

        $this->assertStringContainsString('EntityDescriptor', $xml);
        $this->assertStringContainsString('https://idp.localhost', $xml);
        $this->assertStringContainsString('IDPSSODescriptor', $xml);
        $this->assertStringContainsString('SingleSignOnService', $xml);
        $this->assertStringContainsString('SingleLogoutService', $xml);
    }

    #[Test]
    public function can_generate_metadata_without_slo(): void
    {
        $xml = $this->makeIdpWrapper($this->makeIdpWithoutSlo())->generateMetadata();

        $this->assertStringContainsString('IDPSSODescriptor', $xml);
        $this->assertStringContainsString('SingleSignOnService', $xml);
        $this->assertStringNotContainsString('SingleLogoutService', $xml);
    }

    #[Test]
    public function generate_metadata_includes_key_descriptor_when_signing_configured(): void
    {
        $xml = $this->makeIdpWrapper($this->makeIdpWithSigning())->generateMetadata();

        $this->assertStringContainsString('KeyDescriptor', $xml);
        $this->assertStringContainsString('use="signing"', $xml);
    }

    #[Test]
    public function generate_metadata_includes_name_id_formats_when_configured(): void
    {
        $idp = $this->makeIdpWithNameIdFormats(['urn:oasis:names:tc:SAML:2.0:nameid-format:persistent']);
        $xml = $this->makeIdpWrapper($idp)->generateMetadata();

        $parsed = MetadataParser::parse($xml);

        $this->assertEquals(['urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'], $parsed->nameIdFormats);
    }

    #[Test]
    public function can_handle_authn_request(): void
    {
        $request = $this->makeGetRequest('/sso', ['SAMLRequest' => $this->fixture('authn_request')]);

        $message = $this->makeIdpWrapper()->handleAuthnRequest($request);

        $this->assertInstanceOf(AuthnRequest::class, $message);
        $this->assertEquals('MESSAGE-ID', $message->id);
        $this->assertEquals('https://sp.localhost', $message->issuer);
    }

    #[Test]
    public function handle_authn_request_throws_on_wrong_message_type(): void
    {
        $this->expectException(SamlException::class);

        $request = $this->makeGetRequest('/sso', ['SAMLRequest' => $this->fixture('authn_response')]);

        $this->makeIdpWrapper()->handleAuthnRequest($request);
    }

    #[Test]
    public function can_send_authn_response(): void
    {
        $context = new ContextList(
            new Attribute(name: 'email', values: ['user@example.com']),
            new Attribute(name: 'roles', values: ['admin', 'editor']),
        );

        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendAuthnResponse($this->makeSp(), $context);

        $this->assertEquals(302, $response->getStatusCode());
        $this->assertStringContainsString('https://sp.localhost/acs', $response->getHeaderLine('Location'));

        $authnResponse = $this->roundTripAuthnResponse($this->makeSp(), $context);

        $this->assertEquals(['user@example.com'], $authnResponse->getAttributeByName('email')?->values);
        $this->assertEquals(['admin', 'editor'], $authnResponse->getAttributeByName('roles')?->values);
    }

    #[Test]
    public function can_send_authn_response_with_name_id(): void
    {
        $authnResponse = $this->roundTripAuthnResponse($this->makeSp(), new ContextList(
            new Attribute(name: 'email', values: ['user@example.com']),
            new NameId('user@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'),
        ));

        $this->assertEquals('user@example.com', $authnResponse->nameId?->value);
        $this->assertEquals('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $authnResponse->nameId?->format);
    }

    #[Test]
    public function can_send_logout_request(): void
    {
        $response = $this->makeIdpWrapper()->sendLogoutRequest(
            $this->makeSp(),
            new ContextList(new NameId('user@example.com')),
        );

        $this->assertEquals(302, $response->getStatusCode());
        $this->assertStringContainsString('https://sp.localhost/slo', $response->getHeaderLine('Location'));
    }

    #[Test]
    public function send_logout_request_throws_when_name_id_missing(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('A NameId is required to send a LogoutRequest');

        $this->makeIdpWrapper()->sendLogoutRequest($this->makeSp());
    }

    #[Test]
    public function send_logout_request_throws_when_slo_is_not_configured(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Recipient is not configured for SLO');

        $this->makeIdpWrapper()->sendLogoutRequest($this->makeSpWithoutSlo());
    }

    #[Test]
    public function can_send_logout_response(): void
    {
        $response = $this->makeIdpWrapper()->sendLogoutResponse($this->makeSp());

        $this->assertEquals(302, $response->getStatusCode());
        $this->assertStringContainsString('https://sp.localhost/slo', $response->getHeaderLine('Location'));
    }

    #[Test]
    public function send_logout_response_throws_when_slo_is_not_configured(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Recipient is not configured for SLO');

        $this->makeIdpWrapper()->sendLogoutResponse($this->makeSpWithoutSlo());
    }

    #[Test]
    public function can_handle_logout_request(): void
    {
        $response = $this->makeSpWrapper($this->makeSpWithSigning())->sendLogoutRequest($this->makeIdp(), new ContextList(
            new NameId('user@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'),
            new SessionIndex('SESSION-INDEX-ID'),
            new RequestId('LOGOUT-REQUEST-ID'),
        ));

        $message = $this->makeIdpWrapper()->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeSpWithSigning())),
        );

        $this->assertInstanceOf(LogoutRequest::class, $message);
        $this->assertEquals('LOGOUT-REQUEST-ID', $message->id);
        $this->assertEquals('https://sp.localhost', $message->issuer);
        $this->assertEquals('user@example.com', $message->nameId?->value);
        $this->assertEquals('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $message->nameId?->format);
        $this->assertEquals('SESSION-INDEX-ID', $message->sessionIndex);
    }

    #[Test]
    public function can_send_logout_request_with_name_id_format(): void
    {
        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendLogoutRequest(
            $this->makeSp(),
            new ContextList(new NameId('user@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')),
        );

        $message = $this->makeSpWrapper()->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning())),
        );

        $this->assertEquals('user@example.com', $message->nameId?->value);
        $this->assertEquals('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $message->nameId?->format);
    }

    #[Test]
    public function can_handle_logout_response(): void
    {
        $response = $this->makeSpWrapper($this->makeSpWithSigning())->sendLogoutResponse($this->makeIdp());

        $message = $this->makeIdpWrapper()->handleLogoutResponse(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeSpWithSigning())),
        );

        $this->assertInstanceOf(LogoutResponse::class, $message);
        $this->assertEquals('https://sp.localhost', $message->issuer);
    }

    #[Test]
    public function send_authn_response_with_encrypted_attribute(): void
    {
        $authnResponse = $this->roundTripAuthnResponse($this->makeSpWithEncryption(), new ContextList(
            new Attribute(name: 'email', values: ['user@example.com']),
            new Attribute(name: 'roles', values: ['admin'], encrypted: true),
        ));

        $this->assertInstanceOf(AuthnResponse::class, $authnResponse);
        $this->assertEquals(['user@example.com'], $authnResponse->getAttributeByName('email')?->values);
        $this->assertEquals(['admin'], $authnResponse->getAttributeByName('roles')?->values);
        $this->assertTrue($authnResponse->getAttributeByName('roles')?->encrypted);
    }

    #[Test]
    public function send_authn_response_encrypts_assertion_with_rsa_oaep_key_transport(): void
    {
        $context = new ContextList(new Attribute(name: 'roles', values: ['admin'], encrypted: true));

        $response = $this->makeIdpWrapper()->sendAuthnResponse($this->makeSpWithEncryption(), $context);

        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);
        $xml = (string) gzinflate((string) base64_decode($params['SAMLResponse'], true));

        $this->assertStringContainsString('http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p', $xml);
        $this->assertStringNotContainsString('xmlenc#rsa-1_5', $xml);
    }

    #[Test]
    public function send_authn_response_throws_when_encrypted_attribute_but_no_sp_encryption_cert(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('No encryption certificate configured on recipient SP');

        $context = new ContextList(new Attribute(name: 'roles', values: ['admin'], encrypted: true));

        $this->makeIdpWrapper()->sendAuthnResponse($this->makeSp(), $context);
    }

    #[Test]
    public function handle_authn_request_throws_on_invalid_signature(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $request = $this->makeGetRequest('/sso', ['SAMLRequest' => $this->fixture('authn_request')]);
        $this->makeIdpWrapper()->handleAuthnRequest($request, new ContextList(new Validate($this->makeSp())));
    }

    #[Test]
    public function handle_authn_request_validates_signature_when_requested(): void
    {
        $spWithSigning = $this->makeSpWrapper($this->makeSpWithSigning());

        $response = $spWithSigning->sendAuthnRequest($this->makeIdp());
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);
        $request = $this->makeGetRequest('/sso', $params);

        $message = $this->makeIdpWrapper()->handleAuthnRequest($request, new ContextList(new Validate($this->makeSpWithSigning())));

        $this->assertInstanceOf(AuthnRequest::class, $message);
    }

    #[Test]
    public function handle_logout_request_throws_on_invalid_signature(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        // Signed by the SP, validated against an entity with the same ID but no certificate.
        $response = $this->makeSpWrapper($this->makeSpWithSigning())->sendLogoutRequest($this->makeIdp(), new ContextList(new NameId('user@example.com')));
        $this->makeIdpWrapper()->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeSp())),
        );
    }

    #[Test]
    public function handle_logout_request_throws_when_slo_is_not_configured(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('IdP is not configured for SLO');

        $response = $this->makeSpWrapper($this->makeSpWithSigning())->sendLogoutRequest($this->makeIdp(), new ContextList(new NameId('user@example.com')));
        $this->makeIdpWrapper($this->makeIdpWithoutSlo())->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeSp())),
        );
    }

    #[Test]
    public function handle_logout_request_validates_signature_when_requested(): void
    {
        $spWithSigning = $this->makeSpWrapper($this->makeSpWithSigning());

        $response = $spWithSigning->sendLogoutRequest($this->makeIdp(), new ContextList(new NameId('user@example.com')));
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);
        $request = $this->makeGetRequest('/slo', $params);

        $message = $this->makeIdpWrapper()->handleLogoutRequest($request, new ContextList(new Validate($this->makeSpWithSigning())));

        $this->assertInstanceOf(LogoutRequest::class, $message);
    }

    #[Test]
    public function handle_logout_response_throws_on_invalid_signature(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $request = $this->makeGetRequest('/slo', ['SAMLResponse' => $this->fixture('logout_response')]);
        $this->makeIdpWrapper()->handleLogoutResponse($request, new ContextList(new Validate($this->makeIdp())));
    }

    #[Test]
    public function handle_logout_response_throws_when_slo_is_not_configured(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('IdP is not configured for SLO');

        $request = $this->makeGetRequest('/slo', ['SAMLResponse' => $this->fixture('logout_response')]);
        $this->makeIdpWrapper($this->makeIdpWithoutSlo())->handleLogoutResponse($request, new ContextList(new Validate($this->makeIdp())));
    }

    #[Test]
    public function handle_logout_request_throws_on_wrong_message_type(): void
    {
        $this->expectException(SamlException::class);

        $request = $this->makeGetRequest('/slo', ['SAMLRequest' => $this->fixture('authn_request')]);
        $this->makeIdpWrapper()->handleLogoutRequest($request);
    }

    #[Test]
    public function handle_logout_response_throws_on_wrong_message_type(): void
    {
        $this->expectException(SamlException::class);

        $request = $this->makeGetRequest('/slo', ['SAMLRequest' => $this->fixture('authn_request')]);
        $this->makeIdpWrapper()->handleLogoutResponse($request);
    }

    #[Test]
    public function handle_logout_response_validates_signature_when_requested(): void
    {
        $spWithSigning = $this->makeSpWrapper($this->makeSpWithSigning());

        $response = $spWithSigning->sendLogoutResponse($this->makeIdp());
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);
        $request = $this->makeGetRequest('/slo', $params);

        $message = $this->makeIdpWrapper()->handleLogoutResponse($request, new ContextList(new Validate($this->makeSpWithSigning())));

        $this->assertInstanceOf(LogoutResponse::class, $message);
    }
}

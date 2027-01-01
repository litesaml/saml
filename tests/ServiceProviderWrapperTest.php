<?php

namespace Tests;

use LightSaml\Binding\SamlPostResponse;
use Litesaml\Enums\BindingType;
use Litesaml\Enums\Status;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Descriptors\Endpoint;
use Litesaml\Models\Descriptors\Idp;
use Litesaml\Models\Descriptors\Sp;
use Litesaml\Models\Messages\AuthnRequest;
use Litesaml\Models\Messages\AuthnResponse;
use Litesaml\Models\Messages\Context\AllowUnsolicited;
use Litesaml\Models\Messages\Context\Attribute;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\InResponseTo;
use Litesaml\Models\Messages\Context\NameId;
use Litesaml\Models\Messages\Context\NameIdPolicyFormat;
use Litesaml\Models\Messages\Context\RelayState;
use Litesaml\Models\Messages\Context\RequestId;
use Litesaml\Models\Messages\Context\SessionIndex;
use Litesaml\Models\Messages\Context\Validate;
use Litesaml\Models\Messages\LogoutRequest;
use Litesaml\Models\Messages\LogoutResponse;
use Litesaml\Support\MetadataParser;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

class ServiceProviderWrapperTest extends TestCase
{
    #[Test]
    public function generate_metadata_includes_encryption_key_descriptor(): void
    {
        $xml = $this->makeSpWrapper($this->makeSpWithEncryption())->generateMetadata();

        $this->assertStringContainsString('use="encryption"', $xml);
    }

    #[Test]
    public function handle_authn_response_decrypts_encrypted_assertions(): void
    {
        $message = $this->roundTripAuthnResponse($this->makeSpWithEncryption(), new ContextList(
            new Attribute(name: 'email', values: ['user@example.com']),
            new Attribute(name: 'roles', values: ['admin'], encrypted: true),
        ));

        // Any encrypted attribute makes the IdP encrypt the whole assertion.
        $this->assertEquals(['user@example.com'], $message->getAttributeByName('email')?->values);
        $this->assertTrue($message->getAttributeByName('email')?->encrypted);
        $this->assertEquals(['admin'], $message->getAttributeByName('roles')?->values);
        $this->assertTrue($message->getAttributeByName('roles')?->encrypted);
    }

    #[Test]
    #[DataProvider('protectedKeyFormats')]
    public function handle_authn_response_decrypts_with_a_passphrase_protected_key(string $format, string $header): void
    {
        $sp = $this->makeSpWithProtectedEncryptionKey($format);
        $this->assertStringStartsWith($header, (string) $sp->encryption?->privateKey?->value);

        $message = $this->roundTripAuthnResponse($sp, new ContextList(new Attribute(name: 'roles', values: ['admin'], encrypted: true)));

        $this->assertEquals(['admin'], $message->getAttributeByName('roles')?->values);
    }

    #[Test]
    public function handle_authn_response_throws_when_the_passphrase_is_wrong(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Failed to decrypt assertion');

        $this->roundTripAuthnResponse(
            $this->makeSpWithProtectedEncryptionKey('PKCS8', 'wrong'),
            new ContextList(new Attribute(name: 'roles', values: ['admin'], encrypted: true)),
        );
    }

    #[Test]
    #[DataProvider('protectedKeyFormats')]
    public function signs_with_a_passphrase_protected_key(string $format): void
    {
        $sp = new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::POST),
            signing: $this->makeProtectedCertificate($format),
        );

        $response = $this->makeSpWrapper($sp)->sendAuthnRequest($this->makeIdp());
        $request = $this->makeIdpWrapper()->handleAuthnRequest($this->makeGetRequest('/sso', $this->redirectParams($response)), new ContextList(new Validate($sp)));

        $this->assertEquals('https://sp.localhost', $request->issuer);
    }

    private function makeSpWithProtectedEncryptionKey(string $format, string $passphrase = 's3cret'): Sp
    {
        return new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::REDIRECT),
            encryption: $this->makeProtectedCertificate($format, $passphrase),
        );
    }

    #[Test]
    public function handle_authn_response_throws_when_encrypted_assertion_without_sp_encryption_cert(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('No encryption certificate configured to decrypt assertion');

        $context = new ContextList(new Attribute(name: 'roles', values: ['admin'], encrypted: true));
        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendAuthnResponse($this->makeSpWithEncryption(), $context);

        $this->makeSpWrapper()->handleAuthnResponse(
            $this->makeGetRequest('/acs', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning())),
        );
    }

    #[Test]
    public function can_generate_metadata(): void
    {
        $xml = $this->makeSpWrapper()->generateMetadata();

        $this->assertStringContainsString('EntityDescriptor', $xml);
        $this->assertStringContainsString('https://sp.localhost', $xml);
        $this->assertStringContainsString('SPSSODescriptor', $xml);
        $this->assertStringContainsString('AssertionConsumerService', $xml);
        $this->assertStringContainsString('SingleLogoutService', $xml);
    }

    #[Test]
    public function can_generate_metadata_without_slo(): void
    {
        $xml = $this->makeSpWrapper($this->makeSpWithoutSlo())->generateMetadata();

        $this->assertStringContainsString('EntityDescriptor', $xml);
        $this->assertStringContainsString('https://sp.localhost', $xml);
        $this->assertStringContainsString('SPSSODescriptor', $xml);
        $this->assertStringContainsString('AssertionConsumerService', $xml);
        $this->assertStringNotContainsString('SingleLogoutService', $xml);
    }

    #[Test]
    public function generate_metadata_includes_key_descriptor_when_signing_configured(): void
    {
        $xml = $this->makeSpWrapper($this->makeSpWithSigning())->generateMetadata();

        $this->assertStringContainsString('KeyDescriptor', $xml);
        $this->assertStringContainsString('use="signing"', $xml);
    }

    #[Test]
    public function can_send_authn_request(): void
    {
        $response = $this->makeSpWrapper()->sendAuthnRequest($this->makeIdp());

        $this->assertEquals(302, $response->getStatusCode());
        $this->assertStringContainsString('https://idp.localhost/sso', $response->getHeaderLine('Location'));
    }

    #[Test]
    public function generate_metadata_includes_name_id_formats_when_configured(): void
    {
        $sp = $this->makeSpWithNameIdFormats(['urn:oasis:names:tc:SAML:2.0:nameid-format:persistent']);
        $xml = $this->makeSpWrapper($sp)->generateMetadata();

        $parsed = MetadataParser::parse($xml);

        $this->assertEquals(['urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'], $parsed->nameIdFormats);
    }

    #[Test]
    public function send_authn_request_includes_name_id_policy_format(): void
    {
        $response = $this->makeSpWrapper()->sendAuthnRequest(
            $this->makeIdp(),
            new ContextList(new NameIdPolicyFormat('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')),
        );
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);

        $message = $this->makeIdpWrapper()->handleAuthnRequest($this->makeGetRequest('/sso', $params));

        $this->assertEquals('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $message->nameIdPolicyFormat);
    }

    #[Test]
    public function send_authn_request_includes_relay_state(): void
    {
        $response = $this->makeSpWrapper()->sendAuthnRequest($this->makeIdp(), new ContextList(new RelayState('my-relay-state')));

        $this->assertStringContainsString('RelayState=my-relay-state', $response->getHeaderLine('Location'));
    }

    #[Test]
    public function can_handle_authn_response(): void
    {
        $message = $this->roundTripAuthnResponse(
            $this->makeSp(),
            new ContextList(
                new Attribute(name: 'email', values: ['user@example.com']),
                new NameId('user@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'),
                new InResponseTo('REQUEST-ID'),
            ),
            new ContextList(new InResponseTo('REQUEST-ID')),
        );

        $this->assertInstanceOf(AuthnResponse::class, $message);
        $this->assertNotEmpty($message->id);
        $this->assertEquals('https://idp.localhost', $message->issuer);
        $this->assertEquals(['user@example.com'], $message->getAttributeByName('email')?->values);
        $this->assertNull($message->getAttributeByName('nonexistent'));
        $this->assertEquals(Status::SUCCESS, $message->status);
        $this->assertEquals('user@example.com', $message->nameId?->value);
        $this->assertEquals('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $message->nameId?->format);
        $this->assertEquals('REQUEST-ID', $message->inResponseTo);
        $this->assertNotNull($message->sessionIndex);
        $this->assertTrue($message->isSuccess());
    }

    #[Test]
    public function can_handle_authn_response_with_multi_value_attributes(): void
    {
        $message = $this->roundTripAuthnResponse($this->makeSp(), new ContextList(
            new Attribute(name: 'email', values: ['user@example.com']),
            new Attribute(name: 'roles', values: ['admin', 'editor', 'viewer']),
        ));

        $this->assertEquals(['user@example.com'], $message->getAttributeByName('email')?->values);
        $this->assertEquals(['admin', 'editor', 'viewer'], $message->getAttributeByName('roles')?->values);
    }

    #[Test]
    public function can_handle_authn_response_with_session_index(): void
    {
        $message = $this->roundTripAuthnResponse($this->makeSp(), new ContextList(new SessionIndex('SESSION-INDEX-ID')));

        $this->assertEquals('SESSION-INDEX-ID', $message->sessionIndex);
    }

    #[Test]
    public function handle_authn_response_throws_on_wrong_message_type(): void
    {
        $this->expectException(SamlException::class);

        $request = $this->makePostRequest('/acs', ['SAMLResponse' => $this->fixture('logout_response', deflate: false)]);

        $this->makeSpWrapper()->handleAuthnResponse($request);
    }

    #[Test]
    public function handle_authn_request_throws_on_wrong_message_type(): void
    {
        $this->expectException(SamlException::class);

        $request = $this->makeGetRequest('/sso', ['SAMLRequest' => $this->fixture('logout_request')]);
        $this->makeSpWrapper()->handleAuthnRequest($request);
    }

    #[Test]
    public function can_handle_authn_request(): void
    {
        $request = $this->makeGetRequest('/sso', ['SAMLRequest' => $this->fixture('authn_request'), 'RelayState' => 'my-relay-state']);

        $message = $this->makeSpWrapper()->handleAuthnRequest($request);

        $this->assertInstanceOf(AuthnRequest::class, $message);
        $this->assertEquals('MESSAGE-ID', $message->id);
        $this->assertEquals('https://sp.localhost', $message->issuer);
        $this->assertEquals('my-relay-state', $message->relayState);
    }

    #[Test]
    public function can_send_logout_request(): void
    {
        $response = $this->makeSpWrapper()->sendLogoutRequest(
            $this->makeIdp(),
            new ContextList(new NameId('user@example.com')),
        );

        $this->assertEquals(302, $response->getStatusCode());
        $this->assertStringContainsString('https://idp.localhost/slo', $response->getHeaderLine('Location'));
    }

    #[Test]
    public function send_logout_request_throws_when_name_id_missing(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('A NameId is required to send a LogoutRequest');

        $this->makeSpWrapper()->sendLogoutRequest($this->makeIdp());
    }

    #[Test]
    public function send_logout_request_throws_when_slo_is_not_configured(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Recipient is not configured for SLO');

        $this->makeSpWrapper()->sendLogoutRequest($this->makeIdpWithoutSlo());
    }

    #[Test]
    public function send_logout_request_includes_relay_state(): void
    {
        $response = $this->makeSpWrapper()->sendLogoutRequest(
            $this->makeIdp(),
            new ContextList(new NameId('user@example.com'), new RelayState('my-relay-state')),
        );

        $this->assertStringContainsString('RelayState=my-relay-state', $response->getHeaderLine('Location'));
    }

    #[Test]
    public function can_send_logout_response(): void
    {
        $response = $this->makeSpWrapper()->sendLogoutResponse($this->makeIdp());

        $this->assertEquals(302, $response->getStatusCode());
        $this->assertStringContainsString('https://idp.localhost/slo', $response->getHeaderLine('Location'));
    }

    #[Test]
    public function send_logout_response_throws_when_slo_is_not_configured(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Recipient is not configured for SLO');

        $this->makeSpWrapper()->sendLogoutResponse($this->makeIdpWithoutSlo());
    }

    #[Test]
    public function can_handle_logout_request(): void
    {
        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendLogoutRequest($this->makeSp(), new ContextList(
            new NameId('user@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'),
            new SessionIndex('SESSION-INDEX-ID'),
            new RequestId('LOGOUT-REQUEST-ID'),
        ));

        $message = $this->makeSpWrapper()->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning())),
        );

        $this->assertInstanceOf(LogoutRequest::class, $message);
        $this->assertEquals('LOGOUT-REQUEST-ID', $message->id);
        $this->assertEquals('https://idp.localhost', $message->issuer);
        $this->assertEquals('user@example.com', $message->nameId?->value);
        $this->assertEquals('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $message->nameId?->format);
        $this->assertEquals('SESSION-INDEX-ID', $message->sessionIndex);
    }

    #[Test]
    public function can_send_logout_request_with_name_id_format(): void
    {
        $response = $this->makeSpWrapper($this->makeSpWithSigning())->sendLogoutRequest(
            $this->makeIdp(),
            new ContextList(new NameId('user@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')),
        );

        $message = $this->makeIdpWrapper()->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeSpWithSigning())),
        );

        $this->assertEquals('user@example.com', $message->nameId?->value);
        $this->assertEquals('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $message->nameId?->format);
    }

    #[Test]
    public function can_handle_logout_response(): void
    {
        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendLogoutResponse(
            $this->makeSp(),
            new ContextList(new InResponseTo('LOGOUT-REQUEST-ID')),
        );

        $message = $this->makeSpWrapper()->handleLogoutResponse(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning()), new InResponseTo('LOGOUT-REQUEST-ID')),
        );

        $this->assertInstanceOf(LogoutResponse::class, $message);
        $this->assertNotEmpty($message->id);
        $this->assertEquals('https://idp.localhost', $message->issuer);
    }

    #[Test]
    public function handle_authn_response_throws_on_invalid_signature(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $request = $this->makePostRequest('/acs', ['SAMLResponse' => $this->fixture('authn_response', deflate: false)]);
        $this->makeSpWrapper()->handleAuthnResponse($request, new ContextList(new Validate($this->makeIdp()), new InResponseTo('REQUEST-ID')));
    }

    #[Test]
    public function handle_authn_response_validates_signature_when_requested(): void
    {
        $idpWithSigning = $this->makeIdpWrapper($this->makeIdpWithSigning());
        $context = new ContextList(new Attribute(name: 'email', values: ['user@example.com']));

        $response = $idpWithSigning->sendAuthnResponse($this->makeSp(), $context);
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);
        $request = $this->makeGetRequest('/acs', $params);

        $message = $this->makeSpWrapper()->handleAuthnResponse($request, new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited()));

        $this->assertInstanceOf(AuthnResponse::class, $message);
    }

    #[Test]
    public function handle_authn_response_validates_signature_for_post_binding(): void
    {
        $idpWithSigning = $this->makeIdpWrapper($this->makeIdpWithSigning());
        $sp = $this->makeSpWithPostAcs();
        $context = new ContextList(new Attribute(name: 'email', values: ['user@example.com']));

        $response = $idpWithSigning->sendAuthnResponse($sp, $context);
        $this->assertInstanceOf(SamlPostResponse::class, $response);

        $request = $this->makePostRequest('/acs', $response->getData());

        $message = $this->makeSpWrapper($sp)->handleAuthnResponse($request, new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited()));

        $this->assertInstanceOf(AuthnResponse::class, $message);
    }

    #[Test]
    public function accepts_a_message_signed_with_the_second_certificate_of_the_issuer(): void
    {
        $context = new ContextList(new Attribute(name: 'email', values: ['user@example.com']));
        $idpWrapper = $this->makeIdpWrapper($this->makeIdpWithSigning());
        $trust = new ContextList(new Validate($this->makeIdpWithKeyRollover()), new AllowUnsolicited());

        $post = $idpWrapper->sendAuthnResponse($this->makeSpWithPostAcs(), $context);
        $this->assertInstanceOf(SamlPostResponse::class, $post);
        $message = $this->makeSpWrapper($this->makeSpWithPostAcs())->handleAuthnResponse($this->makePostRequest('/acs', $post->getData()), $trust);
        $this->assertTrue($message->isSuccess());

        $redirect = $idpWrapper->sendAuthnResponse($this->makeSp(), $context);
        $message = $this->makeSpWrapper()->handleAuthnResponse($this->makeGetRequest('/acs', $this->redirectParams($redirect)), $trust);
        $this->assertTrue($message->isSuccess());
    }

    #[Test]
    public function rejects_a_message_signed_with_none_of_the_certificates_of_the_issuer(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $sp = $this->makeSpWithPostAcs();
        $post = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendAuthnResponse($sp, new ContextList(new Attribute(name: 'email', values: ['user@example.com'])));
        $this->assertInstanceOf(SamlPostResponse::class, $post);

        $idp = new Idp(
            entityId: 'https://idp.localhost',
            sso: new Endpoint('https://idp.localhost/sso', BindingType::REDIRECT),
            signing: $this->makeOtherCertificate(),
            additionalSigning: [$this->makeOtherCertificate()],
        );
        $this->makeSpWrapper($sp)->handleAuthnResponse($this->makePostRequest('/acs', $post->getData()), new ContextList(new Validate($idp), new AllowUnsolicited()));
    }

    #[Test]
    public function generated_metadata_publishes_every_signing_certificate(): void
    {
        $xml = $this->makeIdpWrapper($this->makeIdpWithKeyRollover())->generateMetadata();
        $this->assertSame(2, substr_count($xml, 'use="signing"'));

        $sp = new Sp(
            entityId: 'https://sp.localhost',
            acs: new Endpoint('https://sp.localhost/acs', BindingType::POST),
            signing: $this->makeOtherCertificate(),
            additionalSigning: [$this->makeOtherCertificate()],
        );
        $this->assertSame(2, substr_count($this->makeSpWrapper($sp)->generateMetadata(), 'use="signing"'));
    }

    #[Test]
    public function handle_authn_response_throws_on_tampered_post_binding_signature(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $idpWithSigning = $this->makeIdpWrapper($this->makeIdpWithSigning());
        $sp = $this->makeSpWithPostAcs();
        $context = new ContextList(new Attribute(name: 'email', values: ['user@example.com']));

        $response = $idpWithSigning->sendAuthnResponse($sp, $context);
        $this->assertInstanceOf(SamlPostResponse::class, $response);

        $data = $response->getData();
        $xml = base64_decode($data['SAMLResponse'], true);
        $data['SAMLResponse'] = base64_encode(str_replace('user@example.com', 'attacker@example.com', $xml));

        $request = $this->makePostRequest('/acs', $data);

        $this->makeSpWrapper($sp)->handleAuthnResponse($request, new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited()));
    }

    #[Test]
    public function handle_authn_response_rejects_xml_signature_wrapping_attack(): void
    {
        // A genuinely IdP-signed Response is wrapped so its valid signature covers a buried copy
        // (Reference URI "#<id>"), while a forged assertion is presented as the consumed one. The
        // signature verifies cryptographically; only the XML Signature Wrapping check rejects it.
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $idpWithSigning = $this->makeIdpWrapper($this->makeIdpWithSigning());
        $sp = $this->makeSpWithPostAcs();
        $context = new ContextList(new Attribute(name: 'email', values: ['user@example.com']));

        $response = $idpWithSigning->sendAuthnResponse($sp, $context);
        $this->assertInstanceOf(SamlPostResponse::class, $response);

        $data = $response->getData();
        $xml = base64_decode($data['SAMLResponse'], true);
        $xml = substr($xml, strpos($xml, '<samlp:Response'));

        // Wrap it with string surgery (DOM manipulation would renormalize namespaces and break the
        // buried element's digest): hide the genuine Response verbatim so the signature still
        // verifies against it, while the outer Response gets a forged attribute and a different ID,
        // so the signature's Reference no longer points at its enclosing element.
        $start = strpos($xml, '<ds:Signature');
        $signature = substr($xml, $start, strpos($xml, '</ds:Signature>') + strlen('</ds:Signature>') - $start);
        preg_match('/<samlp:Response[^>]* ID="([^"]+)"/', $xml, $m);
        $buried = str_replace($signature, '', $xml); // content the signature covers, signature removed
        $outer = str_replace(['user@example.com', 'ID="' . $m[1] . '"'], ['attacker@evil.com', 'ID="_evil"'], $xml);
        $wrapped = str_replace(
            '</samlp:Response>',
            '<wrap:hidden xmlns:wrap="urn:x:wrap">' . $buried . '</wrap:hidden></samlp:Response>',
            $outer,
        );

        $request = $this->makePostRequest('/acs', ['SAMLResponse' => base64_encode($wrapped)]);
        $this->makeSpWrapper($sp)->handleAuthnResponse($request, new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited()));
    }

    #[Test]
    public function handle_authn_request_throws_on_invalid_signature(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $request = $this->makeGetRequest('/sso', ['SAMLRequest' => $this->fixture('authn_request')]);
        $this->makeSpWrapper()->handleAuthnRequest($request, new ContextList(new Validate($this->makeSp())));
    }

    #[Test]
    public function handle_authn_request_validates_signature_when_requested(): void
    {
        $spWithSigning = $this->makeSpWrapper($this->makeSpWithSigning());

        $response = $spWithSigning->sendAuthnRequest($this->makeIdp());
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);
        $request = $this->makeGetRequest('/sso', $params);

        $message = $this->makeSpWrapper()->handleAuthnRequest($request, new ContextList(new Validate($this->makeSpWithSigning())));

        $this->assertInstanceOf(AuthnRequest::class, $message);
    }

    #[Test]
    public function handle_logout_request_throws_on_wrong_message_type(): void
    {
        $this->expectException(SamlException::class);

        $request = $this->makeGetRequest('/slo', ['SAMLRequest' => $this->fixture('authn_request')]);
        $this->makeSpWrapper()->handleLogoutRequest($request);
    }

    #[Test]
    public function handle_logout_request_throws_when_slo_is_not_configured(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('SP is not configured for SLO');

        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendLogoutRequest($this->makeSp(), new ContextList(
            new NameId('user@example.com', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'),
            new SessionIndex('SESSION-INDEX-ID'),
            new RequestId('LOGOUT-REQUEST-ID'),
        ));

        $this->makeSpWrapper($this->makeSpWithoutSlo())->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning())),
        );
    }

    #[Test]
    public function handle_logout_response_throws_on_wrong_message_type(): void
    {
        $this->expectException(SamlException::class);

        $request = $this->makeGetRequest('/slo', ['SAMLRequest' => $this->fixture('authn_request')]);
        $this->makeSpWrapper()->handleLogoutResponse($request);
    }

    #[Test]
    public function handle_logout_response_throws_when_slo_is_not_configured(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('SP is not configured for SLO');

        $request = $this->makeGetRequest('/slo', ['SAMLRequest' => $this->fixture('authn_request')]);
        $this->makeSpWrapper($this->makeSpWithoutSlo())->handleLogoutResponse($request);
    }

    #[Test]
    public function handle_logout_request_throws_on_invalid_signature(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $request = $this->makeGetRequest('/slo', ['SAMLRequest' => $this->fixture('logout_request')]);
        $this->makeSpWrapper()->handleLogoutRequest($request, new ContextList(new Validate($this->makeIdp())));
    }

    #[Test]
    public function handle_logout_request_validates_signature_when_requested(): void
    {
        $idpWithSigning = $this->makeIdpWrapper($this->makeIdpWithSigning());

        $response = $idpWithSigning->sendLogoutRequest($this->makeSp(), new ContextList(new NameId('user@example.com')));
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);
        $request = $this->makeGetRequest('/slo', $params);

        $message = $this->makeSpWrapper()->handleLogoutRequest($request, new ContextList(new Validate($this->makeIdpWithSigning())));

        $this->assertInstanceOf(LogoutRequest::class, $message);
    }

    #[Test]
    public function handle_logout_response_throws_on_invalid_signature(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $request = $this->makeGetRequest('/slo', ['SAMLResponse' => $this->fixture('logout_response')]);
        $this->makeSpWrapper()->handleLogoutResponse($request, new ContextList(new Validate($this->makeIdp())));
    }

    #[Test]
    public function handle_logout_response_validates_signature_when_requested(): void
    {
        $idpWithSigning = $this->makeIdpWrapper($this->makeIdpWithSigning());

        $response = $idpWithSigning->sendLogoutResponse($this->makeSp());
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $params);
        $request = $this->makeGetRequest('/slo', $params);

        $message = $this->makeSpWrapper()->handleLogoutResponse($request, new ContextList(new Validate($this->makeIdpWithSigning())));

        $this->assertInstanceOf(LogoutResponse::class, $message);
    }
}
